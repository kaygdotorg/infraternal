//! The browser's view of the Secrets unlock core (#609, D405).
//!
//! The web app runs the same Rust code as the other clients, compiled to
//! WebAssembly. This crate only translates: messages cross as JSON text, times as
//! whole Unix seconds, and errors as the core's message, which names no secret. The account key never crosses:
//! it is unwrapped, used and forgotten inside the module.
//!
//! A web page uses one [`Session`] per signed-in account:
//!
//! - new device: [`Session::start_qr_unlock`], send the message, pass the
//!   server's record to [`Session::accept_qr_record`], draw
//!   [`Session::qr_unlock_text`], then [`Session::finish_qr_unlock`] with the
//!   server's answer;
//! - unlocked device: [`Session::scan_qr`] with the code's text, fetch the record
//!   it names, [`Session::review_qr`], show the confirmation, then
//!   [`Session::approve_qr`], and take the passkey tap bound to the approval's
//!   digest before sending it.

/// Personal vaults in the page: make, open, read, change and seal them (#830).
#[cfg(feature = "vault")]
mod vault;

use infraternal_plugin_secrets::unlock::{
    AccountKeyWrap, UnlockError, VaultLockState, VaultUnlockSession,
    qr::{QrAnswer, QrApproval, QrRequest, QrReview, QrScan},
};
use serde::{Serialize, de::DeserializeOwned};
use wasm_bindgen::prelude::{JsError, JsValue, wasm_bindgen};
use zeroize::{Zeroize, Zeroizing};

/// How much of the stack below a call is wiped afterwards. Composite ML-DSA-65 +
/// Ed25519 key derivation and signing (the vault write key, D434) reach about
/// 129 KiB below the export's frame (measured by `tests/vault.mjs`, 2026-12-10).
/// With the old 32 KiB wipe, key bytes were left below the wiped area, so this is
/// twice the measured depth. The stack is 1 MiB, so the wipe frame fits. Zeroing
/// 256 KiB costs microseconds; one signature costs milliseconds.
const SCRUBBED_STACK_BYTES: usize = 256 * 1024;

/// Runs `operation` and then wipes the stack it used. Moves and library internals
/// leave copies of keys there, and in a browser the stack is part of the module's
/// memory, which stays readable.
fn scrubbed<T>(operation: impl FnOnce() -> T) -> T {
    let result = deeper(operation);
    wipe_stack();
    result
}

/// Gives `operation` its own frame, so that what it leaves lies below the caller.
#[inline(never)]
fn deeper<T>(operation: impl FnOnce() -> T) -> T {
    operation()
}

/// Overwrites the stack below the caller's frame.
#[inline(never)]
#[allow(
    clippy::large_stack_arrays,
    reason = "the array is the stack being wiped"
)]
fn wipe_stack() {
    let mut area = [0u8; SCRUBBED_STACK_BYTES];
    std::hint::black_box(&mut area).zeroize();
}

/// The digest of an approval, which the passkey ceremony is started with.
///
/// # Errors
/// Fails if `approval` is not an approval message.
#[wasm_bindgen(js_name = approvalDigest)]
pub fn approval_digest(approval: &str) -> Result<String, JsError> {
    Ok(message::<QrApproval>(approval)?.digest())
}

/// What the confirmation shows for a reviewed request.
#[derive(Serialize)]
struct Confirmation<'a> {
    /// Name the new device gave itself.
    device_name: &'a str,
    /// Network address of the new device.
    source_address: &'a str,
    /// Server time the request ends, in Unix seconds.
    expires_at: i64,
}

/// One signed-in account's unlock state in this page. Dropping it (`free()`)
/// forgets every key it holds.
#[wasm_bindgen]
pub struct Session {
    /// The core session.
    inner: VaultUnlockSession,
    /// A scanned code waiting for its record.
    scan: Option<QrScan>,
    /// A checked request waiting for the confirmation and the passkey tap.
    review: Option<QrReview>,
    /// The vaults open in this page, by id. Each holds its key; `lock()` forgets them all.
    #[cfg(feature = "vault")]
    vaults: std::collections::HashMap<String, infraternal_plugin_secrets::vault_client::OpenVault>,
}

#[wasm_bindgen]
impl Session {
    /// A locked session for `device_id` of `account_id`.
    ///
    /// # Errors
    /// Fails for a malformed identifier.
    #[wasm_bindgen(constructor)]
    pub fn new(account_id: &str, device_id: &str) -> Result<Session, JsError> {
        Ok(Self {
            inner: VaultUnlockSession::new(account_id, device_id).map_err(JsError::from)?,
            scan: None,
            review: None,
            #[cfg(feature = "vault")]
            vaults: std::collections::HashMap::new(),
        })
    }

    /// `awaiting-passkey`, `no-passkey-key`, `waiting` or `unlocked`.
    #[wasm_bindgen(js_name = lockState)]
    #[must_use]
    pub fn lock_state(&self) -> String {
        match self.inner.lock_state() {
            VaultLockState::LockedAwaitingPasskey => "awaiting-passkey",
            VaultLockState::LockedNoPrf => "no-passkey-key",
            VaultLockState::WaitingForApproval => "waiting",
            VaultLockState::Unlocked => "unlocked",
        }
        .to_owned()
    }

    /// Forgets the account key, any open request and every open vault.
    pub fn lock(&mut self) {
        scrubbed(|| {
            self.inner.lock();
            self.scan = None;
            self.review = None;
            #[cfg(feature = "vault")]
            self.vaults.clear();
        });
    }

    /// Ends a waiting request, or drops a scanned code. Nothing else changes.
    pub fn cancel(&mut self) {
        self.inner.cancel_or_deny_approval();
        self.scan = None;
        self.review = None;
    }

    /// Unlocks with the passkey's PRF output and the account's passkey wrap. The
    /// copy of the output inside the module is wiped.
    ///
    /// # Errors
    /// Fails if the output is not 32 bytes or does not open the wrap.
    #[wasm_bindgen(js_name = unlockWithPasskey)]
    pub fn unlock_with_passkey(&mut self, prf: Vec<u8>, wrap: &str) -> Result<(), JsError> {
        let prf = Zeroizing::new(prf);
        let key: &[u8; 32] = prf
            .as_slice()
            .try_into()
            .map_err(|_| JsError::from(UnlockError::InvalidWrapField("prf")))?;
        let wrap: AccountKeyWrap = message(wrap)?;
        scrubbed(|| self.inner.unlock_with_passkey_prf(Some(key), &wrap)).map_err(JsError::from)
    }

    /// Unlocks with the recovery key's 32 bytes and the account's recovery wrap.
    /// The copy of the bytes inside the module is wiped. Turning the 24 words
    /// into the 32 bytes, and the wait that account recovery imposes, happen
    /// outside this call.
    ///
    /// # Errors
    /// Fails if the key is not 32 bytes or does not open the wrap.
    #[wasm_bindgen(js_name = unlockWithRecovery)]
    pub fn unlock_with_recovery(&mut self, key: Vec<u8>, wrap: &str) -> Result<(), JsError> {
        let key = Zeroizing::new(key);
        let key: &[u8; 32] = key
            .as_slice()
            .try_into()
            .map_err(|_| JsError::from(UnlockError::InvalidWrapField("recovery key")))?;
        let wrap: AccountKeyWrap = message(wrap)?;
        scrubbed(|| self.inner.unlock_with_recovery(key, &wrap)).map_err(JsError::from)
    }

    /// Starts unlocking this device by QR code; returns the message for the
    /// server.
    ///
    /// # Errors
    /// Fails if already unlocked or the name is malformed.
    #[wasm_bindgen(js_name = startQrUnlock)]
    pub fn start_qr_unlock(&mut self, device_name: &str, now: u32) -> Result<String, JsError> {
        let start = scrubbed(|| self.inner.start_qr_unlock(device_name, i64::from(now)))
            .map_err(JsError::from)?;
        text(&start)
    }

    /// The text to draw as a QR code. It holds the QR secret: draw it, never send
    /// or store it.
    ///
    /// # Errors
    /// Fails if no request is waiting or `origin` is not an HTTPS origin.
    #[wasm_bindgen(js_name = qrUnlockText)]
    pub fn qr_unlock_text(&self, origin: &str) -> Result<JsValue, JsError> {
        scrubbed(|| {
            let code = self.inner.qr_unlock_text(origin).map_err(JsError::from)?;
            // Made into the page's string straight from the wiped copy.
            Ok(JsValue::from_str(&code))
        })
    }

    /// Takes the server's record of the waiting request.
    ///
    /// # Errors
    /// Fails, ending the request, if the record is malformed or not this request.
    #[wasm_bindgen(js_name = acceptQrRecord)]
    pub fn accept_qr_record(&mut self, record: &str) -> Result<(), JsError> {
        let record: QrRequest = self.ending_the_request(record)?;
        self.inner.accept_qr_record(&record).map_err(JsError::from)
    }

    /// Unlocks with the server's answer.
    ///
    /// # Errors
    /// Fails, staying locked and ending the request, if the answer is malformed or
    /// does not open.
    #[wasm_bindgen(js_name = finishQrUnlock)]
    pub fn finish_qr_unlock(&mut self, answer: &str, now: u32) -> Result<(), JsError> {
        let answer: QrAnswer = self.ending_the_request(answer)?;
        scrubbed(|| self.inner.finish_qr_unlock(&answer, i64::from(now))).map_err(JsError::from)
    }

    /// Reads a scanned code of the app at `origin`; returns the ID of the request
    /// to fetch.
    ///
    /// # Errors
    /// Fails for any text that is not a code of this app.
    #[wasm_bindgen(js_name = scanQr)]
    pub fn scan_qr(&mut self, code: String, origin: &str) -> Result<String, JsError> {
        // The module's copy of the code, which holds the secret, is wiped.
        let code = Zeroizing::new(code);
        self.review = None;
        let scan = scrubbed(|| QrScan::parse(&code, origin)).map_err(JsError::from)?;
        let request_id = scan.request_id().to_owned();
        self.scan = Some(scan);
        Ok(request_id)
    }

    /// Checks the record of the scanned request; returns what the confirmation
    /// shows.
    ///
    /// # Errors
    /// Fails if nothing was scanned, this device is locked, or the record is not
    /// the scanned request.
    #[wasm_bindgen(js_name = reviewQr)]
    pub fn review_qr(&mut self, record: &str, now: u32) -> Result<String, JsError> {
        let record: QrRequest = message(record)?;
        let scan = self
            .scan
            .take()
            .ok_or_else(|| JsError::from(UnlockError::InvalidQrCode))?;
        let review = scrubbed(|| self.inner.review_qr_unlock(scan, &record, i64::from(now)))
            .map_err(JsError::from)?;
        let confirmation = text(&Confirmation {
            device_name: review.device_name(),
            source_address: review.source_address(),
            expires_at: review.expires_at(),
        })?;
        self.review = Some(review);
        Ok(confirmation)
    }

    /// Seals the account key for the reviewed request; returns the approval for
    /// the server. Call it after the confirmation, and send the approval only with
    /// the passkey proof bound to its [`approval_digest`].
    ///
    /// # Errors
    /// Fails if nothing was reviewed, this device is locked, or the request ended.
    #[wasm_bindgen(js_name = approveQr)]
    pub fn approve_qr(&mut self, now: u32) -> Result<String, JsError> {
        let review = self
            .review
            .take()
            .ok_or_else(|| JsError::from(UnlockError::InvalidQrCode))?;
        let approval = scrubbed(|| self.inner.approve_qr_unlock(review, i64::from(now)))
            .map_err(JsError::from)?;
        text(&approval)
    }
}

impl Session {
    /// Reads the server's reply to this device's request. A reply that cannot be
    /// read ends the request, as one wrong reply does.
    fn ending_the_request<T: DeserializeOwned>(&mut self, json: &str) -> Result<T, JsError> {
        message(json).inspect_err(|_| self.inner.cancel_or_deny_approval())
    }
}

/// Reads one relayed message from JSON.
fn message<T: DeserializeOwned>(json: &str) -> Result<T, JsError> {
    serde_json::from_str(json).map_err(|_| JsError::new("malformed message"))
}

/// Writes one relayed message as JSON.
fn text<T: Serialize>(value: &T) -> Result<String, JsError> {
    serde_json::to_string(value).map_err(|_| JsError::new("malformed message"))
}
