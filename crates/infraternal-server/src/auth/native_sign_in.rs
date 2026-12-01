//! Exchange a passkey sign-in in the system browser for one native app session.
//!
//! The pending login, authorization code, and app credential are three
//! successive handles to one row. Every swap invalidates the previous handle.
//! Keeping the row in `sessions` lets account and passkey revocation keep
//! their usual authority during the exchange.

use serde::Deserialize;
use zeroize::Zeroizing;

use super::{Auth, Error, Result, SESSION, TapAction, action_tap, crypto, hash, random};

/// The browser submits this only after unwrapping the account key locally.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Authorize {
    /// Page-memory proof tying this completion to its own pending login.
    pub pending_transaction: String,
    /// SHA-256 of the private verifier withheld by the app.
    pub challenge: String,
}

/// The app exchanges the callback code using the private verifier.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Redeem {
    /// One-use code returned through the system authentication callback.
    pub code: String,
    /// App-generated base64url verifier, absent from the web sheet.
    pub verifier: String,
}

/// The prefix excludes grant rows from every ordinary session-token lookup.
fn grant_key(code: &str) -> String {
    format!("native:{}", hash(code))
}

impl Auth {
    /// Replace this pending browser token with a short-lived, verifier-bound code.
    pub(super) async fn native_authorize(
        &self,
        token: &str,
        request: Authorize,
        now: i64,
    ) -> Result<Zeroizing<String>> {
        super::sessions::require_pending_transaction(token, &request.pending_transaction)?;
        let action = TapAction::NativeSignIn {
            challenge: request.challenge,
        };
        action.validate()?;
        let code = Zeroizing::new(random());
        let mut tx = self.pool.begin().await?;
        // This prefix range uses the primary-key index, leaving ordinary sessions untouched.
        sqlx::query(
            "DELETE FROM sessions WHERE token_hash>='native:' AND token_hash<'native;' AND expires<=MAX(?,unixepoch())",
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let changed = sqlx::query(
            "UPDATE sessions SET token_hash=?,expires=MAX(?,unixepoch())+60 \
             WHERE token_hash=? AND unlocked=0 AND tap_action=? AND expires>MAX(?,unixepoch()) \
             AND fresh>MAX(?,unixepoch())-? AND fresh<=MAX(?,unixepoch())",
        )
        .bind(grant_key(&code))
        .bind(now)
        .bind(hash(token))
        .bind(action_tap::digest(&action))
        .bind(now)
        .bind(now)
        .bind(action_tap::ACTION_TAP_SECONDS)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed != 1 {
            return Err(Error::Denied);
        }
        tx.commit().await?;
        Ok(code)
    }

    /// Consume the code and activate the app credential in one writer statement.
    pub(super) async fn native_redeem(
        &self,
        request: Redeem,
        now: i64,
    ) -> Result<Zeroizing<String>> {
        let verifier = Zeroizing::new(request.verifier);
        crypto::valid_secret(&request.code)?;
        crypto::valid_secret(&verifier)?;
        let action = TapAction::NativeSignIn {
            challenge: hash(&verifier),
        };
        let token = Zeroizing::new(random());
        // The passkey opened the app. A native credential starts with no admin window.
        let changed = sqlx::query(
            "UPDATE sessions SET token_hash=?,unlocked=1,expires=MAX(?,unixepoch())+?,fresh=0,tap_action=NULL \
             WHERE token_hash=? AND unlocked=0 AND tap_action=? AND expires>MAX(?,unixepoch()) \
             AND EXISTS(SELECT 1 FROM passkeys WHERE id=sessions.passkey_id AND user_id=sessions.user_id)",
        )
        .bind(hash(&token))
        .bind(now)
        .bind(SESSION)
        .bind(grant_key(&request.code))
        .bind(action_tap::digest(&action))
        .bind(now)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if changed != 1 {
            return Err(Error::Denied);
        }
        Ok(token)
    }
}
