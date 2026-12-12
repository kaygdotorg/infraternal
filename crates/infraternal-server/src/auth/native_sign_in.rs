//! Exchange a passkey sign-in in the system browser for one native app session.
//!
//! The pending login, authorization code, and app credential are three
//! successive handles to one row. Every swap invalidates the previous handle.
//! Keeping the row in `sessions` lets account and passkey revocation keep
//! their usual authority during the exchange.

#[cfg(feature = "remote")]
use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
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
    /// Enrolled host or device UUID on this machine, when joined to the mesh (D427).
    #[serde(default)]
    pub host_id: Option<String>,
}

/// A public Console session handle scoped to the signed-in account.
#[derive(Serialize)]
pub(super) struct ConsoleSession {
    /// The monotonic login number, encoded as text for browser callers.
    id: String,
    /// Name recorded for the Console.
    name: String,
    /// Current sliding expiry in Unix seconds.
    expires_at: i64,
    /// Enrolled host or device UUID linked to this Console sign-in, if any (D427).
    #[serde(skip_serializing_if = "Option::is_none")]
    host_id: Option<String>,
}

/// End one Console session by its public handle.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevokeConsole {
    /// The decimal login number returned by the list.
    id: String,
}

/// List one bounded page of live Console logins.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListConsole {
    /// Continue before the last returned login number.
    before: Option<String>,
}

/// Only accept the canonical public handle emitted by the Console list.
fn console_id(text: &str) -> Result<i64> {
    let id = text.parse::<i64>().map_err(|_| Error::Invalid)?;
    if id <= 0 || id.to_string() != text {
        return Err(Error::Invalid);
    }
    Ok(id)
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
        let changed = sqlx::query(concat!(
            "UPDATE sessions SET token_hash=?,expires=MAX(?,unixepoch())+60 \
             WHERE token_hash=? AND unlocked=0 AND tap_action=? AND ",
            crate::auth::primary_address!(),
            " AND expires>MAX(?,unixepoch()) \
             AND fresh>MAX(?,unixepoch())-? AND fresh<=MAX(?,unixepoch())"
        ))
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

    /// Consume the code, activate the app credential and audit the sign-in together.
    ///
    /// When `host_id` is supplied, the session is bound to that active enrolled host or
    /// device owned by the same person so removing the device also ends this Console
    /// sign-in in one transaction (D427).
    ///
    /// Current contract limit (J1722 P2-1, awaiting owner decision on #580): `host_id`
    /// is verified for active same-account ownership only and is not yet proved by a
    /// cryptographic signature from the device's enrollment key. A client with no
    /// enrollment may omit `host_id`.
    pub(super) async fn native_redeem(
        &self,
        request: Redeem,
        now: i64,
    ) -> Result<Zeroizing<String>> {
        let verifier = Zeroizing::new(request.verifier);
        crypto::valid_secret(&request.code)?;
        crypto::valid_secret(&verifier)?;
        let host = request
            .host_id
            .as_deref()
            .map(|id| Uuid::parse_str(id).map_err(|_| Error::Invalid))
            .transpose()?;
        let host_bytes = host.map(|id| id.as_bytes().to_vec());
        let action = TapAction::NativeSignIn {
            challenge: hash(&verifier),
        };
        let token = Zeroizing::new(random());
        // The passkey opened the app. A native credential starts with no admin window.
        let mut tx = self.pool.begin().await?;
        let owner: Option<(String, i64)> = sqlx::query_as(
            concat!("UPDATE sessions SET token_hash=?,unlocked=1,expires=MAX(?,unixepoch())+?,fresh=0,tap_action=NULL,native_console=1,host_id=? \
             WHERE token_hash=? AND unlocked=0 AND tap_action=? AND ", crate::auth::primary_address!(), " AND expires>MAX(?,unixepoch()) \
             AND EXISTS(SELECT 1 FROM passkeys WHERE id=sessions.passkey_id AND user_id=sessions.user_id) \
             AND (? IS NULL OR EXISTS( \
                 SELECT 1 FROM remote_hosts h \
                 WHERE h.id=? AND h.owner_id=sessions.user_id AND h.revoked_at IS NULL \
                 AND NOT EXISTS(SELECT 1 FROM remote_host_removals r WHERE r.host_id=h.id) \
             )) \
             RETURNING user_id,login_sequence"),
        )
        .bind(hash(&token))
        .bind(now)
        .bind(SESSION)
        .bind(host_bytes.as_deref())
        .bind(grant_key(&request.code))
        .bind(action_tap::digest(&action))
        .bind(now)
        .bind(host_bytes.as_deref())
        .bind(host_bytes.as_deref())
        .fetch_optional(&mut *tx)
        .await?;
        let (owner, sequence) = owner.ok_or(Error::Denied)?;
        let detail = host.map_or_else(
            || "{}".to_owned(),
            |id| serde_json::json!({"host_id": id.to_string()}).to_string(),
        );
        sqlx::query(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
             VALUES(?,'auth.native.sign-in',?,0,MAX(?,unixepoch()),?)",
        )
        .bind(&owner)
        .bind(sequence.to_string())
        .bind(now)
        .bind(detail)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(token)
    }

    /// List this person's live Console logins without returning bearer hashes.
    pub(super) async fn native_sessions(
        &self,
        token: &str,
        request: ListConsole,
        now: i64,
    ) -> Result<Vec<ConsoleSession>> {
        let before = request.before.as_deref().map(console_id).transpose()?;
        let owner = self.session(token, now).await?;
        let rows: Vec<(i64, String, i64, Option<Vec<u8>>)> = sqlx::query_as(concat!(
            "SELECT login_sequence,device,expires,host_id FROM sessions \
             WHERE user_id=? AND native_console=1 AND expires>MAX(?,unixepoch()) AND ",
            crate::auth::primary_address!(),
            " \
             AND (?3 IS NULL OR login_sequence<?3) \
             ORDER BY login_sequence DESC LIMIT 128"
        ))
        .bind(&owner.user_id)
        .bind(now)
        .bind(before)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, name, expires_at, host_id)| ConsoleSession {
                id: id.to_string(),
                name,
                expires_at,
                host_id: host_id
                    .as_deref()
                    .and_then(|bytes| Uuid::from_slice(bytes).ok())
                    .map(|uuid| uuid.to_string()),
            })
            .collect())
    }

    /// Revoke only an active Console login owned by the currently authorized person.
    pub(super) async fn native_revoke(
        &self,
        token: &str,
        request: RevokeConsole,
        now: i64,
    ) -> Result<()> {
        let id = console_id(&request.id)?;
        let actor = hash(token);
        let revocations = self.revocations.clone();
        let sign_out_observer = self.sign_out_observer.clone();
        let pool = self.pool.clone();
        super::committed::run(Box::pin(async move {
            let mut tx = pool.begin().await?;
            let mut rows: Vec<(String, String, i64)> = sqlx::query_as(
                concat!("DELETE FROM sessions WHERE native_console=1 AND login_sequence=? AND expires>MAX(?,unixepoch()) \
                 AND user_id=(SELECT user_id FROM sessions WHERE token_hash=? AND ", crate::auth::primary_address!(), " AND unlocked=1 AND expires>MAX(?,unixepoch())) \
                 RETURNING user_id,token_hash,login_sequence"),
            )
            .bind(id)
            .bind(now)
            .bind(actor)
            .bind(now)
            .fetch_all(&mut *tx)
            .await?;
            let (owner, target, sequence) = rows.pop().ok_or(Error::Denied)?;
            sqlx::query(
                "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
                 VALUES(?,'auth.native.revoke',?,0,MAX(?,unixepoch()),'{\"reason\":\"console_revoked\"}')",
            )
            .bind(&owner)
            .bind(sequence.to_string())
            .bind(now)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            revocations.publish(&owner, Some(target));
            // The sign-in ended: wake the engine that tells nodes to cut the direct
            // terminals it carried, as an ordinary logout does. It does not depend on
            // any plugin being enabled.
            if let Some(observer) = sign_out_observer.get() {
                observer();
            }
            Ok(())
        }))
        .await
    }

    /// Delete every Console session linked to `host` and record D154 audit rows inside the
    /// caller's device-removal transaction (D427).
    ///
    /// Returns `(user_id, token_hash)` pairs so the caller can close live links with
    /// [`Self::publish_console_revocations`] immediately after the transaction commits.
    #[cfg(feature = "remote")]
    pub(crate) async fn revoke_host_console_sessions_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        host: Uuid,
        now: i64,
    ) -> Result<Vec<(String, String)>> {
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "DELETE FROM sessions WHERE host_id=? AND native_console=1 \
             RETURNING user_id,token_hash,login_sequence",
        )
        .bind(host.as_bytes().as_slice())
        .fetch_all(&mut **tx)
        .await?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let detail = serde_json::json!({
            "host_id": host.to_string(),
            "reason": "device_removed",
        })
        .to_string();
        let mut revoked = Vec::with_capacity(rows.len());
        for (owner, target, sequence) in rows {
            sqlx::query(
                "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
                 VALUES(?,'auth.native.revoke',?,0,MAX(?,unixepoch()),?)",
            )
            .bind(&owner)
            .bind(sequence.to_string())
            .bind(now)
            .bind(&detail)
            .execute(&mut **tx)
            .await?;
            revoked.push((owner, target));
        }
        Ok(revoked)
    }

    /// Notify live WebSocket and HTTP listeners that linked Console sessions were revoked
    /// by device removal (D427).
    ///
    /// Publishes a targeted session hash when one session was revoked for an account, or a
    /// broad account wake (`None`) when multiple sessions were revoked together so no watch
    /// hint can be overwritten before a listener wakes.
    #[cfg(feature = "remote")]
    pub(crate) fn publish_console_revocations(&self, revoked: Vec<(String, String)>) {
        if revoked.is_empty() {
            return;
        }
        let mut per_account: HashMap<String, Option<String>> = HashMap::new();
        for (owner, token_hash) in revoked {
            per_account
                .entry(owner)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(token_hash));
        }
        for (owner, hint) in per_account {
            self.revocations.publish(&owner, hint);
        }
        // The same wake an ordinary logout gives the engine that cuts direct terminals.
        self.sessions_ended();
    }
}
