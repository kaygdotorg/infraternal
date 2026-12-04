//! Server-wide security settings. Each change spends a passkey tap bound to its exact value
//! (#269, #686, D333, D336, D423).
use super::people::CommandGrant;
use super::{Auth, Error, Result, TapAction, hash, require_tap_tx};
use infraternal_plugin_api::{AdminWindow, valid_admin_window_minutes};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
#[cfg(feature = "remote")]
use std::sync::Arc;

/// The audit action for one committed owner change.
const ADMIN_WINDOW_CHANGED: &str = "security.admin-window";

/// Security settings are reserved for the active owner.
const IS_SECURITY_OWNER: &str =
    "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND owner=1 AND removed_at IS NULL)";

/// The owner is the only account allowed to inspect or change this server policy.
#[cfg(feature = "remote")]
pub(super) struct AdminWindowOwner;

#[cfg(feature = "remote")]
impl infraternal_plugin_api::authority::Grant for AdminWindowOwner {
    fn held<'a>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'static, sqlx::Sqlite>,
        person: &'a str,
    ) -> infraternal_plugin_api::Operation<
        'a,
        std::result::Result<bool, infraternal_plugin_api::authority::Refusal>,
    > {
        Box::pin(async move {
            sqlx::query_scalar(IS_SECURITY_OWNER)
                .bind(person)
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| infraternal_plugin_api::authority::Refusal::Unavailable)
        })
    }
}

/// An API key inactivity limit, applied even to keys issued before the change.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyLifetime {
    api_key_lifetime_days: i64,
}

/// The proposed browser admin window, in whole minutes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WindowDuration {
    pub(super) admin_window_minutes: i64,
}

/// One security setting per request, so one action-bound tap always authorizes one edit.
#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum SecuritySettings {
    KeyLifetime(KeyLifetime),
    AdminWindow(WindowDuration),
}

/// Read the server policy from the existing settings store once at startup.
pub(super) async fn load_admin_window(pool: &SqlitePool) -> Result<AdminWindow> {
    let window = AdminWindow::default();
    let minutes: Option<i64> = sqlx::query_scalar(
        "SELECT json_extract(settings,'$.admin_window_minutes')
         FROM plugin_settings WHERE role='server' AND plugin='security'",
    )
    .fetch_optional(pool)
    .await?;
    if let Some(minutes) = minutes {
        if !valid_admin_window_minutes(minutes) {
            return Err(Error::Invalid);
        }
        window.publish_minutes(minutes);
    }
    Ok(window)
}

impl Auth {
    /// Read both security settings for a signed-in owner.
    pub(super) async fn security_settings(&self, token: &str, now: i64) -> Result<Value> {
        if !self.session(token, now).await?.owner {
            return Err(Error::Denied);
        }
        let days: i64 =
            sqlx::query_scalar("SELECT api_key_lifetime_days FROM server_settings WHERE id=1")
                .fetch_one(&self.pool)
                .await?;
        Ok(json!({
            "api_key_lifetime_days": days,
            "admin_window_minutes": self.admin_window.seconds() / 60,
        }))
    }

    /// Admit owner-scoped CLI access through the same audit gate as other key actions.
    #[cfg(feature = "remote")]
    pub(super) async fn admin_window_key(
        &self,
        bearer: &str,
        surface: infraternal_plugin_api::authority::Surface,
    ) -> Result<(crate::action_authority::Gate, String, String, String)> {
        use crate::action_authority::{Caller, Gate};
        let key = hash(bearer);
        let (person, device) = self
            .api_authorize_context(&key, infraternal_sign_in::ADMIN_WINDOW_SCOPE)
            .await?;
        Ok((
            Gate {
                pool: self.pool.clone(),
                admin_window: self.admin_window.clone(),
                surface,
                caller: Caller::Key {
                    auth: Box::new(self.clone()),
                    person: person.clone(),
                    key_hash: key.clone(),
                },
                refusal: Arc::default(),
            },
            key,
            person,
            device,
        ))
    }

    /// Use bounded per-key read audit when returning the current duration.
    #[cfg(feature = "remote")]
    pub(super) async fn cli_admin_window(
        &self,
        bearer: &str,
        surface: infraternal_plugin_api::authority::Surface,
    ) -> Result<Value> {
        use infraternal_plugin_api::authority::ActionCall;
        let (gate, _, _, _) = self.admin_window_key(bearer, surface).await?;
        let action = infraternal_plugin_api::ADMIN_WINDOW_READ
            .with_api_access(Some(infraternal_sign_in::ADMIN_WINDOW_SCOPE), false);
        let admission = gate
            .admit(&ActionCall {
                action,
                target: None,
                grant: &AdminWindowOwner,
            })
            .await
            .map_err(|_| Error::Denied)?;
        let minutes = self.admin_window.seconds() / 60;
        if let Err(refusal) = admission.recheck(&AdminWindowOwner).await {
            admission.finish(Err(refusal.code())).await;
            return Err(Error::Denied);
        }
        admission.finish_read().await.map_err(|_| Error::Denied)?;
        Ok(json!({"admin_window_minutes": minutes}))
    }

    /// Apply one change using the signed-in owner's exact-action tap.
    pub(super) async fn update_security_settings(
        &self,
        token: &str,
        settings: SecuritySettings,
        now: i64,
    ) -> Result<Value> {
        match settings {
            SecuritySettings::KeyLifetime(setting) => {
                self.update_key_lifetime(token, setting.api_key_lifetime_days, now)
                    .await
            }
            SecuritySettings::AdminWindow(setting) => {
                self.update_admin_window(token, setting.admin_window_minutes, now)
                    .await
            }
        }
    }

    /// Apply the key lifetime with the existing authority and expiry rules.
    async fn update_key_lifetime(&self, token: &str, days: i64, now: i64) -> Result<Value> {
        if !(1..=365).contains(&days) {
            return Err(Error::Invalid);
        }
        let session = self.session(token, now).await?;
        if !session.owner {
            return Err(Error::Denied);
        }
        // Take the writer before rechecking authority, so concurrent logout/recovery wins
        // if it committed before this mutation; never trust a pre-lock owner snapshot.
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        require_tap_tx(
            &mut tx,
            &hash(token),
            &session.user_id,
            &TapAction::SecuritySettings {
                api_key_lifetime_days: days,
            },
            now,
        )
        .await?;
        let owner: bool = sqlx::query_scalar("SELECT owner FROM users WHERE id=?")
            .bind(&session.user_id)
            .fetch_one(&mut *tx)
            .await?;
        if !owner {
            return Err(Error::Denied);
        }
        sqlx::query("UPDATE server_settings SET api_key_lifetime_days=? WHERE id=1")
            .bind(days)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(json!({"api_key_lifetime_days": days}))
    }

    /// Spend a tap for these exact minutes and record the change in the same transaction.
    async fn update_admin_window(&self, token: &str, minutes: i64, now: i64) -> Result<Value> {
        if !valid_admin_window_minutes(minutes) {
            return Err(Error::Invalid);
        }
        let session = self.session(token, now).await?;
        if !session.owner {
            return Err(Error::Denied);
        }
        let auth = self.clone();
        let token_hash = hash(token);
        // Once started, finish publishing even if the caller closes the connection during commit.
        tokio::spawn(async move {
            auth.commit_admin_window(&token_hash, &session.user_id, minutes, now, None)
                .await
        })
        .await
        .map_err(|_| Error::Denied)?
    }

    /// Commit the exact duration approved through the shared one-use browser request.
    #[cfg(feature = "remote")]
    pub(super) async fn apply_admin_window_approval(
        &self,
        token: &str,
        minutes: i64,
        grant: &CommandGrant,
        now: i64,
    ) -> Result<Value> {
        self.commit_admin_window(&hash(token), &grant.person, minutes, now, Some(grant))
            .await
    }

    /// Persist the audit event and publish the new policy in writer order. A decrease takes
    /// effect before commit releases the writer. An increase takes effect only after commit.
    async fn commit_admin_window(
        &self,
        token_hash: &str,
        actor: &str,
        minutes: i64,
        now: i64,
        approval: Option<&CommandGrant>,
    ) -> Result<Value> {
        let _update = self.admin_window_update.lock().await;
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        if let Some(grant) = approval {
            let verified = grant.verified.as_ref().ok_or(Error::Denied)?;
            super::require_live_session_tx(&mut tx, token_hash, actor, now).await?;
            let current: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE id=? AND user_id=?)
                 AND ?>MAX(?,unixepoch()) AND ?>MAX(?,unixepoch())",
            )
            .bind(verified.credential())
            .bind(actor)
            .bind(grant.expires)
            .bind(now)
            .bind(verified.expires())
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            if !current
                || verified.user() != actor
                || grant.action != infraternal_plugin_api::ADMIN_WINDOW_UPDATE.id
                || self
                    .api_authorize_key_hash_tx(
                        &mut tx,
                        &grant.key,
                        infraternal_sign_in::ADMIN_WINDOW_SCOPE,
                        None,
                    )
                    .await?
                    .as_deref()
                    != Some(actor)
            {
                return Err(Error::Denied);
            }
            grant
                .audit(&mut *tx, "approval.approved", &grant.target, now)
                .await?;
            grant
                .audit(&mut *tx, "approval.run", &grant.target, now)
                .await?;
        } else {
            self.spend_window_tap(&mut tx, token_hash, actor, minutes, now)
                .await?;
        }

        let owner: bool = sqlx::query_scalar(IS_SECURITY_OWNER)
            .bind(actor)
            .fetch_one(&mut *tx)
            .await?;
        if !owner {
            return Err(Error::Denied);
        }
        let previous = self.admin_window.seconds() / 60;
        sqlx::query(
            "INSERT INTO plugin_settings(role,plugin,enabled,settings)
             VALUES('server','security',1,json_object('admin_window_minutes',?1))
             ON CONFLICT(role,plugin) DO UPDATE SET
                 settings=json_set(plugin_settings.settings,'$.admin_window_minutes',?1)",
        )
        .bind(minutes)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
             VALUES (?,?,'server',0,MAX(?,unixepoch()),?)",
        )
        .bind(actor)
        .bind(ADMIN_WINDOW_CHANGED)
        .bind(now)
        .bind(json!({"admin_window_minutes": minutes, "previous_minutes": previous}).to_string())
        .execute(&mut *tx)
        .await?;

        self.admin_window.publish_minutes(previous.min(minutes));
        let committed = tx.commit().await;
        self.admin_window
            .publish_minutes(if committed.is_ok() { minutes } else { previous });
        committed?;
        Ok(json!({"admin_window_minutes": minutes}))
    }
    /// Spend the exact-value sign-in tap used by the Settings row.
    async fn spend_window_tap(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        token: &str,
        actor: &str,
        minutes: i64,
        now: i64,
    ) -> Result<()> {
        require_tap_tx(
            tx,
            token,
            actor,
            &TapAction::AdminWindow {
                admin_window_minutes: minutes,
            },
            now,
        )
        .await
    }
}
