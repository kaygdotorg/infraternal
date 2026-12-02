//! Same-account API key inventory and revocation for sessions and scoped clients (#741).

use super::{Auth, Error, Result, devices::api_key_time, hash, require_live_session_tx};
use infraternal_plugin_api::{KEYS_LIST, KEYS_REVOKE, is_api_key_id, storage::begin_immediate};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{Row as _, Sqlite, Transaction};

/// Client-reported audit label. It grants no authority.
#[cfg(feature = "remote")]
pub(crate) const KEY_SURFACE_HEADER: &str = "infraternal-surface";

/// A stored capability already admitted by its adapter. Every operation rechecks it in SQLite.
pub(crate) enum KeyActor {
    /// Same-origin signed-in browser.
    Session(String),
    /// API, CLI or MCP key. Holds only the one-way ID and the reported surface.
    #[cfg(feature = "remote")]
    Bearer { id: String, surface: &'static str },
}

/// The shared inventory and review metadata. IDs are one-way hashes, never bearer secrets.
#[derive(Serialize)]
struct Key {
    /// Stable target even when two keys have the same name.
    id: String,
    /// The approved device label.
    device: String,
    /// The exact scopes approved at issuance.
    scopes: Vec<String>,
    /// The deadline that admission enforces, including inactivity.
    expires_at: i64,
    /// The approved hard deadline, when there is one.
    hard_expires_at: Option<i64>,
    /// Whether this key can still be used.
    active: bool,
}

/// The name proof for a session or the pending audit of a bearer call whose review was spent.
pub(crate) enum KeyConfirmation {
    /// The browser confirmed this exact label.
    Named(String),
    /// The bearer presented the review token bound to itself, the action and the target ID.
    #[cfg(feature = "remote")]
    Reviewed(i64),
}

impl KeyActor {
    /// Recheck the exact capability, account, and scope while holding the SQLite writer.
    async fn require_live(
        &self,
        #[cfg_attr(not(feature = "remote"), allow(unused_variables))] auth: &Auth,
        tx: &mut Transaction<'_, Sqlite>,
        person: &str,
        #[cfg_attr(not(feature = "remote"), allow(unused_variables))] scope: &str,
        now: i64,
    ) -> Result<bool> {
        match self {
            Self::Session(id) => {
                require_live_session_tx(tx, id, person, now).await?;
                Ok(sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL)",
                )
                .bind(person)
                .fetch_one(&mut **tx)
                .await?)
            }
            #[cfg(feature = "remote")]
            Self::Bearer { id, .. } => Ok(auth
                .api_authorize_key_hash_tx(tx, id, scope, None)
                .await?
                .is_some_and(|owner| owner == person)),
        }
    }

    /// Identify the surface for Activity without including a session token or bearer secret.
    fn surface(&self) -> &'static str {
        match self {
            Self::Session(_) => "web",
            #[cfg(feature = "remote")]
            Self::Bearer { surface, .. } => surface,
        }
    }

    /// Attribute a bearer action to its key as well as its person.
    fn key_id(&self) -> Option<&str> {
        match self {
            Self::Session(_) => None,
            #[cfg(feature = "remote")]
            Self::Bearer { id, .. } => Some(id),
        }
    }
}

/// Read the same hard, stored, and inactivity limits used at admission.
async fn inventory(
    tx: &mut Transaction<'_, Sqlite>,
    person: &str,
    target: Option<&str>,
    now: i64,
) -> Result<Vec<Key>> {
    let rows = sqlx::query(
        "SELECT token_hash,device,scopes,hard_expires_at,dead,
                MIN(expires_at,renewed_at + api_key_lifetime_days*86400,
                    COALESCE(hard_expires_at,9223372036854775807)) AS deadline
         FROM api_keys CROSS JOIN server_settings
         WHERE server_settings.id=1 AND user_id=? AND (? IS NULL OR token_hash=?)
         ORDER BY device,token_hash",
    )
    .bind(person)
    .bind(target)
    .bind(target)
    .fetch_all(&mut **tx)
    .await?;
    rows.into_iter()
        .filter_map(|row| {
            let expires_at = row.get::<i64, _>("deadline");
            let active = !row.get::<bool, _>("dead") && expires_at > now;
            (active || target.is_some()).then(|| {
                Ok(Key {
                    id: row.get("token_hash"),
                    device: row.get("device"),
                    scopes: serde_json::from_str(row.get("scopes"))?,
                    expires_at,
                    hard_expires_at: row.get("hard_expires_at"),
                    active,
                })
            })
        })
        .collect()
}

impl Auth {
    /// List the signed-in person's active keys using the same inventory as the bearer adapter.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is no longer live or storage is unavailable.
    pub async fn api_list(&self, token: &str, now: i64) -> Result<Value> {
        let session = self.session(token, now).await?;
        self.keys_list(&KeyActor::Session(hash(token)), &session.user_id, now)
            .await
    }

    /// Check that a session can review or confirm revocation of the named key without a new tap.
    pub(super) async fn api_revoke(
        &self,
        token: &str,
        id: &str,
        confirm_name: Option<String>,
        now: i64,
    ) -> Result<Option<Value>> {
        let session = self.session(token, now).await?;
        let actor = KeyActor::Session(hash(token));
        match confirm_name {
            Some(name) => {
                self.keys_revoke(
                    actor,
                    session.user_id,
                    id,
                    KeyConfirmation::Named(name),
                    now,
                )
                .await
            }
            None => self.keys_review(&actor, &session.user_id, id, now).await,
        }
    }

    /// Take an authenticated inventory snapshot. Browser read audits are bounded per minute.
    pub(crate) async fn keys_list(
        &self,
        actor: &KeyActor,
        person: &str,
        now: i64,
    ) -> Result<Value> {
        let mut tx = begin_immediate(&self.pool).await?;
        let live = actor
            .require_live(
                self,
                &mut tx,
                person,
                KEYS_LIST.api_scope.unwrap_or_default(),
                now,
            )
            .await?;
        if !live {
            tx.commit().await?;
            return Err(Error::Denied);
        }
        let now = api_key_time(&mut tx, now).await?;
        let keys = inventory(&mut tx, person, None, now).await?;
        if matches!(actor, KeyActor::Session(_)) {
            sqlx::query(
                "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
                 SELECT ?,'keys.list','',0,?,'{\"source\":\"web\",\"outcome\":\"allowed\"}'
                 WHERE NOT EXISTS(SELECT 1 FROM mesh_audit WHERE user_id=? AND action='keys.list' AND occurred_at>=?)",
            )
            .bind(person)
            .bind(now)
            .bind(person)
            .bind(now - now.rem_euclid(60))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(json!(keys))
    }

    /// Review one target under keys:write. Unknown and foreign IDs have the same result.
    pub(crate) async fn keys_review(
        &self,
        actor: &KeyActor,
        person: &str,
        id: &str,
        now: i64,
    ) -> Result<Option<Value>> {
        if !is_api_key_id(id) {
            return Err(Error::Invalid);
        }
        let mut tx = begin_immediate(&self.pool).await?;
        let live = actor
            .require_live(
                self,
                &mut tx,
                person,
                KEYS_REVOKE.api_scope.unwrap_or_default(),
                now,
            )
            .await?;
        if !live {
            tx.commit().await?;
            return Err(Error::Denied);
        }
        let now = api_key_time(&mut tx, now).await?;
        let key = inventory(&mut tx, person, Some(id), now).await?.pop();
        tx.commit().await?;
        Ok(key.map(|key| {
            json!({
                "id": key.id, "device": key.device, "active": key.active, "dry_run": true,
                "label": format!("Revoke {}", key.device),
                "effect": "Apps using this key lose access.",
            })
        }))
    }

    /// Serialize authority, the target update and success audit. Publish after commit even
    /// when the requesting client disconnects during the write.
    pub(crate) async fn keys_revoke(
        &self,
        actor: KeyActor,
        person: String,
        id: &str,
        confirmation: KeyConfirmation,
        now: i64,
    ) -> Result<Option<Value>> {
        if !is_api_key_id(id) {
            return Err(Error::Invalid);
        }
        let auth = self.clone();
        let id = id.to_owned();
        crate::completion::DetachOnDrop::new(Box::pin(async move {
            let mut tx = begin_immediate(&auth.pool).await?;
            let live = actor
                .require_live(&auth, &mut tx, &person, KEYS_REVOKE.api_scope.unwrap_or_default(), now)
                .await?;
            if !live {
                tx.commit().await?;
                return Err(Error::Denied);
            }
            let now = api_key_time(&mut tx, now).await?;
            let Some(key) = inventory(&mut tx, &person, Some(&id), now).await?.pop() else {
                tx.commit().await?;
                return Ok(None);
            };
            if matches!(&confirmation, KeyConfirmation::Named(name) if name != &key.device) {
                return Err(Error::Invalid);
            }
            if key.active {
                sqlx::query("UPDATE api_keys SET dead=1,expires_at=? WHERE token_hash=? AND user_id=?")
                    .bind(now)
                    .bind(&id)
                    .bind(&person)
                    .execute(&mut *tx)
                    .await?;
                audit_revocation(&mut tx, &actor, &person, &id, now).await?;
            }
            #[cfg(feature = "remote")]
            if let KeyConfirmation::Reviewed(audit_id) = confirmation {
                let result = if key.active { "revoked" } else { "already_inactive" };
                let changed = sqlx::query("UPDATE api_action_audit SET state='complete',result=?,completed_at=? WHERE id=? AND key_id=? AND person_id=? AND action_id='keys.revoke' AND target_id=? AND state='pending'")
                    .bind(result)
                    .bind(now)
                    .bind(audit_id)
                    .bind(actor.key_id())
                    .bind(&person)
                    .bind(&id)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                if changed != 1 {
                    return Err(Error::Denied);
                }
            }
            tx.commit().await?;
            if key.active {
                auth.revocations.publish(&person, None);
            }
            Ok(Some(json!({"id": id, "device": key.device, "active": false, "revoked": key.active})))
        }))
        .on_runtime(tokio::runtime::Handle::current())
        .await
    }
}

/// Write the Activity receipt in the same transaction as the revocation.
async fn audit_revocation(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &KeyActor,
    person: &str,
    target: &str,
    now: i64,
) -> Result<()> {
    let detail = json!({"source": actor.surface(), "key_id": actor.key_id(), "outcome": "revoked"});
    sqlx::query(
        "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
         VALUES (?,'keys.revoke',?,0,?,?)",
    )
    .bind(person)
    .bind(target)
    .bind(now)
    .bind(detail.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}
