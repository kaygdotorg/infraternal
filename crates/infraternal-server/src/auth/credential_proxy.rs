//! Coordinator records for the credential proxy and its app-only standing grants (D415).
//!
//! The CLI can submit a draft with a scoped key. The app spends a passkey tap
//! for that exact immutable draft. The record excludes account proof bytes and
//! the credential that the proxy will use upstream.

use super::{Auth, Error, Result, TapAction, crypto, hash, random, require_tap_tx};
use infraternal_plugin_secrets::proxy_approval::DeviceApproval;
use infraternal_plugin_secrets::proxy_policy::{
    Grant, GrantActivation, GrantScope, HostApproval, HostDecisionStamp, MAX_PROXY_GRANTS,
    grant_activation,
};
use serde_json::{Value, json};
use sqlx::{Row as _, Sqlite, Transaction};
use uuid::Uuid;

/// One permission for proxy management requests. It cannot issue a grant by itself.
const SCOPE: &str = infraternal_sign_in::CREDENTIAL_PROXY_SCOPE;
/// Drafts expire quickly even when the resulting grant will be open ended.
const DRAFT_SECS: i64 = 600;

/// Limit requests kept by one person to avoid unactionable stale approvals.
const MAX_PENDING: i64 = 4;

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Stage a draft from a scoped request key and return the link for browser review.
    pub(super) async fn proxy_grant_start(
        &self,
        bearer: &str,
        mut scope: GrantScope,
        now: i64,
    ) -> Result<Value> {
        let key = hash(bearer);
        if scope.host_approval.is_some()
            || scope.host_decision.is_some()
            || scope.device_approval.is_some()
        {
            return Err(Error::Denied);
        }
        let id = Uuid::new_v4();
        scope.id = *id.as_bytes();
        let proxy_node = checked_node(scope.proxy_node)?;
        let program_node = checked_node(scope.account.node)?;
        let expires_at = scope.expires_at;
        if expires_at.is_some_and(|expiry| expiry <= now) {
            return Err(Error::Invalid);
        }
        let code = zeroize::Zeroizing::new(random());
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        let person = self.proxy_operator(&mut tx, &key).await?;
        require_own_node(&mut tx, &person, proxy_node).await?;
        require_own_node(&mut tx, &person, program_node).await?;
        require_separate_nodes(&mut tx, proxy_node, program_node).await?;
        scope.proxy_identity = Some(registered_proxy_identity(&mut tx, proxy_node).await?);
        // The node label comes from enrolled inventory. Only its numeric ID authorizes a request.
        scope.account.node_name = sqlx::query_scalar("SELECT name FROM mesh_nodes WHERE id=?")
            .bind(program_node)
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM credential_proxy_grants WHERE approved_at IS NULL AND request_deadline<=MAX(?,unixepoch())")
            .bind(now).execute(&mut *tx).await?;
        let pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM credential_proxy_grants WHERE requester=? AND approved_at IS NULL",
        ).bind(&person).fetch_one(&mut *tx).await?;
        if pending >= MAX_PENDING {
            return Err(Error::Throttled);
        }
        let deadline = now.saturating_add(DRAFT_SECS);
        // Reserve the order before app review. A slow approval cannot overtake
        // a later request for the same origin. The delivery revision is separate.
        scope.host_decision = Some(HostDecisionStamp {
            generation: bump_generation(&mut tx, proxy_node).await?,
            once_until: expires_at.unwrap_or(i64::MAX).min(deadline),
        });
        let scope_json = serde_json::to_string(&scope)?;
        if scope_json.len() > infraternal_plugin_api::MAX_ACTION_BYTES - 256 {
            return Err(Error::Invalid);
        }
        Grant::from_approval(scope).map_err(|_| Error::Invalid)?;
        sqlx::query(
            "INSERT INTO credential_proxy_grants
             (id,request_hash,requester,requester_key_hash,request_deadline,proxy_node,program_node,scope_json,expires_at)
             VALUES (?,?,?,?,?,?,?,?,?)",
        )
        .bind(id.to_string()).bind(hash(&code)).bind(&person).bind(key).bind(deadline)
        .bind(proxy_node).bind(program_node).bind(scope_json).bind(expires_at)
        .execute(&mut *tx).await?;
        tx.commit().await?;
        // Tell the person's phone that a grant waits for their tap (#770 P2-3).
        // The push carries only a tap id; the fragment with the request code is
        // handed out after sign-in, to this account only.
        self.push.approval_waiting(
            &person,
            format!("proxy-grant={}", code.as_str()),
            deadline,
            now,
        );
        Ok(json!({
            "request": code.as_str(),
            "approval_url": format!("{}/#proxy-grant={}", self.origin(), code.as_str()),
            "expires": deadline,
        }))
    }

    /// Show the immutable scope to the person who started it, for the app passkey prompt.
    pub(super) async fn proxy_grant_review(
        &self,
        cookie: &str,
        code: &str,
        now: i64,
    ) -> Result<Value> {
        crypto::valid_secret(code)?;
        let session = self.session(cookie, now).await?;
        if !session.people_admin {
            return Err(Error::Denied);
        }
        let request = hash(code);
        let scope: String = sqlx::query_scalar(
            "SELECT scope_json FROM credential_proxy_grants
             WHERE request_hash=? AND requester=? AND approved_at IS NULL
               AND request_deadline>MAX(?,unixepoch())",
        )
        .bind(&request)
        .bind(&session.user_id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::Denied)?;
        Ok(json!({
            "request": request,
            "user_id": session.user_id,
            "scope": serde_json::from_str::<Value>(&scope)?,
        }))
    }

    /// Approve only from a live app session and spend its exact tap in the writer transaction.
    pub(super) async fn proxy_grant_approve(
        &self,
        cookie: &str,
        code: &str,
        host_approval: Option<HostApproval>,
        device_approval: Option<DeviceApproval>,
        now: i64,
    ) -> Result<Value> {
        crypto::valid_secret(code)?;
        let session = self.session(cookie, now).await?;
        if !session.people_admin {
            return Err(Error::Denied);
        }
        // The session's device field is a display label. The proxy resolves the signing key.
        let device_approval = device_approval
            .filter(DeviceApproval::is_bounded)
            .ok_or(Error::Denied)?;
        let request = hash(code);
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        let row = sqlx::query(
            "SELECT id,requester_key_hash,proxy_node,program_node,scope_json FROM credential_proxy_grants
             WHERE request_hash=? AND requester=? AND approved_at IS NULL
               AND request_deadline>MAX(?,unixepoch())
               AND (expires_at IS NULL OR expires_at>MAX(?,unixepoch()))",
        )
        .bind(&request)
        .bind(&session.user_id)
        .bind(now)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        if self
            .proxy_operator(&mut tx, row.get("requester_key_hash"))
            .await?
            != session.user_id
        {
            return Err(Error::Denied);
        }
        require_own_node(&mut tx, &session.user_id, row.get("proxy_node")).await?;
        require_own_node(&mut tx, &session.user_id, row.get("program_node")).await?;
        require_separate_nodes(&mut tx, row.get("proxy_node"), row.get("program_node")).await?;
        let mut scope: GrantScope = serde_json::from_str(row.get("scope_json"))?;
        let identity = registered_proxy_identity(&mut tx, row.get("proxy_node")).await?;
        if scope.proxy_identity.as_deref() != Some(identity.as_str()) {
            return Err(Error::Denied);
        }
        bump_generation(&mut tx, row.get("proxy_node")).await?;
        scope.host_approval = host_approval.clone();
        scope.device_approval = Some(device_approval);
        if host_approval.is_none() {
            scope.host_decision = None;
        } else if scope.host_decision.is_none() {
            return Err(Error::Denied);
        }
        let detail = account_detail(&scope);
        let serialized_scope = serde_json::to_string(&scope)?;
        Grant::from_approval(scope).map_err(|_| Error::Invalid)?;
        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM credential_proxy_grants WHERE proxy_node=? AND approved_at IS NOT NULL
               AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>MAX(?,unixepoch()))",
        )
        .bind(row.get::<i64, _>("proxy_node"))
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        if usize::try_from(active_count).map_or(true, |count| count >= MAX_PROXY_GRANTS)
            || serialized_scope.len() > infraternal_plugin_api::MAX_ACTION_BYTES - 256
        {
            return Err(Error::Conflict);
        }
        require_tap_tx(
            &mut tx,
            &hash(cookie),
            &session.user_id,
            &TapAction::ProxyGrant {
                request,
                host_approval: host_approval.clone(),
            },
            now,
        )
        .await?;
        let id: &str = row.get("id");
        sqlx::query("UPDATE credential_proxy_grants SET approved_at=MAX(?,unixepoch()),scope_json=? WHERE id=?")
            .bind(now)
            .bind(serialized_scope)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        write_audit(
            &mut tx,
            &session.user_id,
            "secrets.proxy.approve",
            id,
            now,
            &detail,
        )
        .await?;
        if let Some(approval) = host_approval {
            let mut host_detail = detail.clone();
            host_detail["host_approval"] = serde_json::to_value(approval)?;
            write_audit(
                &mut tx,
                &session.user_id,
                "secrets.proxy.host_decision",
                id,
                now,
                &host_detail,
            )
            .await?;
        }
        tx.commit().await?;
        infraternal_plugin_secrets::proxy_policy::coordinator_changed();
        let mut receipt = detail;
        receipt["state"] = json!("pending_activation");
        receipt["grant"] = json!(id);
        Ok(receipt)
    }

    /// Let the initiating key check its request. No new credential is sent with the receipt.
    pub(super) async fn proxy_grant_result(
        &self,
        bearer: &str,
        code: &str,
        now: i64,
    ) -> Result<Value> {
        crypto::valid_secret(code)?;
        let key = hash(bearer);
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        let person = self.proxy_operator(&mut tx, &key).await?;
        let row = sqlx::query(
            "SELECT id,approved_at,revoked_at,scope_json FROM credential_proxy_grants
             WHERE request_hash=? AND requester=? AND requester_key_hash=?
               AND request_deadline>MAX(?,unixepoch())",
        )
        .bind(hash(code))
        .bind(person)
        .bind(key)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        tx.commit().await?;
        let scope: GrantScope = serde_json::from_str(row.get("scope_json"))?;
        let mut receipt = account_detail(&scope);
        if row.get::<Option<i64>, _>("revoked_at").is_some()
            || scope.expires_at.is_some_and(|expiry| expiry <= now)
        {
            receipt["state"] = json!("refused");
            receipt["message"] = json!("This grant has ended.");
        } else if row.get::<Option<i64>, _>("approved_at").is_some() {
            let id_str: &str = row.get("id");
            let id = Uuid::parse_str(id_str).map_err(|_| Error::Invalid)?;
            receipt["state"] = json!(match grant_activation(scope.proxy_node, id) {
                GrantActivation::Pending => "pending_activation",
                GrantActivation::Active => "done",
                GrantActivation::Rejected => {
                    receipt["message"] =
                        json!("The proxy refused this approval. Ask for a new approval.");
                    "refused"
                }
            });
            receipt["grant"] = json!(id_str);
            receipt["proxy_identity"] = json!(scope.proxy_identity);
            receipt["proxy_node"] = json!(scope.proxy_node);
        } else {
            receipt["state"] = json!("pending");
        }
        Ok(receipt)
    }

    /// Durably withdraw a grant, then let the caller wait for the proxy to close its replies.
    pub(super) async fn proxy_grant_revoke(
        &self,
        bearer: &str,
        id: &str,
        now: i64,
    ) -> Result<Value> {
        let id = Uuid::parse_str(id).map_err(|_| Error::Invalid)?.to_string();
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        let actor = self.proxy_operator(&mut tx, &hash(bearer)).await?;
        let (requester, proxy, account): (String, i64, i64) = sqlx::query_as(
            "SELECT requester,proxy_node,program_node FROM credential_proxy_grants WHERE id=?",
        )
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        if requester != actor {
            return Err(Error::Denied);
        }
        require_own_node(&mut tx, &actor, proxy).await?;
        require_own_node(&mut tx, &actor, account).await?;
        let revoked: Option<(i64, String)> = sqlx::query_as(
            "UPDATE credential_proxy_grants SET revoked_at=MAX(?,unixepoch())
             WHERE id=? AND approved_at IS NOT NULL AND revoked_at IS NULL RETURNING proxy_node,scope_json",
        )
        .bind(now)
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?;
        let applied_target = if let Some((node, scope)) = &revoked {
            let scope: GrantScope = serde_json::from_str(scope)?;
            let node = *node;
            let version = bump_generation(&mut tx, node).await?;
            write_audit(
                &mut tx,
                &actor,
                "secrets.proxy.revoke",
                &id,
                now,
                &account_detail(&scope),
            )
            .await?;
            Some((node, version))
        } else {
            sqlx::query_as::<_, (i64, i64)>(
                "SELECT g.proxy_node,n.generation FROM credential_proxy_grants g
                 JOIN credential_proxy_nodes n ON n.node_id=g.proxy_node
                 WHERE g.id=? AND g.revoked_at IS NOT NULL",
            )
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?
        };
        let receipt = applied_target.map_or_else(
            || json!({"revoked": false}),
            |(node, version)| json!({"revoked": true, "node": node, "generation": version}),
        );
        tx.commit().await?;
        if revoked.is_some() {
            infraternal_plugin_secrets::proxy_policy::coordinator_changed();
        }
        Ok(receipt)
    }

    /// Assign or unassign the role with a scoped operator key (D410).
    pub(super) async fn proxy_set_role(
        &self,
        bearer: &str,
        node: u64,
        assigned: bool,
        now: i64,
    ) -> Result<Value> {
        let node = checked_node(node)?;
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        let actor = self.proxy_operator(&mut tx, &hash(bearer)).await?;
        require_own_node(&mut tx, &actor, node).await?;
        let changed = if assigned {
            let eligible: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM mesh_nodes n JOIN remote_hosts h
                   ON lower(hex(h.id))=replace(n.dataplane_host,'-','')
                 WHERE n.id=? AND h.mode='rootful'
                   AND NOT EXISTS (SELECT 1 FROM credential_proxy_grants g
                   WHERE g.program_node=n.id AND g.approved_at IS NOT NULL))",
            )
            .bind(node)
            .fetch_one(&mut *tx)
            .await?;
            if !eligible {
                return Err(Error::Denied);
            }
            sqlx::query(
                "INSERT INTO credential_proxy_nodes (node_id) VALUES (?) ON CONFLICT(node_id)
                 DO UPDATE SET active=1,generation=generation+1 WHERE active=0",
            )
            .bind(node)
            .execute(&mut *tx)
            .await?
            .rows_affected()
        } else {
            sqlx::query("UPDATE credential_proxy_nodes SET active=0,generation=generation+1,tls_identity=NULL WHERE node_id=? AND active=1")
                .bind(node)
                .execute(&mut *tx)
                .await?
                .rows_affected()
        };
        if changed != 0 {
            if !assigned {
                // A later assignment starts with a new set of approvals.
                sqlx::query(
                    "UPDATE credential_proxy_grants SET revoked_at=MAX(?,unixepoch())
                     WHERE proxy_node=? AND approved_at IS NOT NULL AND revoked_at IS NULL",
                )
                .bind(now)
                .bind(node)
                .execute(&mut *tx)
                .await?;
                sqlx::query("DELETE FROM credential_proxy_grants WHERE proxy_node=? AND approved_at IS NULL")
                    .bind(node).execute(&mut *tx).await?;
            }
            let action = if assigned {
                "secrets.proxy.mark"
            } else {
                "secrets.proxy.unmark"
            };
            write_audit(&mut tx, &actor, action, &node.to_string(), now, &json!({})).await?;
        }
        let generation: Option<i64> =
            sqlx::query_scalar("SELECT generation FROM credential_proxy_nodes WHERE node_id=?")
                .bind(node)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        if changed != 0 {
            infraternal_plugin_secrets::proxy_policy::coordinator_changed();
        }
        Ok(json!({"assigned":assigned,"changed":changed != 0,"generation":generation}))
    }

    /// Check the initiating scoped key and the operator's role in the same transaction.
    async fn proxy_operator(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        key_hash: &str,
    ) -> Result<String> {
        let person = self
            .api_authorize_key_hash_tx(tx, key_hash, SCOPE, None)
            .await?
            .ok_or(Error::Denied)?;
        let allowed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL AND (owner=1 OR admin=1))",
        ).bind(&person).fetch_one(&mut **tx).await?;
        if !allowed {
            return Err(Error::Denied);
        }
        Ok(person)
    }
}

/// Convert a live mesh ID without folding large input onto another node.
fn checked_node(node: u64) -> Result<i64> {
    i64::try_from(node)
        .ok()
        .filter(|node| *node > 0)
        .ok_or(Error::Invalid)
}

/// Community operators can manage only their own enrolled machines (D433).
async fn require_own_node(tx: &mut Transaction<'_, Sqlite>, actor: &str, node: i64) -> Result<()> {
    let host: Option<String> =
        sqlx::query_scalar::<_, Option<String>>("SELECT dataplane_host FROM mesh_nodes WHERE id=?")
            .bind(node)
            .fetch_optional(&mut **tx)
            .await?
            .flatten();
    let host = host
        .and_then(|value| Uuid::parse_str(&value).ok())
        .ok_or(Error::Denied)?;
    let owned: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM remote_hosts WHERE id=? AND owner_id=?
         AND device_approved=1 AND revoked_at IS NULL AND mode IN ('rootful','rootless'))",
    )
    .bind(host.as_bytes().as_slice())
    .bind(actor)
    .fetch_one(&mut **tx)
    .await?;
    if !owned {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Bind the draft to the public identity registered by its authenticated proxy node.
async fn registered_proxy_identity(tx: &mut Transaction<'_, Sqlite>, proxy: i64) -> Result<String> {
    sqlx::query_scalar(
        "SELECT tls_identity FROM credential_proxy_nodes
         WHERE node_id=? AND active=1 AND tls_identity IS NOT NULL",
    )
    .bind(proxy)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::Conflict)
}

/// Require an assigned target, and an existing caller that holds no proxy role.
async fn require_separate_nodes(
    tx: &mut Transaction<'_, Sqlite>,
    proxy: i64,
    account: i64,
) -> Result<()> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM credential_proxy_nodes WHERE node_id=? AND active=1)
           AND EXISTS(SELECT 1 FROM mesh_nodes n WHERE n.id=? AND
             NOT EXISTS(SELECT 1 FROM credential_proxy_nodes r WHERE r.node_id=n.id))",
    )
    .bind(proxy)
    .bind(account)
    .fetch_one(&mut **tx)
    .await?;
    if !allowed {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Keep role and grant updates ordered for the proxy's applied acknowledgment.
async fn bump_generation(tx: &mut Transaction<'_, Sqlite>, node: i64) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "UPDATE credential_proxy_nodes SET generation=generation+1 WHERE node_id=? RETURNING generation",
    ).bind(node).fetch_one(&mut **tx).await?)
}

/// Public identity shared by approval receipts and audit events.
fn account_detail(scope: &GrantScope) -> Value {
    json!({
        "account_name": scope.account.name,
        "uid": scope.account.uid,
        "node_name": scope.account.node_name,
        "program_node": scope.account.node,
        "key_name": scope.key_name,
    })
}

/// Record the authority change alongside the state change, with no proof or credentials.
async fn write_audit(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    action: &str,
    id: &str,
    now: i64,
    detail: &Value,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
         VALUES (?,?,?,0,MAX(?,unixepoch()),?)",
    )
    .bind(actor)
    .bind(action)
    .bind(id)
    .bind(now)
    .bind(detail.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}
