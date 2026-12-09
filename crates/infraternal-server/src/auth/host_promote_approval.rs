//! Exact approval for moving a host's infraternal agent to the system service from its own
//! terminal (#795, D274, D376, D427).
//!
//! `infraternal agent move-to-system` asks with a scoped `hosts:write` key. The request is filed
//! in the shared approval store and the owner approves that exact host with a passkey through
//! the link the terminal shows. The approval begins the existing promotion with the approver's
//! session, and only this module builds the [`super::super::PromotionApproval`] bound to the new
//! attempt. The terminal then reads the attempt's one-use seal key from the receipt, and
//! `crate::host_promotion_cli` spends the approval with the sealed password.

use super::{
    ApprovalSource, Auth, Command, Error, PeopleCommands, Result, State, Value, hash, json,
};
use crate::auth::VerifiedPasskey;
use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroizing;

/// The terminal's promotion action, for the audit and the receipt scope.
pub(crate) const HOST_PROMOTE_ACTION: &str = infraternal_plugin_remote::PROMOTE.id;

/// What the requester asked for, captured before anyone approves.
#[derive(Clone, Serialize)]
pub(crate) struct HostPromoteIntent {
    /// Canonical ID of the host whose user service moves.
    pub(crate) host: Uuid,
    /// Server-resolved label shown in the browser review.
    pub(crate) name: String,
}

impl HostPromoteIntent {
    /// Review facts from the immutable command that will begin the promotion.
    pub(super) fn review(&self) -> Value {
        json!({
            "kind": HOST_PROMOTE_ACTION,
            "host_id": self.host,
            "host": self.name,
            "effect": "Its infraternal agent moves from a user service to the system service and keeps the host's identity. The password for sudo, doas or su is typed on the host, sealed so the server cannot read it.",
        })
    }
}

/// The requester must own the exact host, live, to ask for its move.
struct OwnsLiveHost(Uuid);

impl infraternal_plugin_api::authority::Grant for OwnsLiveHost {
    /// Check the target's current ownership in the gate's writer transaction.
    fn held<'a>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'static, sqlx::Sqlite>,
        person: &'a str,
    ) -> infraternal_plugin_api::Operation<
        'a,
        std::result::Result<bool, infraternal_plugin_api::authority::Refusal>,
    > {
        Box::pin(async move {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM remote_hosts WHERE id=? AND owner_id=? AND revoked_at IS NULL)",
            )
            .bind(self.0.as_bytes().as_slice())
            .bind(person)
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| infraternal_plugin_api::authority::Refusal::Unavailable)
        })
    }
}

impl PeopleCommands {
    /// Admit a scoped key's request to move `host` and file it for the owner's exact approval.
    /// Returns the challenge event with the approval link and the short code.
    pub(in crate::auth) async fn start_host_promote(
        &self,
        auth: &Auth,
        bearer: &str,
        host: Uuid,
        source: ApprovalSource,
        now: i64,
    ) -> Result<Value> {
        use crate::action_authority::{Caller, Gate};
        use infraternal_plugin_api::authority::{ActionCall, Challenge, Refusal};
        let key = hash(bearer);
        let (person, device) = auth.api_authorize_context(&key, "hosts:write").await?;
        let (hostname, os): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT h.hostname,COALESCE(h.reported_os,h.device_os) FROM remote_hosts h
             JOIN users u ON u.id=h.owner_id
             WHERE h.id=? AND h.owner_id=? AND h.revoked_at IS NULL AND u.removed_at IS NULL",
        )
        .bind(host.as_bytes().as_slice())
        .bind(&person)
        .fetch_optional(&auth.pool)
        .await?
        .ok_or(Error::Denied)?;
        let name = crate::remote_inventory::host_display_name(
            host,
            "",
            hostname.as_deref(),
            os.as_deref(),
        );
        let descriptor = infraternal_plugin_remote::PROMOTE;
        let action = descriptor.with_api_access(descriptor.api_scope, true);
        let gate = Gate {
            admin_window: auth.admin_window.clone(),
            pool: auth.pool.clone(),
            surface: source.surface,
            caller: Caller::Key {
                auth: Box::new(auth.clone()),
                person: person.clone(),
                key_hash: key.clone(),
            },
            refusal: std::sync::Arc::default(),
        };
        match gate
            .admit(&ActionCall {
                action,
                target: Some(host.to_string()),
                grant: &OwnsLiveHost(host),
            })
            .await
        {
            Err(Refusal::Challenge(challenge @ Challenge::APPROVE_ACTION)) => {
                let intent = HostPromoteIntent { host, name };
                let delivery = self
                    .issue(
                        auth,
                        key,
                        person,
                        device,
                        Command::HostPromote { intent },
                        source,
                        now,
                    )
                    .await?;
                Ok(serde_json::to_value(
                    delivery.challenge(descriptor.id, challenge),
                )?)
            }
            _ => Err(Error::Denied),
        }
    }

    /// Spend the owner's tap: begin the promotion with the approving session and hand the
    /// attempt, its seal key and the bound approval to the terminal that asked.
    ///
    /// The receipt the terminal reads carries the promotion's own answer: an attempt with its
    /// `sealKey`, or an outcome such as `terminals` or `locked` that ends the request.
    pub(super) async fn approve_host_promote(
        &self,
        auth: &Auth,
        cli: &crate::host_promotion_cli::CliPromotions,
        token: &str,
        request: &str,
        verified: VerifiedPasskey,
        now: i64,
    ) -> Result<Value> {
        let session = auth.session(token, now).await?;
        if !session.owner {
            return Err(Error::Denied);
        }
        let request = hash(request);
        let (intent, grant) = {
            let mut pending = self.0.lock().await;
            let entry = pending
                .get_mut(&request)
                .filter(|entry| entry.pending_for(&session, now))
                .ok_or(Error::Denied)?;
            let Command::HostPromote { intent } = &entry.command else {
                return Err(Error::Denied);
            };
            entry.state.advance(State::Running)?;
            (intent.clone(), entry.grant.clone())
        };
        let session_hash = hash(token);
        let mut value = cli
            .promotions()
            .begin(&session_hash, intent.host, now)
            .await
            .unwrap_or_else(|_| json!({"outcome": "unavailable"}));
        if let Some(attempt) = value["attempt"]
            .as_str()
            .and_then(|attempt| Uuid::parse_str(attempt).ok())
        {
            let expires = value["expires"].as_i64().unwrap_or(now);
            let approval = super::super::PromotionApproval {
                attempt,
                passkey: verified,
            };
            if cli
                .hold(
                    request.clone(),
                    grant.key.clone(),
                    grant.person.clone(),
                    session_hash.clone(),
                    approval,
                    expires,
                    now,
                )
                .is_err()
            {
                let _ = cli.promotions().cancel(&session_hash, attempt, now).await;
                value = json!({"outcome": "busy"});
            }
        }
        value["host_id"] = json!(intent.host);
        let receipt = json!({
            "id": request, "state": "done", "action": HOST_PROMOTE_ACTION,
            "target": grant.target, "outcome": "success", "value": value,
        });
        grant
            .audit(&auth.pool, "approval.run", &grant.target, now)
            .await?;
        if let Some(entry) = self.0.lock().await.get_mut(&request) {
            entry
                .state
                .advance(State::Finished(Zeroizing::new(receipt.to_string())))?;
        }
        auth.join_approval_changes.publish(&request, None);
        Ok(json!({"ok": true}))
    }
}
