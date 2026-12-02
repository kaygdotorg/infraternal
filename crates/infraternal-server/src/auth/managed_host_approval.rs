//! Exact approval for a managed host deletion (D427).
//!
//! The immutable intent is stored with the other action approvals. Only this
//! module can create the proof that the managed removal writer accepts.

use super::{
    ApprovalDelivery, ApprovalSource, Auth, Command, CommandGrant, Error, PeopleCommands, Result,
    State, Value, hash,
};
use crate::auth::VerifiedPasskey;
use serde::Serialize;
use sqlx::{Sqlite, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

/// The managed deletion action, for every requester surface.
pub(crate) const HOST_REMOVE_ACTION: &str = infraternal_plugin_remote::REMOVE.id;

/// Authority that requested a managed deletion before someone approved it.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HostRemoveActor {
    /// The original browser session must still be live at the write.
    Session,
    /// The original scoped key must still be live at the write.
    Key {
        /// The dry-run adapter's audit row that this write completes.
        audit_id: i64,
    },
}

/// Facts captured when the caller confirmed the named removal.
#[derive(Clone, Serialize)]
pub(crate) struct HostRemoveIntent {
    /// Canonical ID of the host that will lose access.
    pub(crate) host: Uuid,
    /// Server-resolved label shown in the browser review.
    pub(crate) name: String,
    /// Whether cleanup should remove the infraternal installation and its data.
    pub(crate) uninstall: bool,
    /// The original actor's kind. The grant carries its one-way identity.
    pub(crate) actor: HostRemoveActor,
}

impl HostRemoveIntent {
    /// Review facts from the immutable command that will reach the writer.
    pub(super) fn review(&self) -> Value {
        serde_json::json!({
            "kind": HOST_REMOVE_ACTION,
            "host_id": self.host,
            "host": self.name,
            "uninstall": self.uninstall,
            "effect": if self.uninstall {
                "The host loses access. Its infraternal agent, service and data are removed."
            } else {
                "The host loses access. Its local infraternal installation stays on the machine."
            },
        })
    }
}

/// An owned, one-use proof constructed only after claiming the shared ceremony.
pub(crate) struct ApprovedHostRemoval {
    intent: HostRemoveIntent,
    grant: CommandGrant,
    approver: String,
    verified: VerifiedPasskey,
}

impl ApprovedHostRemoval {
    /// Recover the exact host, uninstall choice and requesting account for the writer.
    pub(crate) fn target(&self) -> (Uuid, bool, &str, i64) {
        (
            self.intent.host,
            self.intent.uninstall,
            &self.grant.person,
            self.grant.expires,
        )
    }

    /// Recheck actor, approver, credential and exact host under the writer lock.
    pub(crate) async fn authorize(
        &self,
        auth: &Auth,
        tx: &mut Transaction<'_, Sqlite>,
        now: i64,
    ) -> Result<Option<i64>> {
        let person = self.grant.person.as_str();
        super::super::require_live_session_tx(tx, &self.approver, person, now).await?;
        let audit_id = match self.intent.actor {
            HostRemoveActor::Session => {
                super::super::require_live_session_tx(tx, &self.grant.key, person, now).await?;
                None
            }
            HostRemoveActor::Key { audit_id } => {
                if auth
                    .api_authorize_key_hash_tx(tx, &self.grant.key, "hosts:write", None)
                    .await?
                    .as_deref()
                    != Some(person)
                {
                    return Err(Error::Denied);
                }
                Some(audit_id)
            }
        };
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM remote_hosts h JOIN users u ON u.id=h.owner_id
               JOIN passkeys p ON p.user_id=u.id
             WHERE h.id=? AND u.id=? AND u.removed_at IS NULL AND h.revoked_at IS NULL
               AND p.id=?) AND ?>MAX(?,unixepoch()) AND ?>MAX(?,unixepoch())",
        )
        .bind(self.intent.host.as_bytes().as_slice())
        .bind(person)
        .bind(self.verified.credential())
        .bind(self.grant.expires)
        .bind(now)
        .bind(self.verified.expires())
        .bind(now)
        .fetch_one(&mut **tx)
        .await?;
        if !live || self.verified.user() != person {
            return Err(Error::Denied);
        }
        self.grant
            .audit(&mut **tx, "approval.approved", &self.grant.target, now)
            .await?;
        Ok(audit_id)
    }

    /// Keep a safe receipt in the same transaction that records the revocation intent.
    pub(crate) async fn record_run(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        now: i64,
    ) -> Result<()> {
        self.grant
            .audit(&mut **tx, "approval.run", &self.grant.target, now)
            .await
    }
}

impl PeopleCommands {
    /// Add a reviewed host intent to the shared request and proof store.
    pub(in crate::auth) async fn issue_host_remove(
        &self,
        auth: &Auth,
        identity: String,
        person: String,
        device: String,
        intent: HostRemoveIntent,
        source: ApprovalSource,
        now: i64,
    ) -> Result<ApprovalDelivery> {
        self.issue(
            auth,
            identity,
            person,
            device,
            Command::HostRemove { intent },
            source,
            now,
        )
        .await
    }

    /// Claim only the stored intent. Browser data cannot replace the host or its disposition.
    pub(super) async fn approve_host_remove(
        &self,
        auth: &Auth,
        removal: &crate::remote_removal::Removal,
        token: &str,
        request: &str,
        verified: VerifiedPasskey,
        now: i64,
    ) -> Result<Value> {
        let session = auth.session(token, now).await?;
        let request = hash(request);
        let proof = {
            let mut pending = self.0.lock().await;
            let entry = pending
                .get_mut(&request)
                .filter(|entry| {
                    entry.grant.person == session.user_id
                        && entry.grant.expires > now
                        && matches!(entry.state, State::Pending)
                })
                .ok_or(Error::Denied)?;
            let Command::HostRemove { intent } = &entry.command else {
                return Err(Error::Denied);
            };
            entry.state = State::Running;
            ApprovedHostRemoval {
                intent: intent.clone(),
                grant: entry.grant.clone(),
                approver: hash(token),
                verified,
            }
        };
        let service = self.clone();
        let removal = removal.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            let grant = proof.grant.clone();
            let result = removal.apply_approval(proof, now).await;
            if result.is_err() {
                grant
                    .audit(&auth.pool, "approval.refused", &grant.target, now)
                    .await?;
            }
            let mut pending = service.0.lock().await;
            if let (Some(entry), Ok(value)) = (pending.get_mut(&request), &result) {
                let result = serde_json::json!({"state":"done","value":value});
                entry.state = State::Finished(Zeroizing::new(result.to_string()));
            } else {
                pending.remove(&request);
            }
            auth.join_approval_changes.publish(&request, None);
            result
        })
        .await
        .map_err(|_| Error::Denied)?
    }
}
