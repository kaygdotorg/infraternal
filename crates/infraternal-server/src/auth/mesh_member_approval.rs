//! Mesh deletion enters the common approval store and rechecks the exact member at commit.
use super::{
    ApprovalSource, Auth, Command, CommandGrant, Error, PeopleCommands, Result, State, Value, hash,
};
use crate::auth::VerifiedPasskey;
use infraternal_plugin_api::{
    Operation,
    authority::{ActionCall, Challenge, ChallengeEvent, Refusal, Surface},
};
use infraternal_plugin_mesh::{
    api::{ManageMeshMember, MeshApiError, MeshDeletionApproval, MeshDeletionTarget, MeshService},
    descriptor::DELETE_NODE,
};
use sqlx::{Sqlite, Transaction};

/// The only production proof that the Mesh member writer accepts.
struct ApprovedMemberDeletion {
    target: MeshDeletionTarget,
    grant: CommandGrant,
    approver: String,
    verified: VerifiedPasskey,
}

impl MeshDeletionApproval for ApprovedMemberDeletion {
    /// The writer gets its member and account from the approved request.
    fn target(&self) -> (&str, &MeshDeletionTarget) {
        (&self.grant.person, &self.target)
    }

    /// Recheck both sessions and the passkey under the Mesh writer lock.
    fn authorize<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        now: i64,
    ) -> Operation<'a, std::result::Result<(), MeshApiError>> {
        Box::pin(async move {
            let person = &self.grant.person;
            for token in [&self.grant.key, &self.approver] {
                super::super::require_live_session_tx(tx, token, person, now)
                    .await
                    .map_err(|_| MeshApiError::Denied)?;
            }
            let live: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE user_id=? AND id=?)
                   AND ?>MAX(?,unixepoch()) AND ?>MAX(?,unixepoch())",
            )
            .bind(person)
            .bind(self.verified.credential())
            .bind(self.grant.expires)
            .bind(now)
            .bind(self.verified.expires())
            .bind(now)
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| MeshApiError::Storage)?;
            if !live || self.verified.user() != person {
                return Err(MeshApiError::Denied);
            }
            for phase in ["approval.approved", "approval.run"] {
                self.grant
                    .audit(&mut **tx, phase, &self.grant.target, now)
                    .await
                    .map_err(|_| MeshApiError::Storage)?;
            }
            Ok(())
        })
    }
}

impl Auth {
    /// Admit a signed-in Mesh call and bind its resolved member to a passkey request.
    pub(crate) async fn request_mesh_member_deletion(
        &self,
        service: MeshService,
        token: &str,
        node: u64,
        address: Option<std::net::IpAddr>,
        now: i64,
    ) -> std::result::Result<ChallengeEvent<'static>, Refusal> {
        use crate::action_authority::{Caller, Gate};
        let session = self
            .session(token, now)
            .await
            .map_err(|_| Refusal::NotPermitted)?;
        let key = hash(token);
        let gate = Gate {
            pool: self.pool.clone(),
            surface: Surface::Web,
            caller: Caller::Session {
                person: session.user_id.clone(),
                token_hash: key.clone(),
            },
            refusal: std::sync::Arc::default(),
        };
        let challenge = match gate
            .admit(&ActionCall {
                action: DELETE_NODE,
                target: Some(node.to_string()),
                grant: &ManageMeshMember(node),
            })
            .await
        {
            Err(Refusal::Challenge(challenge @ Challenge::APPROVE_ACTION)) => challenge,
            Err(error) => return Err(error),
            Ok(_) => return Err(Refusal::NotPermitted),
        };
        let intent = service
            .preview_member_deletion(&session.user_id, node)
            .await
            .map_err(|error| {
                if error == MeshApiError::Storage {
                    Refusal::Unavailable
                } else {
                    Refusal::NotPermitted
                }
            })?;
        let delivery = self
            .action_approvals
            .issue(
                self,
                key,
                session.user_id,
                session.device,
                Command::MeshMemberRemove {
                    intent,
                    mesh: std::sync::Arc::new(service),
                },
                ApprovalSource {
                    address,
                    surface: Surface::Web,
                },
                now,
            )
            .await
            .map_err(|error| match error {
                Error::Denied | Error::Throttled => Refusal::NotPermitted,
                _ => Refusal::Unavailable,
            })?;
        Ok(delivery.challenge(DELETE_NODE.id, challenge))
    }
}

impl PeopleCommands {
    /// Consume the request once and let only the approved Mesh writer make the change.
    pub(super) async fn approve_mesh_member(
        &self,
        auth: &Auth,
        token: &str,
        request: &str,
        verified: VerifiedPasskey,
        now: i64,
    ) -> Result<Value> {
        let session = auth.session(token, now).await?;
        let request = hash(request);
        let (mesh, proof) = {
            let mut pending = self.0.lock().await;
            let entry = pending
                .get_mut(&request)
                .filter(|entry| {
                    entry.grant.person == session.user_id
                        && entry.grant.expires > now
                        && matches!(entry.state, State::Pending)
                })
                .ok_or(Error::Denied)?;
            let Command::MeshMemberRemove { intent, mesh } = &entry.command else {
                return Err(Error::Denied);
            };
            entry.state = State::Running;
            let proof = ApprovedMemberDeletion {
                target: intent.clone(),
                grant: entry.grant.clone(),
                approver: hash(token),
                verified,
            };
            (std::sync::Arc::clone(mesh), proof)
        };
        let store = self.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            let result = mesh.delete_approved_member(&proof, now).await;
            if result.is_err() {
                proof
                    .grant
                    .audit(&auth.pool, "approval.refused", &proof.grant.target, now)
                    .await?;
            }
            store.0.lock().await.remove(&request);
            auth.join_approval_changes.publish(&request, None);
            match result {
                Ok(revision) => Ok(serde_json::json!({"ok": true, "revision": revision})),
                Err(MeshApiError::Conflict) => Err(Error::Conflict),
                Err(_) => Err(Error::Denied),
            }
        })
        .await
        .map_err(|_| Error::Denied)?
    }
}
