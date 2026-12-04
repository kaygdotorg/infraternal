//! Mesh deletion enters the common approval store and rechecks the exact member at commit.
use super::{
    ApprovalSource, Auth, Command, CommandGrant, Error, PeopleCommands, Result, State, Value, hash,
};
use crate::{auth::VerifiedPasskey, plugins::MeshApprovalRuntime};
use infraternal_plugin_api::{
    Operation,
    authority::{ActionCall, Challenge, ChallengeEvent, Refusal, Surface},
};
use infraternal_plugin_mesh::{
    api::{ManageMeshMember, MeshApiError, MeshDeletionApproval, MeshDeletionTarget},
    descriptor::DELETE_NODE,
};
use sqlx::{Sqlite, Transaction};

/// The only production proof that the Mesh member writer accepts.
struct ApprovedMemberDeletion {
    mesh: std::sync::Arc<MeshApprovalRuntime>,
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

    /// Hold the issuing generation until SQLite commits and watchers see it.
    fn commit_guard(&self) -> infraternal_plugin_mesh::api::MeshDeletionCommit<'_> {
        Box::pin(async {
            self.mesh
                .commit_guard()
                .await
                .map(Some)
                .ok_or(MeshApiError::Denied)
        })
    }

    /// Recheck both sessions and the passkey under the Mesh writer lock.
    fn authorize<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        now: i64,
    ) -> Operation<'a, std::result::Result<(), MeshApiError>> {
        Box::pin(async move {
            let person = &self.grant.person;
            super::super::require_live_session_tx(tx, &self.grant.key, person, now)
                .await
                .map_err(|_| MeshApiError::Denied)?;
            self.grant
                .authorize_approver(tx, &self.approver, &self.verified, now)
                .await
                .map_err(|_| MeshApiError::Denied)?;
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
        mesh: MeshApprovalRuntime,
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
            admin_window: self.admin_window.clone(),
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
        let intent = mesh
            .service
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
                    mesh: std::sync::Arc::new(mesh),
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
        let proof = {
            let mut pending = self.0.lock().await;
            let entry = pending
                .get_mut(&request)
                .filter(|entry| entry.pending_for(&session, now))
                .ok_or(Error::Denied)?;
            let Command::MeshMemberRemove { intent, mesh } = &entry.command else {
                return Err(Error::Denied);
            };
            entry.state.advance(State::Running)?;
            ApprovedMemberDeletion {
                mesh: std::sync::Arc::clone(mesh),
                target: intent.clone(),
                grant: entry.grant.clone(),
                approver: hash(token),
                verified,
            }
        };
        let store = self.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            let result = proof.mesh.service.delete_approved_member(&proof, now).await;
            store
                .settle_run(&auth, &proof.grant, result.is_err(), None, now)
                .await?;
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
