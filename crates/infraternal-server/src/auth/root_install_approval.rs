//! Run one owner-approved root install through the same pending request and receipt store.

use super::{
    ApprovalDelivery, ApprovalSource, Auth, Command, Error, PeopleCommands, ROOT_ACTION,
    ROOT_SCOPE, Result, State, hash,
};

/// Result of checking a scoped root install at the bootstrap boundary.
#[cfg(feature = "ssh")]
pub(crate) enum RootDecision {
    /// The stored request still needs the owner passkey.
    Needed(ApprovalDelivery),
    /// The checked request was consumed for its one run.
    Run(RootClaim),
}

/// Durable binding of the approved request to the runner's one batch identity.
pub(crate) struct RootClaim {
    /// One-way request ID for recording the terminal receipt.
    pub(crate) request: String,
    /// Attempt ID assigned before starting the SSH runner.
    pub(crate) attempt: uuid::Uuid,
}

impl PeopleCommands {
    /// Claim the owner tap for the same key and complete typed target.
    #[cfg(feature = "ssh")]
    pub(in crate::auth) async fn admit_root(
        &self,
        auth: &Auth,
        identity: &crate::api_actions::AuthorizedKey,
        target: &infraternal_plugin_ssh::model::Target,
        source: ApprovalSource,
        resume: Option<&str>,
        now: i64,
    ) -> Result<RootDecision> {
        let command = root_command(target)?;
        let argument_hash = Self::arguments(&command)?;
        let resume = resume.map(hash);
        let mut pending = self.0.lock().await;
        if let Some(entry) = pending.values_mut().find(|entry| {
            entry.grant.key == identity.key_id
                && entry.grant.person == identity.person_id
                && entry.argument_hash == argument_hash
                && resume
                    .as_ref()
                    .is_none_or(|request| entry.grant.request == *request)
                && (entry.grant.expires > now || matches!(entry.state, State::Running))
        }) {
            let State::RootApproved {
                session_hash,
                passkey,
            } = &entry.state
            else {
                return if matches!(entry.state, State::Pending) {
                    Ok(RootDecision::Needed(Self::approval_needed(
                        auth,
                        &entry.link_code,
                        entry.grant.action,
                        entry.grant.expires,
                    )))
                } else {
                    Err(Error::Conflict)
                };
            };
            let mut tx = auth.pool.begin_with("BEGIN IMMEDIATE").await?;
            let person = &entry.grant.person;
            super::super::require_live_session_tx(&mut tx, session_hash, person, now).await?;
            let qualified: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM users u JOIN passkeys p ON p.user_id=u.id
                 WHERE u.id=? AND u.owner=1 AND u.removed_at IS NULL AND p.id=?)
                 AND ?>MAX(?,unixepoch()) AND ?>MAX(?,unixepoch())",
            )
            .bind(person)
            .bind(passkey.credential())
            .bind(entry.grant.expires)
            .bind(now)
            .bind(passkey.expires())
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            if !qualified
                || auth
                    .api_authorize_key_hash_tx(&mut tx, &identity.key_id, ROOT_SCOPE, None)
                    .await?
                    .as_deref()
                    != Some(person)
            {
                return Err(Error::Denied);
            }
            let claim = RootClaim {
                request: entry.grant.request.clone(),
                attempt: uuid::Uuid::new_v4(),
            };
            let destination = destination(target)?;
            let destination_id = destination_id(destination)?;
            let detail = serde_json::json!({
                "key":entry.grant.key, "action":ROOT_ACTION, "target":destination,
                "mode":"root", "attempt":claim.attempt, "argument_hash":entry.argument_hash,
                "destination_id":destination_id,
                "expires":entry.grant.expires,
            });
            let claimed = sqlx::query(
                "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
                 SELECT ?,'approval.claimed',?,0,MAX(?,unixepoch()),?
                 WHERE NOT EXISTS(SELECT 1 FROM mesh_audit a
                  WHERE a.user_id=? AND a.action='approval.claimed'
                   AND json_extract(a.detail_json,'$.destination_id')=?
                   AND NOT EXISTS(SELECT 1 FROM mesh_audit r WHERE r.user_id=a.user_id
                    AND r.resource=a.resource AND r.action IN ('approval.run','approval.refused')))",
            ).bind(person).bind(&claim.request).bind(now).bind(detail.to_string())
             .bind(person).bind(&destination_id)
             .execute(&mut *tx).await?.rows_affected();
            if claimed != 1 {
                return Err(Error::Conflict);
            }
            tx.commit().await?;
            entry.state = State::Running;
            return Ok(RootDecision::Run(claim));
        }
        drop(pending);
        if resume.is_some() {
            return Err(Error::Denied);
        }
        auth.request_scoped_root_install(identity, target, source.address, source.surface, now)
            .await
            .map(RootDecision::Needed)
    }

    /// Issue the link for an already checked root intent. Proof and claim are separate.
    pub(in crate::auth) async fn issue_root(
        &self,
        auth: &Auth,
        identity: &crate::api_actions::AuthorizedKey,
        target: &infraternal_plugin_ssh::model::Target,
        source: ApprovalSource,
        now: i64,
    ) -> Result<ApprovalDelivery> {
        let command = root_command(target)?;
        let person = auth
            .api_authorize_key_hash(&identity.key_id, ROOT_SCOPE)
            .await?;
        let owner: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND owner=1 AND removed_at IS NULL)",
        )
        .bind(&person)
        .fetch_one(&auth.pool)
        .await?;
        if !owner || person != identity.person_id {
            return Err(Error::Denied);
        }
        self.issue(
            auth,
            identity.key_id.clone(),
            person,
            identity.device.clone(),
            command,
            source,
            now,
        )
        .await
    }

    /// Only the original live owner can attach a verified proof to a root request.
    #[cfg(feature = "ssh")]
    pub(super) async fn approve_root(
        &self,
        auth: &Auth,
        token: &str,
        request: &str,
        passkey: super::super::VerifiedPasskey,
        now: i64,
    ) -> Result<()> {
        let session = auth.session(token, now).await?;
        let mut pending = self.0.lock().await;
        let entry = pending
            .get_mut(&hash(request))
            .filter(|entry| {
                session.owner
                    && session.user_id == entry.grant.person
                    && passkey.user() == entry.grant.person
                    && entry.grant.expires > now
                    && entry.grant.action == ROOT_ACTION
                    && matches!(entry.state, State::Pending)
            })
            .ok_or(Error::Denied)?;
        let session_hash = hash(token);
        let mut tx = auth.pool.begin_with("BEGIN IMMEDIATE").await?;
        super::super::require_live_session_tx(&mut tx, &session_hash, &entry.grant.person, now)
            .await?;
        if auth
            .api_authorize_key_hash_tx(&mut tx, &entry.grant.key, ROOT_SCOPE, None)
            .await?
            .as_deref()
            != Some(entry.grant.person.as_str())
        {
            return Err(Error::Denied);
        }
        entry
            .grant
            .audit(&mut *tx, "approval.approved", &entry.grant.target, now)
            .await?;
        tx.commit().await?;
        entry.state = State::RootApproved {
            session_hash,
            passkey,
        };
        auth.join_approval_changes.publish(&hash(request), None);
        Ok(())
    }

    /// Save the runner's terminal outcome independently of a waiting client.
    #[cfg(feature = "ssh")]
    pub(in crate::auth) async fn finish_root(
        &self,
        auth: &Auth,
        request: &str,
        succeeded: bool,
        now: i64,
    ) -> Result<()> {
        let phase = if succeeded {
            "approval.run"
        } else {
            "approval.refused"
        };
        let mut pending = self.0.lock().await;
        sqlx::query(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
             SELECT user_id,?,resource,0,MAX(?,unixepoch()),detail_json
             FROM mesh_audit a WHERE action='approval.claimed' AND resource=?
              AND NOT EXISTS(SELECT 1 FROM mesh_audit r WHERE r.user_id=a.user_id
                AND r.resource=a.resource AND r.action IN ('approval.run','approval.refused'))",
        )
        .bind(phase)
        .bind(now)
        .bind(request)
        .execute(&auth.pool)
        .await?;
        // The durable row remains after a disconnect or process restart.
        pending.remove(request);
        auth.join_approval_changes.publish(request, None);
        Ok(())
    }
}

/// Validate one explicit root target before deriving its canonical binding.
fn root_command(target: &infraternal_plugin_ssh::model::Target) -> Result<Command> {
    use infraternal_plugin_ssh::model::{InstallMode, TargetAddress};
    target.validate().map_err(|_| Error::Invalid)?;
    if target.mode != InstallMode::Root
        || target.credential.is_some()
        || !matches!(&target.address, TargetAddress::Manual(_))
    {
        return Err(Error::Invalid);
    }
    Ok(Command::RootInstall {
        target: target.clone(),
    })
}

/// The reviewed SSH address, with no credential material.
fn destination(target: &infraternal_plugin_ssh::model::Target) -> Result<&str> {
    match &target.address {
        infraternal_plugin_ssh::model::TargetAddress::Manual(address) => Ok(address),
        infraternal_plugin_ssh::model::TargetAddress::Discovered(_) => Err(Error::Invalid),
    }
}

/// Compare the SSH host across retries and preserve explicit port selection.
fn destination_id(address: &str) -> Result<String> {
    let destination =
        infraternal_plugin_ssh::model::Destination::parse(address).map_err(|_| Error::Invalid)?;
    let host = destination.host().parse::<std::net::IpAddr>().map_or_else(
        |_| destination.host().to_ascii_lowercase(),
        |address| address.to_string(),
    );
    Ok(serde_json::to_string(&(host, destination.port()))?)
}
