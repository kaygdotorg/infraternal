//! Scoped action requests and receipts. The browser verifies one tap for each immutable request.
use super::{
    Auth, CEREMONY, Error, Result, Value, hash, json,
    people::{CommandGrant, PeopleRefusal, Role},
    people_removal::PeopleRemoval,
    random,
};
use serde::Deserialize;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// The same request store binds managed-host deletion to its shared writer.
#[path = "managed_host_approval.rs"]
mod managed_host;
pub(crate) use managed_host::{ApprovedHostRemoval, HostRemoveActor, HostRemoveIntent};

/// Moving a host to the system service from its terminal uses the same request store (#795).
#[cfg(all(feature = "ssh", feature = "remote"))]
#[path = "host_promote_approval.rs"]
mod host_promote;

/// Mesh membership removal uses the same one-time passkey and audit.
#[cfg(feature = "mesh")]
#[path = "mesh_member_approval.rs"]
mod mesh_member;

/// Limit temporary requests per administrator, regardless of the number of keys they hold.
const PER_PERSON: usize = 2;
/// Community has six places. Bound the shared map even if the database is upgraded.
const MAX: usize = 12;
/// Use a scope separate from the roster read permission.
pub(super) const SCOPE: &str = "people:write";

/// Match receipts to the narrow key scope that can issue the request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReceiptScope {
    /// Account and invite actions.
    People,
    /// Managed host removal.
    Hosts,
    /// Browser admin window duration.
    AdminWindow,
}

impl ReceiptScope {
    /// The scope the original key must still hold.
    const fn key_scope(self) -> &'static str {
        match self {
            Self::People => SCOPE,
            Self::Hosts => "hosts:write",
            Self::AdminWindow => infraternal_sign_in::ADMIN_WINDOW_SCOPE,
        }
    }

    /// Durable rows carry the action ID, so classification also works after restart.
    fn for_action(action: &str) -> Option<Self> {
        match action {
            managed_host::HOST_REMOVE_ACTION => Some(Self::Hosts),
            #[cfg(all(feature = "ssh", feature = "remote"))]
            host_promote::HOST_PROMOTE_ACTION => Some(Self::Hosts),
            action if action == infraternal_plugin_api::ADMIN_WINDOW_UPDATE.id => {
                Some(Self::AdminWindow)
            }
            action
                if infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS
                    .iter()
                    .any(|(_, definition)| definition.id == action) =>
            {
                Some(Self::People)
            }
            _ => None,
        }
    }
}

/// Only these immutable commands can go from the CLI to the browser.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum Request {
    /// Reserve a new place.
    Invite {
        username: String,
        #[serde(default)]
        role: Role,
    },
    /// Change an existing account.
    Role { username: String, role: Role },
    /// Cancel an unspent invitation.
    Cancel { username: String },
    /// Permanently retire the selected account.
    Remove { username: String },
}

impl Request {
    /// Name before resolving a stable identity.
    fn username(&self) -> &str {
        match self {
            Self::Invite { username, .. }
            | Self::Role { username, .. }
            | Self::Cancel { username }
            | Self::Remove { username } => username,
        }
    }

    /// Resolve the name once for review. A later rejoin needs its own approval.
    async fn resolve(self, auth: &Auth, now: i64) -> Result<Command> {
        let username = self.username();
        if !super::setup::valid_username(username) {
            return Err(Error::PeopleUsernameInvalid);
        }
        let id = match &self {
            Self::Invite { .. } => {
                if !super::setup::valid_new_username(username) {
                    return Err(Error::PeopleUsernameInvalid);
                }
                String::new()
            }
            Self::Cancel { .. } => sqlx::query_scalar(
                "SELECT id FROM people_invites WHERE username=? AND expires>MAX(?,unixepoch())",
            )
            .bind(username)
            .bind(now)
            .fetch_optional(&auth.pool)
            .await?
            .ok_or(Error::PeopleInviteNotFound)?,
            Self::Role { .. } | Self::Remove { .. } => {
                let (id, owner): (String, bool) = sqlx::query_as(
                    "SELECT id,owner FROM users WHERE username=? AND removed_at IS NULL",
                )
                .bind(username)
                .fetch_optional(&auth.pool)
                .await?
                .ok_or(Error::PeoplePersonNotFound)?;
                if owner {
                    return Err(Error::PeopleOwnerProtected);
                }
                id
            }
        };
        Ok(match self {
            Self::Invite { username, role } => Command::Invite { username, role },
            Self::Role { username, role } => Command::Role { id, username, role },
            Self::Cancel { username } => Command::Cancel { id, username },
            Self::Remove { username } => Command::Remove { id, username },
        })
    }
}

/// Concrete parameters fixed for the lifetime of a request.
#[derive(Clone, serde::Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Command {
    Invite {
        username: String,
        role: Role,
    },
    Role {
        id: String,
        username: String,
        role: Role,
    },
    Cancel {
        id: String,
        username: String,
    },
    Remove {
        id: String,
        username: String,
    },
    /// The host deletion confirmed by the requester (D427).
    HostRemove {
        intent: HostRemoveIntent,
    },
    /// One Mesh member and its review label, sent to the same plugin service.
    #[cfg(feature = "mesh")]
    MeshMemberRemove {
        intent: infraternal_plugin_mesh::api::MeshDeletionTarget,
        #[serde(skip)]
        mesh: Arc<crate::plugins::MeshApprovalRuntime>,
    },
    /// Move one host's infraternal agent to the system service, asked from its terminal (#795).
    #[cfg(all(feature = "ssh", feature = "remote"))]
    HostPromote {
        intent: host_promote::HostPromoteIntent,
    },
    /// Exact duration for the approved server-wide policy change.
    AdminWindow {
        minutes: i64,
    },
}

impl Command {
    /// Identify the exact registered request behind the approval.
    fn action(&self) -> &'static str {
        match self {
            Self::AdminWindow { .. } => infraternal_plugin_api::ADMIN_WINDOW_UPDATE.id,
            Self::Invite { .. } => infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS[0].1.id,
            Self::Role { .. } => infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS[1].1.id,
            Self::Cancel { .. } => infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS[2].1.id,
            Self::Remove { .. } => infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS[3].1.id,
            Self::HostRemove { .. } => managed_host::HOST_REMOVE_ACTION,
            #[cfg(all(feature = "ssh", feature = "remote"))]
            Self::HostPromote { .. } => host_promote::HOST_PROMOTE_ACTION,
            #[cfg(feature = "mesh")]
            Self::MeshMemberRemove { .. } => infraternal_plugin_mesh::descriptor::DELETE_NODE.id,
        }
    }

    /// The target used in the request audit. Invitations start with a username.
    fn target(&self) -> String {
        match self {
            Self::AdminWindow { .. } => "server".to_owned(),
            Self::Invite { username, .. } => username.clone(),
            Self::Role { id, .. } | Self::Cancel { id, .. } | Self::Remove { id, .. } => id.clone(),
            Self::HostRemove { intent } => intent.host.to_string(),
            #[cfg(all(feature = "ssh", feature = "remote"))]
            Self::HostPromote { intent } => intent.host.to_string(),
            #[cfg(feature = "mesh")]
            Self::MeshMemberRemove { intent, .. } => intent.node.to_string(),
        }
    }

    /// Return the trusted preview for the browser that will tap.
    fn review(&self) -> Value {
        match self {
            Self::AdminWindow { minutes } => {
                json!({"kind":infraternal_plugin_api::ADMIN_WINDOW_UPDATE.id,"admin_window_minutes":minutes})
            }
            Self::Invite { username, role } => {
                json!({"kind":"invite","username":username,"role":role})
            }
            Self::Role { id, username, role } => {
                json!({"kind":"role","target_id":id,"username":username,"role":role,
                    "effect":"This changes the account's administrator access."})
            }
            Self::Cancel { id, username } => {
                json!({"kind":"cancel","target_id":id,"username":username,
                "effect":"The invitation link stops working."})
            }
            Self::Remove { id, username } => {
                json!({"kind":"remove","target_id":id,"username":username,
                "effect":"The person loses access. Their sessions close and their personal hosts are removed."})
            }
            Self::HostRemove { intent } => intent.review(),
            #[cfg(all(feature = "ssh", feature = "remote"))]
            Self::HostPromote { intent } => intent.review(),
            #[cfg(feature = "mesh")]
            Self::MeshMemberRemove { intent, .. } => json!({
                "kind": infraternal_plugin_mesh::descriptor::DELETE_NODE.id,
                "target_id": intent.node,
                "target": intent.name,
                "effect": format!("The host loses Mesh access. {} access rules will be removed.", intent.dependent_grants),
            }),
        }
    }

    /// Host and Mesh writers check the grant for their own target.
    fn requires_people_role(&self) -> bool {
        match self {
            Self::HostRemove { .. } => false,
            #[cfg(all(feature = "ssh", feature = "remote"))]
            Self::HostPromote { .. } => false,
            #[cfg(feature = "mesh")]
            Self::MeshMemberRemove { .. } => false,
            _ => true,
        }
    }

    /// Run the same mutation as the People window, binding its proof to this request.
    async fn apply(
        self,
        auth: &Auth,
        removal: &PeopleRemoval,
        token: &str,
        now: i64,
        grant: &CommandGrant,
    ) -> Result<Value> {
        match self {
            Self::AdminWindow { minutes } => {
                auth.apply_admin_window_approval(token, minutes, grant, now)
                    .await
            }
            Self::Invite { username, role } => Ok(serde_json::to_value(
                auth.create_people_invite_with_proof(token, &username, role, now, Some(grant))
                    .await?,
            )?),
            Self::Role { id, role, .. } => {
                auth.set_person_role_with_proof(token, id, role, now, Some(grant))
                    .await?;
                Ok(json!({"ok":true}))
            }
            Self::Cancel { id, .. } => {
                auth.cancel_people_invite_with_proof(token, id, now, Some(grant))
                    .await?;
                Ok(json!({"ok":true}))
            }
            Self::Remove { id, .. } => {
                removal
                    .remove_with_proof(auth, token, id, now, Some(grant))
                    .await
            }
            Self::HostRemove { .. } => Err(Error::Denied),
            #[cfg(all(feature = "ssh", feature = "remote"))]
            Self::HostPromote { .. } => Err(Error::Denied),
            #[cfg(feature = "mesh")]
            Self::MeshMemberRemove { .. } => Err(Error::Denied),
        }
    }
}

/// Request state while this process holds the immutable command.
enum State {
    /// No approver has claimed the request.
    Pending,
    /// The one write is in progress.
    Running,
    /// A specialized invite link or refusal reply can be delivered once.
    Finished(Zeroizing<String>),
}

impl State {
    /// Only a request waiting for a proof or a claim can still expire.
    fn may_expire(&self) -> bool {
        matches!(self, Self::Pending)
    }

    /// A claim runs once. Terminal public receipts live in the writer's audit.
    fn advance(&mut self, next: Self) -> Result<()> {
        let allowed = matches!(
            (&*self, &next),
            (Self::Pending, Self::Running) | (Self::Running, Self::Finished(_))
        );
        if !allowed {
            return Err(Error::Conflict);
        }
        *self = next;
        Ok(())
    }
}

/// Verify the approval state machine rejects duplicate claims and expiry after running starts.
#[cfg(test)]
#[test]
fn approval_state_model_excludes_duplicate_claims_and_late_expiry() {
    let mut state = State::Pending;
    assert!(state.may_expire());
    assert!(
        state
            .advance(State::Finished(Zeroizing::new(String::new())))
            .is_err()
    );
    state.advance(State::Running).unwrap();
    assert!(!state.may_expire());
    assert!(state.advance(State::Running).is_err());
    state
        .advance(State::Finished(Zeroizing::new(String::new())))
        .unwrap();
    assert!(!state.may_expire());
    assert!(state.advance(State::Running).is_err());
}

/// Trusted request address and the client-reported surface shown in the review.
#[derive(Clone, Copy)]
pub(super) struct ApprovalSource {
    /// Address resolved by the server's trusted ingress policy.
    pub(super) address: Option<std::net::IpAddr>,
    /// Claimed adapter name. It supplies no authority or device proof.
    pub(super) surface: infraternal_plugin_api::authority::Surface,
}

/// One approval request, scoped to its original key and its account.
struct Entry {
    grant: CommandGrant,
    command: Command,
    device: String,
    /// Source information captured at the scoped request boundary.
    source: ApprovalSource,
    state: State,
}

impl Entry {
    /// A live writer can still publish its receipt after the original tap deadline.
    fn receipt_deadline(&self) -> i64 {
        let expires = self.grant.expires;
        if matches!(self.state, State::Running) {
            expires.saturating_add(super::people::APPROVAL_RETRY_SECONDS)
        } else {
            expires
        }
    }

    /// The original account can review or settle a live, unclaimed request.
    fn pending_for(&self, session: &super::Session, now: i64) -> bool {
        self.grant.person == session.user_id
            && self.grant.expires > now
            && self.state.may_expire()
            && (!self.command.requires_people_role() || session.people_admin)
    }
}

/// Information the event route attaches to a checked challenge.
pub(crate) struct ApprovalDelivery {
    /// Opaque request code. The approval and result endpoints do their own authority checks.
    pub(crate) request_id: String,
    /// The configured product origin and the pending request fragment.
    pub(crate) approval_url: String,
    /// The comparison code printed by the requesting adapter.
    pub(crate) user_code: String,
    /// Request deadline, used when the stream has to wait for this exact approval.
    pub(crate) expires: i64,
}

impl ApprovalDelivery {
    /// Attach this delivery to the challenge selected by the action route.
    pub(crate) fn challenge(
        self,
        action: &'static str,
        challenge: infraternal_plugin_api::authority::Challenge,
    ) -> infraternal_plugin_api::authority::ChallengeEvent<'static> {
        use infraternal_plugin_api::authority::{ChallengeDelivery, ChallengeEvent};
        ChallengeEvent::new(action, challenge).with_delivery(ChallengeDelivery {
            request_id: self.request_id,
            approval_url: self.approval_url,
            user_code: self.user_code,
            expires: self.expires,
        })
    }
}

/// Short-lived CLI requests shared by the runtime auth adapter.
#[derive(Clone, Default)]
pub(super) struct PeopleCommands(Arc<Mutex<HashMap<String, Entry>>>);

impl PeopleCommands {
    /// Release one completed claim and wake its requester even when audit storage failed.
    async fn settle_run(
        &self,
        auth: &Auth,
        grant: &CommandGrant,
        refused: bool,
        reason: Option<PeopleRefusal>,
        now: i64,
    ) -> Result<()> {
        let receipt = if refused {
            grant
                .audit_refusal_if_unfinished(&auth.pool, reason, now)
                .await
        } else {
            Ok(())
        };
        self.0.lock().await.remove(&grant.request);
        auth.join_approval_changes.publish(&grant.request, None);
        receipt
    }

    /// Start a request in a fixture with no network address.
    #[cfg(test)]
    pub(super) async fn start(
        &self,
        auth: &Auth,
        bearer: &str,
        request: Request,
        now: i64,
    ) -> Result<Value> {
        self.start_from(
            auth,
            bearer,
            request,
            ApprovalSource {
                address: None,
                surface: infraternal_plugin_api::authority::Surface::Cli,
            },
            now,
        )
        .await
    }

    /// Authenticate a scoped key and return the browser link for one request.
    pub(super) async fn start_from(
        &self,
        auth: &Auth,
        bearer: &str,
        request: Request,
        source: ApprovalSource,
        now: i64,
    ) -> Result<Value> {
        use crate::action_authority::{Caller, Gate};
        use infraternal_plugin_api::authority::{ActionCall, Challenge, Refusal, ServerAdmin};

        let key = hash(bearer);
        let (person, device) = auth.api_authorize_context(&key, SCOPE).await?;
        auth.people_list_for_key(&person, now).await?;
        let command = request.resolve(auth, now).await?;
        let descriptor = infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS
            .iter()
            .map(|(_, action)| *action)
            .find(|action| action.id == command.action())
            .ok_or(Error::Invalid)?;
        let gate = Gate {
            admin_window: auth.admin_window.clone(),
            pool: auth.pool.clone(),
            surface: source.surface,
            caller: Caller::Key {
                auth: Box::new(auth.clone()),
                person: person.clone(),
                key_hash: key.clone(),
            },
            refusal: Arc::default(),
        };
        match gate
            .admit(&ActionCall {
                action: descriptor.with_api_access(descriptor.api_scope, true),
                target: Some(command.target()),
                grant: &ServerAdmin,
            })
            .await
        {
            Err(Refusal::Challenge(challenge @ Challenge::APPROVE_ACTION)) => {
                let delivery = self
                    .issue(auth, key, person, device, command, source, now)
                    .await?;
                Ok(serde_json::to_value(
                    delivery.challenge(descriptor.id, challenge),
                )?)
            }
            _ => Err(Error::Denied),
        }
    }

    /// Admit and audit a scoped duration request before publishing its exact-value approval link.
    pub(super) async fn start_admin_window(
        &self,
        auth: &Auth,
        bearer: &str,
        minutes: i64,
        source: ApprovalSource,
        now: i64,
    ) -> Result<Value> {
        use infraternal_plugin_api::authority::{ActionCall, Challenge, Refusal};
        if !infraternal_plugin_api::valid_admin_window_minutes(minutes) {
            return Err(Error::Invalid);
        }
        let (gate, key, person, device) = auth.admin_window_key(bearer, source.surface).await?;
        let command = Command::AdminWindow { minutes };
        let action = infraternal_plugin_api::ADMIN_WINDOW_UPDATE
            .with_api_access(Some(infraternal_sign_in::ADMIN_WINDOW_SCOPE), true);
        match gate
            .admit(&ActionCall {
                action,
                target: Some(command.target()),
                grant: &super::security_settings::AdminWindowOwner,
            })
            .await
        {
            Err(Refusal::Challenge(challenge @ Challenge::APPROVE_ACTION)) => {
                let delivery = self
                    .issue(auth, key, person, device, command, source, now)
                    .await?;
                Ok(serde_json::to_value(
                    delivery.challenge(action.id, challenge),
                )?)
            }
            _ => Err(Error::Denied),
        }
    }

    /// Use the same cap, binding and link contract for every pending action.
    async fn issue(
        &self,
        auth: &Auth,
        key: String,
        person: String,
        device: String,
        command: Command,
        source: ApprovalSource,
        now: i64,
    ) -> Result<ApprovalDelivery> {
        let secret = random();
        let request = hash(&secret);
        // Derive the ceremony binding from the typed, immutable command and a
        // unique request. Neither a changed argument nor another identical
        // request can spend this tap.
        let argument_hash = Self::arguments(&command)?;
        let binding = hash(&format!(
            "infraternal/approval/v1|{request}|{argument_hash}"
        ));
        let action = command.action();
        let expires = now + CEREMONY;
        let mut pending = self.0.lock().await;
        for entry in pending
            .values()
            .filter(|entry| entry.grant.expires <= now && entry.state.may_expire())
        {
            let mut tx = auth.pool.begin_with("BEGIN IMMEDIATE").await?;
            Self::mark_expired(&mut tx, &entry.grant.person, &entry.grant.request, now).await?;
            tx.commit().await?;
            auth.join_approval_changes
                .publish(&entry.grant.request, None);
        }
        pending.retain(|_, entry| entry.receipt_deadline() > now);
        // Transient People replies can be evicted ahead of any live request.
        let has_reply = |entry: &Entry| matches!(entry.state, State::Finished(_));
        if pending
            .values()
            .filter(|entry| entry.grant.person == person && !has_reply(entry))
            .count()
            >= PER_PERSON
        {
            return Err(Error::Throttled);
        }
        if pending.len() >= MAX {
            let oldest = pending
                .iter()
                .filter(|(_, entry)| has_reply(entry))
                .min_by_key(|(_, entry)| entry.grant.expires)
                .map(|(request, _)| request.clone())
                .ok_or(Error::Throttled)?;
            pending.remove(&oldest);
        }
        let answer = Self::approval_needed(auth, &secret, action, expires);
        let grant = CommandGrant {
            request,
            binding,
            person,
            key,
            action,
            target: command.target(),
            verified: None,
            expires,
        };
        grant
            .audit(&auth.pool, "approval.asked", &grant.target, now)
            .await?;
        self.expire_at_deadline(auth, &grant, now);
        // Tell the person's phone (#770). The payload carries only a tap id;
        // the link fragment is handed out after sign-in, to this account only.
        if let Some((_, fragment)) = answer.approval_url.split_once('#') {
            auth.push
                .approval_waiting(&grant.person, fragment.to_owned(), expires, now);
        }
        pending.insert(
            grant.request.clone(),
            Entry {
                grant,
                command,
                device,
                source,
                state: State::Pending,
            },
        );
        Ok(answer)
    }

    /// Wake once for an unsettled request even when its requester disconnects.
    fn expire_at_deadline(&self, auth: &Auth, grant: &CommandGrant, now: i64) {
        let mut changes = auth.join_approval_changes.subscribe(&grant.request);
        let auth = auth.clone();
        let store = self.clone();
        let request = grant.request.clone();
        let expires = grant.expires;
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_secs(
                u64::try_from(expires.saturating_sub(now)).unwrap_or_default(),
            );
        tokio::spawn(async move {
            loop {
                let deadline_elapsed = tokio::time::timeout_at(deadline, changes.changed())
                    .await
                    .is_err();
                let mut pending = store.0.lock().await;
                let Some(entry) = pending.get(&request) else {
                    return;
                };
                if !entry.state.may_expire() {
                    return;
                }
                if !deadline_elapsed {
                    continue;
                }
                let settled = async {
                    let mut tx = auth.pool.begin_with("BEGIN IMMEDIATE").await?;
                    Self::mark_expired(&mut tx, &entry.grant.person, &request, expires).await?;
                    tx.commit().await?;
                    Result::Ok(())
                }
                .await;
                if settled.is_ok() {
                    pending.remove(&request);
                    auth.join_approval_changes.publish(&request, None);
                } else {
                    tracing::warn!("Could not record action approval expiry");
                }
                return;
            }
        });
    }

    /// Hash canonical typed arguments before attaching a unique request ID.
    fn arguments(command: &Command) -> Result<String> {
        let canonical = serde_json::to_string(command)?;
        Ok(hash(&format!(
            "infraternal/approval-arguments/v1|{canonical}"
        )))
    }

    /// Show the pending request. The code only names the review; it cannot approve.
    fn approval_needed(auth: &Auth, secret: &str, action: &str, expires: i64) -> ApprovalDelivery {
        let is_people = infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS
            .iter()
            .any(|(_, descriptor)| descriptor.id == action);
        let fragment = if is_people {
            "people-request"
        } else {
            "action-approval"
        };
        ApprovalDelivery {
            request_id: secret.to_owned(),
            approval_url: format!("{}/#{fragment}={secret}", auth.origin()),
            user_code: secret[..8].to_owned(),
            expires,
        }
    }

    /// Show the exact request only to its original key's account.
    pub(super) async fn review(
        &self,
        auth: &Auth,
        token: &str,
        request: &str,
        now: i64,
    ) -> Result<Value> {
        let session = auth.session(token, now).await?;
        let key = hash(request);
        let pending = self.0.lock().await;
        let entry = pending
            .get(&key)
            .filter(|entry| entry.pending_for(&session, now))
            .ok_or(Error::Denied)?;
        Ok(json!({
            "request": entry.grant.binding,
            "user_id": session.user_id,
            "requester": session.username,
            "device": entry.device,
            "reported_surface": entry.source.surface.label(),
            "observed_source": entry.source.address,
            "action": entry.command.review(),
            "user_code": request.get(..8).ok_or(Error::Denied)?,
            "expires": entry.grant.expires,
        }))
    }

    /// Start the device approval ceremony for a People command's typed binding.
    pub(super) async fn approval_start(
        &self,
        auth: &Auth,
        token: &str,
        request: &str,
        now: i64,
    ) -> Result<Value> {
        let review = self.review(auth, token, request, now).await?;
        let person = review["user_id"].as_str().ok_or(Error::Denied)?;
        let binding = review["request"].as_str().ok_or(Error::Denied)?;
        auth.start_bound_approval(
            token,
            person,
            "scoped.action".to_owned(),
            binding.to_owned(),
            "link",
            now,
        )
        .await
    }

    /// Spend the shared ceremony and pass its proof into the chosen writer.
    pub(super) async fn approval_finish(
        &self,
        auth: &Auth,
        removal: &PeopleRemoval,
        host_removal: Option<&crate::remote_removal::Removal>,
        #[cfg(all(feature = "ssh", feature = "remote"))] host_promotion: Option<
            &crate::host_promotion_cli::CliPromotions,
        >,
        token: &str,
        request: &str,
        ceremony: &str,
        proof: Value,
        now: i64,
    ) -> Result<Value> {
        let review = self.review(auth, token, request, now).await?;
        let binding = review["request"].as_str().ok_or(Error::Denied)?;
        let (_, verified) = auth
            .finish_bound_approval(token, binding, Some("scoped.action"), ceremony, proof, now)
            .await?;
        if review["action"]["kind"] == managed_host::HOST_REMOVE_ACTION {
            return self
                .approve_host_remove(
                    auth,
                    host_removal.ok_or(Error::RemoteUnavailable)?,
                    token,
                    request,
                    verified,
                    now,
                )
                .await;
        }
        #[cfg(all(feature = "ssh", feature = "remote"))]
        if review["action"]["kind"] == host_promote::HOST_PROMOTE_ACTION {
            return self
                .approve_host_promote(
                    auth,
                    host_promotion.ok_or(Error::RemoteUnavailable)?,
                    token,
                    request,
                    verified,
                    now,
                )
                .await;
        }
        #[cfg(feature = "mesh")]
        if review["action"]["kind"] == infraternal_plugin_mesh::descriptor::DELETE_NODE.id {
            return self
                .approve_mesh_member(auth, token, request, verified, now)
                .await;
        }
        self.apply(auth, removal, token, request, Some(verified), now)
            .await?;
        Ok(json!({"ok":true}))
    }

    /// The existing browser page uses the same writer with an action-bound session tap.
    pub(super) async fn approve(
        &self,
        auth: &Auth,
        removal: &PeopleRemoval,
        token: &str,
        request: &str,
        now: i64,
    ) -> Result<()> {
        self.apply(auth, removal, token, request, None, now).await
    }

    /// Claim one immutable request. Both proof paths recheck authority in the writer.
    async fn apply(
        &self,
        auth: &Auth,
        removal: &PeopleRemoval,
        token: &str,
        request: &str,
        verified: Option<super::VerifiedPasskey>,
        now: i64,
    ) -> Result<()> {
        let session = auth.session(token, now).await?;
        let request = hash(request);
        let (command, grant) = {
            let mut pending = self.0.lock().await;
            let entry = pending
                .get_mut(&request)
                .filter(|entry| entry.pending_for(&session, now))
                .ok_or(Error::Denied)?;
            if !entry.command.requires_people_role()
                || (matches!(entry.command, Command::AdminWindow { .. }) && verified.is_none())
            {
                return Err(Error::Denied);
            }
            entry.state.advance(State::Running)?;
            let mut grant = entry.grant.clone();
            grant.verified = verified.map(Arc::new);
            (entry.command.clone(), grant)
        };
        let service = self.clone();
        let auth = auth.clone();
        let removal = removal.clone();
        let token = Zeroizing::new(token.to_owned());
        tokio::spawn(async move {
            let result = command.apply(&auth, &removal, &token, now, &grant).await;
            if let Ok(value) = &result
                && grant.action == "people.invite.request"
            {
                // The invitation link is the only private result. Its safe
                // receipt survives when the caller reads or loses that link.
                let receipt = Zeroizing::new(json!({"state":"done","value":value}).to_string());
                if let Some(entry) = service.0.lock().await.get_mut(&request) {
                    entry.state.advance(State::Finished(receipt))?;
                }
                auth.join_approval_changes.publish(&request, None);
            } else {
                let reason = result
                    .as_ref()
                    .err()
                    .filter(|_| {
                        ReceiptScope::for_action(grant.action) == Some(ReceiptScope::People)
                    })
                    .map(PeopleRefusal::from_error);
                service
                    .settle_run(&auth, &grant, result.is_err(), reason, now)
                    .await?;
            }
            result.map(drop)
        })
        .await
        .map_err(|_| Error::Denied)?
    }

    /// Refuse the exact pending request. No passkey is spent and no writer runs.
    pub(super) async fn refuse(
        &self,
        auth: &Auth,
        token: &str,
        request: &str,
        now: i64,
    ) -> Result<()> {
        let session = auth.session(token, now).await?;
        let request = hash(request);
        let mut pending = self.0.lock().await;
        let entry = pending
            .get(&request)
            .filter(|entry| entry.pending_for(&session, now))
            .ok_or(Error::Denied)?;
        let mut tx = auth.pool.begin_with("BEGIN IMMEDIATE").await?;
        super::require_live_session_tx(&mut tx, &hash(token), &session.user_id, now).await?;
        let live: bool = sqlx::query_scalar("SELECT ?>MAX(?,unixepoch())")
            .bind(entry.grant.expires)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
        if !live {
            Self::mark_expired(&mut tx, &entry.grant.person, &request, now).await?;
            tx.commit().await?;
            pending.remove(&request);
            auth.join_approval_changes.publish(&request, None);
            return Err(Error::Denied);
        }
        if entry.command.requires_people_role() {
            Self::check_people_role(&mut tx, &session.user_id).await?;
        }
        #[cfg(feature = "mesh")]
        if let Command::MeshMemberRemove { intent, .. } = &entry.command {
            use infraternal_plugin_api::authority::Grant;
            if !infraternal_plugin_mesh::api::ManageMeshMember(intent.node)
                .held(&mut tx, &session.user_id)
                .await
                .unwrap_or(false)
            {
                return Err(Error::Denied);
            }
        }
        if let Command::HostRemove { intent } = &entry.command
            && let HostRemoveActor::Key { audit_id } = intent.actor
        {
            let changed = sqlx::query(
                "UPDATE api_action_audit SET state='denied',result='approval_refused',completed_at=MAX(?,unixepoch())
                 WHERE id=? AND key_id=? AND person_id=? AND action_id=? AND target_id=? AND state='pending'",
            )
            .bind(now)
            .bind(audit_id)
            .bind(&entry.grant.key)
            .bind(&entry.grant.person)
            .bind(entry.grant.action)
            .bind(&entry.grant.target)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if changed != 1 {
                return Err(Error::Conflict);
            }
        }
        entry
            .grant
            .audit(&mut *tx, "approval.refused", &entry.grant.target, now)
            .await?;
        tx.commit().await?;
        pending.remove(&request);
        auth.join_approval_changes.publish(&request, None);
        Ok(())
    }

    /// Wait for one change without a requester-side polling timer.
    pub(super) async fn wait_for_result(
        &self,
        auth: &Auth,
        bearer: &str,
        request: &str,
        scope: ReceiptScope,
        now: i64,
    ) -> Result<Value> {
        let mut changes = auth.join_approval_changes.subscribe(&hash(request));
        let result = self
            .result_scoped(auth, bearer, request, scope, now)
            .await?;
        if result["state"] != "pending" {
            return Ok(result);
        }
        let _permit = auth
            .join_approval_waiters
            .try_acquire()
            .map_err(|_| Error::Throttled)?;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(15), changes.changed()).await;
        self.result_scoped(
            auth,
            bearer,
            request,
            scope,
            super::http::current_time(auth)?,
        )
        .await
    }

    /// The live People role is part of reading a result, including after restart.
    async fn check_people_role(database: &mut sqlx::SqliteConnection, person: &str) -> Result<()> {
        let allowed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL AND (owner=1 OR admin=1))",
        ).bind(person).fetch_one(database).await?;
        if !allowed {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Return a pending state or the former result, using the same live scoped key.
    /// A successful mutation's safe receipt also survives a lost reply or restart.
    /// Only the specialized invite link is consumed on its first read.
    pub(super) async fn result(
        &self,
        auth: &Auth,
        bearer: &str,
        request: &str,
        now: i64,
    ) -> Result<Value> {
        self.result_scoped(auth, bearer, request, ReceiptScope::People, now)
            .await
    }

    /// Recover a managed-host receipt using the exact session that asked for it.
    pub(super) async fn browser_host_result(
        &self,
        auth: &Auth,
        token: &str,
        request: &str,
        now: i64,
    ) -> Result<Value> {
        let session = auth.session(token, now).await?;
        let requester = hash(token);
        let request = hash(request);
        let pending = self.0.lock().await;
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&auth.pool).await?;
        super::require_live_session_tx(&mut tx, &requester, &session.user_id, now).await?;
        if let Some(entry) = pending.get(&request)
            && entry.grant.person == session.user_id
            && entry.grant.key == requester
            && entry.receipt_deadline() > now
            && matches!(&entry.command, Command::HostRemove { intent } if matches!(intent.actor, HostRemoveActor::Session))
        {
            tx.commit().await?;
            return Ok(json!({"state":"pending","expires":entry.receipt_deadline()}));
        }
        let receipt = Self::safe_receipt(
            &mut tx,
            &session.user_id,
            &requester,
            &request,
            ReceiptScope::Hosts,
            now,
        )
        .await?;
        if receipt["action"] != managed_host::HOST_REMOVE_ACTION {
            return Err(Error::Denied);
        }
        tx.commit().await?;
        Ok(receipt)
    }

    /// Wait up to 15 seconds for an active host writer after a lost Finish reply, matching CLI
    /// long-poll bounds without browser polling timers.
    pub(super) async fn wait_for_browser_host_result(
        &self,
        auth: &Auth,
        token: &str,
        request: &str,
        now: i64,
    ) -> Result<Value> {
        const BROWSER_HOST_WAIT_SECONDS: u64 = 15;
        let session = auth.session(token, now).await?;
        let mut changes = auth.join_approval_changes.subscribe(&hash(request));
        let mut revoked = auth.revocation_events(&session.user_id);
        let receipt = self.browser_host_result(auth, token, request, now).await?;
        if receipt["state"] != "pending" {
            return Ok(receipt);
        }
        let _permit = auth
            .join_approval_waiters
            .try_acquire()
            .map_err(|_| Error::Throttled)?;
        let expires = receipt["expires"].as_i64().ok_or(Error::Denied)?;
        let wait = std::time::Duration::from_secs(
            u64::try_from(expires.saturating_sub(now))
                .unwrap_or_default()
                .min(BROWSER_HOST_WAIT_SECONDS),
        );
        tokio::select! {
            _ = changes.changed() => {},
            _ = revoked.changed() => {},
            () = tokio::time::sleep(wait) => {},
        }
        // A ready timer or a buffered update can win the select even after a source closes.
        if changes.has_changed().is_err() || revoked.has_changed().is_err() {
            return Err(Error::Denied);
        }
        let clock = super::http::current_time(auth)?;
        self.browser_host_result(auth, token, request, clock).await
    }

    /// Read the receipt through its original area scope and exact requesting key.
    pub(super) async fn result_scoped(
        &self,
        auth: &Auth,
        bearer: &str,
        request: &str,
        scope: ReceiptScope,
        now: i64,
    ) -> Result<Value> {
        let key = hash(bearer);
        let request = hash(request);
        let mut pending = self.0.lock().await;
        let mut tx = auth.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(person) = auth
            .api_authorize_key_hash_tx(&mut tx, &key, scope.key_scope(), None)
            .await?
        else {
            tx.commit().await?;
            return Err(Error::Denied);
        };
        match scope {
            ReceiptScope::People => Self::check_people_role(&mut tx, &person).await?,
            ReceiptScope::AdminWindow => {
                use infraternal_plugin_api::authority::Grant as _;
                if !super::security_settings::AdminWindowOwner
                    .held(&mut tx, &person)
                    .await
                    .map_err(|_| Error::Denied)?
                {
                    return Err(Error::Denied);
                }
            }
            ReceiptScope::Hosts => {}
        }
        let Some(entry) = pending
            .get(&request)
            .filter(|entry| entry.receipt_deadline() > now)
        else {
            let receipt = Self::safe_receipt(&mut tx, &person, &key, &request, scope, now).await;
            tx.commit().await?;
            if pending
                .get(&request)
                .is_some_and(|entry| !matches!(entry.state, State::Running))
            {
                pending.remove(&request);
            }
            return receipt;
        };
        if entry.grant.key != key
            || entry.grant.person != person
            || ReceiptScope::for_action(entry.grant.action) != Some(scope)
        {
            return Err(Error::Denied);
        }
        tx.commit().await?;
        match &entry.state {
            State::Pending | State::Running => Ok(json!({"state":"pending"})),
            State::Finished(_) => {
                let Some(Entry {
                    state: State::Finished(receipt),
                    ..
                }) = pending.remove(&request)
                else {
                    return Err(Error::Denied);
                };
                Ok(serde_json::from_str(&receipt)?)
            }
        }
    }

    /// Record at most one expiry, including when the retry window already ended.
    async fn mark_expired(
        database: &mut sqlx::SqliteConnection,
        person: &str,
        request: &str,
        now: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
             SELECT asked.user_id,'approval.expired',asked.resource,0,MAX(?,unixepoch()),asked.detail_json
             FROM mesh_audit AS asked
             WHERE asked.user_id=? AND asked.resource=? AND asked.action='approval.asked'
               AND json_extract(asked.detail_json,'$.expires')<=MAX(?,unixepoch())
               AND NOT EXISTS(SELECT 1 FROM mesh_audit AS settled
                 WHERE settled.user_id=asked.user_id AND settled.resource=asked.resource
                 AND settled.action IN ('approval.run','approval.refused','approval.expired'))",
        )
        .bind(now)
        .bind(person)
        .bind(request)
        .bind(now)
        .execute(database)
        .await?;
        Ok(())
    }

    /// Recover a completed request from its committed audit row after a lost reply or restart.
    async fn safe_receipt(
        database: &mut sqlx::SqliteConnection,
        person: &str,
        key: &str,
        request: &str,
        scope: ReceiptScope,
        now: i64,
    ) -> Result<Value> {
        Self::mark_expired(database, person, request, now).await?;
        let row: Option<(i64, String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT id,json_extract(detail_json,'$.action'),json_extract(detail_json,'$.target'),
                    action,detail_json -> '$.refusal_reason'
             FROM mesh_audit WHERE user_id=? AND resource=?
             AND action IN ('approval.run','approval.refused','approval.asked','approval.expired')
             AND json_extract(detail_json,'$.key')=?
             AND json_extract(detail_json,'$.expires')+?>MAX(?,unixepoch())
             ORDER BY id DESC LIMIT 1",
        )
        .bind(person)
        .bind(request)
        .bind(key)
        .bind(super::people::APPROVAL_RETRY_SECONDS)
        .bind(now)
        .fetch_optional(&mut *database)
        .await?;
        let (audit_id, action, target, phase, refusal_reason) = row.ok_or(Error::Denied)?;
        if ReceiptScope::for_action(&action) != Some(scope) {
            return Err(Error::Denied);
        }
        let (state, outcome) = match phase.as_str() {
            "approval.run" => ("done", "success"),
            "approval.refused" => ("refused", "refused"),
            "approval.expired" => ("expired", "expired"),
            _ => ("ask_again", "pending_request_lost"),
        };
        let mut receipt = json!({
            "id": request, "state": state, "action": action, "target": target,
            "outcome": outcome, "audit_id": audit_id,
        });
        if scope == ReceiptScope::People
            && state == "refused"
            && let Some(reason) = refusal_reason
            && let Ok(reason) = serde_json::from_str::<PeopleRefusal>(&reason)
        {
            receipt["message"] = json!(reason.message());
        }
        Ok(receipt)
    }
}
