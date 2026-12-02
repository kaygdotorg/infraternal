//! Temporary CLI requests. A key can request a change and read its receipt after a browser tap.
use super::{
    Auth, CEREMONY, Error, Result, Value, hash, json,
    people::{CommandGrant, Role},
    people_removal::PeopleRemoval,
    random,
};
use serde::Deserialize;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// Limit temporary requests per administrator, regardless of the number of keys they hold.
const PER_PERSON: usize = 2;
/// Community has six places. Bound the shared map even if the database is upgraded.
const MAX: usize = 12;
/// Use a scope separate from the roster read permission.
pub(super) const SCOPE: &str = "people:write";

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
}

impl Command {
    /// Identify the exact registered request behind the approval.
    fn action(&self) -> &'static str {
        match self {
            Self::Invite { .. } => "people.invite.request",
            Self::Role { .. } => "people.role.request",
            Self::Cancel { .. } => "people.cancel.request",
            Self::Remove { .. } => "people.remove.request",
        }
    }

    /// Return the trusted preview for the browser that will tap.
    fn review(&self) -> Value {
        match self {
            Self::Invite { username, role } => {
                json!({"kind":"invite","username":username,"role":role})
            }
            Self::Role { username, role, .. } => {
                json!({"kind":"role","username":username,"role":role})
            }
            Self::Cancel { username, .. } => json!({"kind":"cancel","username":username}),
            Self::Remove { username, .. } => json!({"kind":"remove","username":username}),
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

/// One approval request, scoped to its original key and its account.
struct Entry {
    grant: CommandGrant,
    command: Command,
    device: String,
    state: State,
}

/// Short-lived CLI requests shared by the runtime auth adapter.
#[derive(Clone, Default)]
pub(super) struct PeopleCommands(Arc<Mutex<HashMap<String, Entry>>>);

impl PeopleCommands {
    /// Authenticate a scoped key and return the browser link for one request.
    pub(super) async fn start(
        &self,
        auth: &Auth,
        bearer: &str,
        request: Request,
        now: i64,
    ) -> Result<Value> {
        let key = hash(bearer);
        let (person, device) = auth.api_authorize_context(&key, SCOPE).await?;
        auth.people_list_for_key(&person, now).await?;
        let command = request.resolve(auth, now).await?;
        let secret = random();
        let request = hash(&secret);
        // Derive the ceremony binding from the typed, immutable command and a
        // unique request. Neither a changed argument nor another identical
        // request can spend this tap.
        let canonical = serde_json::to_string(&command)?;
        let binding = hash(&format!("infraternal/approval/v1|{request}|{canonical}"));
        let expires = now + CEREMONY;
        let mut pending = self.0.lock().await;
        pending.retain(|_, entry| entry.grant.expires > now);
        if pending.len() >= MAX
            || pending
                .values()
                .filter(|entry| entry.grant.person == person)
                .count()
                >= PER_PERSON
        {
            return Err(Error::Throttled);
        }
        let code = &secret[..8];
        pending.insert(
            request.clone(),
            Entry {
                grant: CommandGrant {
                    request,
                    binding,
                    person,
                    key,
                    action: command.action(),
                    verified: None,
                    expires,
                },
                command,
                device,
                state: State::Pending,
            },
        );
        Ok(json!({
            "code": "approval_needed",
            "request": secret,
            "approval_url": format!("{}/#people-request={secret}", auth.origin()),
            "user_code": code,
            "expires": expires,
        }))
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
            .filter(|entry| {
                session.people_admin
                    && entry.grant.person == session.user_id
                    && entry.grant.expires > now
                    && matches!(entry.state, State::Pending)
            })
            .ok_or(Error::Denied)?;
        Ok(json!({
            "request": entry.grant.binding,
            "user_id": session.user_id,
            "requester": session.username,
            "device": entry.device,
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
            "people.action".to_owned(),
            binding.to_owned(),
            "link",
            now,
        )
        .await
    }

    /// Spend the shared ceremony and pass its proof into the existing People writer.
    pub(super) async fn approval_finish(
        &self,
        auth: &Auth,
        removal: &PeopleRemoval,
        token: &str,
        request: &str,
        ceremony: &str,
        proof: Value,
        now: i64,
    ) -> Result<()> {
        let review = self.review(auth, token, request, now).await?;
        let binding = review["request"].as_str().ok_or(Error::Denied)?;
        let (_, verified) = auth
            .finish_bound_approval(token, binding, Some("people.action"), ceremony, proof, now)
            .await?;
        self.apply(auth, removal, token, request, Some(verified), now)
            .await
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
                .filter(|entry| {
                    session.people_admin
                        && entry.grant.person == session.user_id
                        && entry.grant.expires > now
                        && matches!(entry.state, State::Pending)
                })
                .ok_or(Error::Denied)?;
            entry.state = State::Running;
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
            let receipt = match &result {
                Ok(value) => json!({"state":"done","value":value}),
                Err(Error::Conflict) => {
                    json!({"state":"refused","message":"That username is already in use."})
                }
                Err(Error::PeopleLastCaAdmin) => {
                    json!({"state":"refused","message":"Another admin must set up server unlock before you can make this change."})
                }
                Err(Error::PeopleFull) => {
                    json!({"state":"refused","message":"All six places are taken."})
                }
                Err(_) => {
                    json!({"state":"refused","message":"The server refused the People change."})
                }
            };
            let mut pending = service.0.lock().await;
            if result.is_ok() && grant.action != "people.invite.request" {
                pending.remove(&request);
            } else if let Some(entry) = pending.get_mut(&request) {
                entry.state = State::Finished(Zeroizing::new(serde_json::to_string(&receipt)?));
            }
            result.map(drop)
        })
        .await
        .map_err(|_| Error::Denied)?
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
        let key = hash(bearer);
        let person = auth.api_authorize_key_hash(&key, SCOPE).await?;
        let request = hash(request);
        let mut pending = self.0.lock().await;
        pending.retain(|_, entry| entry.grant.expires > now);
        let Some(entry) = pending.get(&request) else {
            drop(pending);
            return Self::safe_receipt(auth, &person, &key, &request, now).await;
        };
        if entry.grant.key != key || entry.grant.person != person {
            return Err(Error::Denied);
        }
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

    /// Recover a completed request from its committed audit row after a lost reply or restart.
    async fn safe_receipt(
        auth: &Auth,
        person: &str,
        key: &str,
        request: &str,
        now: i64,
    ) -> Result<Value> {
        let row: Option<(i64, String, String)> = sqlx::query_as(
            "SELECT id,json_extract(detail_json,'$.action'),json_extract(detail_json,'$.target')
             FROM mesh_audit WHERE user_id=? AND action='approval.run' AND resource=?
             AND json_extract(detail_json,'$.key')=?
             AND json_extract(detail_json,'$.expires')>MAX(?,unixepoch())
             ORDER BY id DESC LIMIT 1",
        )
        .bind(person)
        .bind(request)
        .bind(key)
        .bind(now)
        .fetch_optional(&auth.pool)
        .await?;
        let (audit_id, action, target) = row.ok_or(Error::Denied)?;
        Ok(json!({
            "id": request, "state": "done", "action": action, "target": target,
            "outcome": "success", "audit_id": audit_id,
        }))
    }
}
