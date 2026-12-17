//! Community seat reservations and the authority to redeem them (#643).
use super::{Auth, Authority, DAY, Error, Registration, Result, TapAction, Value, hash, random};
use qrcodegen::{QrCode, QrCodeEcc};
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};
use uuid::Uuid;

/// The owner and up to five other people can be active in Community.
const COMMUNITY_PLACES: i64 = 6;

/// An invitation can grant one of these two roles. Ownership is never granted by a link.
#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Role {
    #[default]
    Member,
    Admin,
}

impl Role {
    /// Return the stable wire name used in a passkey action digest.
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Admin => "admin",
        }
    }

    /// Return the administrator flag stored alongside the immutable owner flag.
    fn admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// Information an invited person can see with a live link.
#[derive(Serialize, sqlx::FromRow)]
pub(super) struct InvitePreview {
    id: String,
    username: String,
    inviter: String,
    admin: bool,
    expires: i64,
}

/// The response that presents a new link once to the person who requested it.
#[derive(Serialize)]
pub(super) struct NewInvite {
    id: String,
    expires: i64,
    link: String,
    qr: Vec<String>,
}

/// Public labels and role flags for one account in the admin-only roster.
#[derive(Serialize, sqlx::FromRow)]
struct Person {
    id: String,
    username: String,
    display_name: String,
    owner: bool,
    admin: bool,
    ca_pending: bool,
}

/// A reservation shown to administrators without its secret.
#[derive(Serialize, sqlx::FromRow)]
struct OpenInvite {
    id: String,
    username: String,
    admin: bool,
    expires: i64,
}

impl Auth {
    /// Identify invite signup before the HTTP adapter publishes a new session cookie.
    pub(super) async fn invite_ceremony(&self, ceremony: &str) -> bool {
        self.pending
            .lock()
            .await
            .registrations
            .get(ceremony)
            .is_some_and(|entry| matches!(entry.authority, Authority::Invite(_)))
    }

    /// Read the roster and live reservations under the snapshot that proved the session's role.
    pub(super) async fn people_list(&self, token: &str, now: i64) -> Result<Value> {
        let mut tx = self.pool.begin().await?;
        let caller: String = sqlx::query_scalar(
            concat!("SELECT u.id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND ", crate::auth::primary_address!("s"), " AND s.unlocked=1 AND s.expires>MAX(?,unixepoch()) AND (u.owner=1 OR u.admin=1) AND u.removed_at IS NULL"),
        )
        .bind(hash(token))
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        let roster = roster_in(&mut tx, &caller, now).await?;
        tx.commit().await?;
        Ok(roster)
    }

    /// Use the roster snapshot for an API key already checked for the People scope.
    #[cfg(feature = "remote")]
    pub(crate) async fn people_list_for_key(&self, caller: &str, now: i64) -> Result<Value> {
        let mut tx = self.pool.begin().await?;
        let admin: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND (owner=1 OR admin=1) AND removed_at IS NULL)")
            .bind(caller)
            .fetch_one(&mut *tx)
            .await?;
        if !admin {
            return Err(Error::Denied);
        }
        let roster = roster_in(&mut tx, caller, now).await?;
        tx.commit().await?;
        Ok(roster)
    }
}

/// Read only labels, roles and reservation expiry inside the authority snapshot.
async fn roster_in(tx: &mut Transaction<'_, Sqlite>, caller: &str, now: i64) -> Result<Value> {
    let people: Vec<Person> = sqlx::query_as(
            "SELECT id,username,display_name,owner,admin,
                    EXISTS(SELECT 1 FROM ca_administrators WHERE user_id=users.id AND active=1 AND copy_pending=1) AS ca_pending
             FROM users WHERE removed_at IS NULL ORDER BY owner DESC,joined_at,id",
        )
        .fetch_all(&mut **tx)
        .await?;
    let invites: Vec<OpenInvite> = sqlx::query_as(
            "SELECT id,username,admin,expires FROM people_invites WHERE expires>MAX(?,unixepoch()) ORDER BY expires,id",
        )
        .bind(now)
        .fetch_all(&mut **tx)
        .await?;
    Ok(
        serde_json::json!({"caller":caller,"people":people,"invites":invites,"max":COMMUNITY_PLACES}),
    )
}

impl Auth {
    /// Set the role while preserving the first account's owner rights.
    pub(super) async fn set_person_role(
        &self,
        token: &str,
        id: String,
        role: Role,
        now: i64,
    ) -> Result<()> {
        self.set_person_role_with_proof(token, id, role, now, None)
            .await
    }

    /// Run the action for either an ordinary browser tap or an approved command.
    pub(super) async fn set_person_role_with_proof(
        &self,
        token: &str,
        id: String,
        role: Role,
        now: i64,
        command: Option<&CommandGrant>,
    ) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let action = TapAction::SetPersonRole {
            id: id.clone(),
            role,
        };
        let actor = spend_admin_tap(self, &mut tx, &hash(token), &action, now, command).await?;
        let updated =
            sqlx::query("UPDATE users SET admin=? WHERE id=? AND owner=0 AND removed_at IS NULL")
                .bind(role.admin())
                .bind(&id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if updated != 1 {
            return Err(Error::Denied);
        }
        let retirement = if role.admin() {
            super::people_ca::grant_people_ca(&mut tx, &actor, &id, command.is_some(), now).await?;
            None
        } else {
            cancel_issued_invites(&mut tx, &actor, &id, command.is_some(), now).await?;
            self.retire_people_ca(&mut tx, &actor, &id, command.is_some(), now)
                .await?
        };
        audit_people(
            &mut tx,
            &actor,
            &id,
            "people.role.changed",
            Some(role.admin()),
            command.is_some(),
            now,
        )
        .await?;
        finish_command_receipt(&mut tx, command, &id, now).await?;
        #[cfg(feature = "remote")]
        if let Some(retirement) = retirement {
            let inbox_roles = self.inbox_role_changes.clone();
            return super::committed::run(Box::pin(async move {
                tx.commit().await?;
                inbox_roles.publish(&id, None);
                retirement.finish(&id).await;
                Ok(())
            }))
            .await;
        }
        #[cfg(not(feature = "remote"))]
        let _ = retirement;
        self.inbox_role_changes.commit(tx, &id, None).await
    }

    /// Watch the signed-in account's role before checking whether it can read waiting devices.
    pub(crate) fn inbox_role_events(&self, account: &str) -> super::AccountSubscription {
        self.inbox_role_changes.subscribe(account)
    }

    /// Reserve one place and mint a single-use link after an action-specific administrator tap.
    pub(super) async fn create_people_invite(
        &self,
        token: &str,
        username: &str,
        role: Role,
        now: i64,
    ) -> Result<NewInvite> {
        self.create_people_invite_with_proof(token, username, role, now, None)
            .await
    }

    /// Run the action for either an ordinary browser tap or an approved command.
    pub(super) async fn create_people_invite_with_proof(
        &self,
        token: &str,
        username: &str,
        role: Role,
        now: i64,
        command: Option<&CommandGrant>,
    ) -> Result<NewInvite> {
        if !super::setup::valid_new_username(username) {
            return Err(Error::PeopleUsernameInvalid);
        }
        let session = hash(token);
        let action = TapAction::InvitePerson {
            username: username.to_owned(),
            role,
        };
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let inviter = spend_admin_tap(self, &mut tx, &session, &action, now, command).await?;
        sqlx::query("DELETE FROM people_invites WHERE expires<=MAX(?,unixepoch())")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let used = places_used(&mut tx, now).await?;
        if used >= COMMUNITY_PLACES {
            return Err(Error::PeopleFull);
        }
        let name_taken: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE username=? UNION ALL SELECT 1 FROM people_invites WHERE username=?)",
        )
        .bind(username)
        .bind(username)
        .fetch_one(&mut *tx)
        .await?;
        if name_taken {
            return Err(Error::Conflict);
        }
        let id = Uuid::new_v4().to_string();
        let secret = random();
        let expires: i64 = sqlx::query_scalar(
            "INSERT INTO people_invites(id,username,token_hash,inviter,admin,expires)              VALUES (?,?,?,?,?,MAX(?,unixepoch())+?) RETURNING expires",
        )
        .bind(&id)
        .bind(username)
        .bind(hash(&secret))
        .bind(&inviter)
        .bind(role.admin())
        .bind(now)
        .bind(DAY)
        .fetch_one(&mut *tx)
        .await?;
        audit_people(
            &mut tx,
            &inviter,
            &id,
            "people.invite.created",
            Some(role.admin()),
            command.is_some(),
            now,
        )
        .await?;
        finish_command_receipt(&mut tx, command, &id, now).await?;
        let invite = self.people_invite_link(id, expires, &secret)?;
        tx.commit().await?;
        Ok(invite)
    }

    /// Rotate a live link without changing its username or role.
    pub(super) async fn rotate_people_invite(
        &self,
        token: &str,
        id: String,
        now: i64,
    ) -> Result<NewInvite> {
        let secret = random();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let action = TapAction::RotatePeopleInvite { id: id.clone() };
        let actor = spend_admin_tap(self, &mut tx, &hash(token), &action, now, None).await?;
        let (expires, admin): (i64, bool) = sqlx::query_as(
            "UPDATE people_invites SET token_hash=?, inviter=?, expires=MAX(?,unixepoch())+?              WHERE id=? AND expires>MAX(?,unixepoch()) RETURNING expires,admin",
        )
        .bind(hash(&secret))
        .bind(&actor)
        .bind(now)
        .bind(DAY)
        .bind(&id)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        audit_people(
            &mut tx,
            &actor,
            &id,
            "people.invite.rotated",
            Some(admin),
            false,
            now,
        )
        .await?;
        let invite = self.people_invite_link(id, expires, &secret)?;
        tx.commit().await?;
        Ok(invite)
    }

    /// Free a reserved place and invalidate all pending ceremonies for that link.
    pub(super) async fn cancel_people_invite(
        &self,
        token: &str,
        id: String,
        now: i64,
    ) -> Result<()> {
        self.cancel_people_invite_with_proof(token, id, now, None)
            .await
    }

    /// Run the action for either an ordinary browser tap or an approved command.
    pub(super) async fn cancel_people_invite_with_proof(
        &self,
        token: &str,
        id: String,
        now: i64,
        command: Option<&CommandGrant>,
    ) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let action = TapAction::CancelPeopleInvite { id: id.clone() };
        let actor = spend_admin_tap(self, &mut tx, &hash(token), &action, now, command).await?;
        let admin: bool = sqlx::query_scalar(
            "DELETE FROM people_invites WHERE id=? AND expires>MAX(?,unixepoch()) RETURNING admin",
        )
        .bind(&id)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        audit_people(
            &mut tx,
            &actor,
            &id,
            "people.invite.revoked",
            Some(admin),
            command.is_some(),
            now,
        )
        .await?;
        finish_command_receipt(&mut tx, command, &id, now).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Read the link without spending it, so a preview or a cancelled tap leaves it usable.
    pub(super) async fn people_invite_preview(
        &self,
        secret: &str,
        now: i64,
    ) -> Result<InvitePreview> {
        super::crypto::valid_secret(secret)?;
        sqlx::query_as(
            "SELECT i.id,i.username,u.display_name AS inviter,i.admin,i.expires              FROM people_invites i JOIN users u ON u.id=i.inviter              WHERE i.token_hash=? AND i.expires>MAX(?,unixepoch()) AND u.removed_at IS NULL AND (u.owner=1 OR u.admin=1)",
        )
        .bind(hash(secret))
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::Denied)
    }

    /// Begin passkey registration with the invite's stable account ID and username.
    pub(super) async fn people_invite_start(
        &self,
        secret: &str,
        display_name: Option<&str>,
        now: i64,
    ) -> Result<Value> {
        let invite = self.people_invite_preview(secret, now).await?;
        let display_name = display_name
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(&invite.username);
        self.registration(
            invite.id,
            &invite.username,
            display_name,
            Authority::Invite(hash(secret)),
            true,
            now,
        )
        .await
    }

    /// Construct the public link with the capability in the browser-only fragment.
    fn people_invite_link(&self, id: String, expires: i64, secret: &str) -> Result<NewInvite> {
        let link = format!("{}/#invite={secret}", self.origin());
        // Use the same encoder as the CLI's device approval links. The UI renders
        // the modules locally and adds the quiet zone without sending the link anywhere.
        let code = QrCode::encode_text(&link, QrCodeEcc::Low).map_err(|_| Error::Invalid)?;
        let qr = (0..code.size())
            .map(|y| {
                (0..code.size())
                    .map(|x| if code.get_module(x, y) { '1' } else { '0' })
                    .collect()
            })
            .collect();
        Ok(NewInvite {
            id,
            expires,
            link,
            qr,
        })
    }
}

/// Count both live accounts and reservations under the same writer lock.
async fn places_used(tx: &mut Transaction<'_, Sqlite>, now: i64) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM users WHERE removed_at IS NULL)+(SELECT COUNT(*) FROM people_invites WHERE expires>MAX(?,unixepoch()))",
    )
    .bind(now)
    .fetch_one(&mut **tx)
    .await?)
}

/// The identity and deadline authenticated by a browser tap for a CLI request.
#[derive(Clone)]
pub(super) struct CommandGrant {
    /// Digest of the request identifier for the receipt lookup.
    pub(super) request: String,
    /// Digest of the request and its canonical action for the passkey tap.
    pub(super) binding: String,
    /// Account holding the scope that requested the change.
    pub(super) person: String,
    /// Digest of the exact requesting key.
    pub(super) key: String,
    /// The command name in the action catalogue.
    pub(super) action: &'static str,
    /// Stable target selected before the browser reviews the action.
    pub(super) target: String,
    /// The proof held by the shared approval ceremony's one claimed request.
    pub(super) verified: Option<std::sync::Arc<super::VerifiedPasskey>>,
    /// Last instant at which the request can authorize a write.
    pub(super) expires: i64,
}

/// How long an authenticated caller can recover a safe receipt after the request ends.
#[cfg(feature = "remote")]
pub(super) const APPROVAL_RETRY_SECONDS: i64 = 600;

/// The fixed refusal reasons a People requester can recover from the audit receipt.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PeopleRefusal {
    /// A name was taken after the approval was requested.
    UsernameTaken,
    /// Removing the administrator would leave no one able to unlock the server.
    LastCaAdmin,
    /// The server has no remaining places.
    Full,
    /// A writer refused the request for a reason the receipt does not disclose.
    Other,
}

#[cfg(feature = "remote")]
impl PeopleRefusal {
    /// Map a People writer failure to the safe reason stored in its receipt.
    pub(super) fn from_error(error: &Error) -> Self {
        match error {
            Error::Conflict => Self::UsernameTaken,
            Error::PeopleLastCaAdmin => Self::LastCaAdmin,
            Error::PeopleFull => Self::Full,
            _ => Self::Other,
        }
    }

    /// Return the established CLI message without copying raw writer error text.
    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::UsernameTaken => "That username is already in use.",
            Self::LastCaAdmin => {
                "Another admin must set up server unlock before you can make this change."
            }
            Self::Full => "All six places are taken.",
            Self::Other => "The server refused the requested change.",
        }
    }
}

/// Save the safe receipt in the transaction that changes the account or invite.
/// The audit stores only the request digest and caller's key digest.
pub(super) async fn finish_command_receipt(
    tx: &mut Transaction<'_, Sqlite>,
    command: Option<&CommandGrant>,
    target: &str,
    now: i64,
) -> Result<()> {
    let Some(command) = command else {
        return Ok(());
    };
    command.audit(&mut **tx, "approval.run", target, now).await
}

impl CommandGrant {
    /// Recheck the exact approver in the transaction that can make the change.
    pub(super) async fn authorize_approver(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        session_hash: &str,
        proof: &super::VerifiedPasskey,
        now: i64,
    ) -> Result<()> {
        if proof.user() != self.person {
            return Err(Error::Denied);
        }
        super::require_live_session_tx(tx, session_hash, &self.person, now).await?;
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM passkeys WHERE id=? AND user_id=?)
             AND ?>MAX(?,unixepoch()) AND ?>MAX(?,unixepoch())",
        )
        .bind(proof.credential())
        .bind(&self.person)
        .bind(self.expires)
        .bind(now)
        .bind(proof.expires())
        .bind(now)
        .fetch_one(&mut **tx)
        .await?;
        if !live {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// A cancelled writer may have committed before it could send a reply.
    #[cfg(feature = "remote")]
    pub(super) async fn audit_refusal_if_unfinished(
        &self,
        pool: &sqlx::SqlitePool,
        reason: Option<PeopleRefusal>,
        now: i64,
    ) -> Result<()> {
        let mut tx = infraternal_plugin_api::storage::begin_immediate(pool).await?;
        let finished: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM mesh_audit WHERE resource=? AND user_id=?
              AND action IN ('approval.run','approval.refused','approval.expired'))",
        )
        .bind(&self.request)
        .bind(&self.person)
        .fetch_one(&mut *tx)
        .await?;
        if !finished {
            self.audit_with_reason(&mut *tx, "approval.refused", &self.target, now, reason)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Record one outcome without retaining the link code or any passkey proof.
    pub(super) async fn audit<'e>(
        &self,
        database: impl sqlx::SqliteExecutor<'e>,
        phase: &'static str,
        target: &str,
        now: i64,
    ) -> Result<()> {
        self.audit_with_reason(database, phase, target, now, None)
            .await
    }

    /// Write a receipt with an optional safe reason for a refused People mutation.
    async fn audit_with_reason<'e>(
        &self,
        database: impl sqlx::SqliteExecutor<'e>,
        phase: &'static str,
        target: &str,
        now: i64,
        reason: Option<PeopleRefusal>,
    ) -> Result<()> {
        let mut detail = serde_json::json!({
            "key": self.key,
            "action": self.action,
            "target": target,
            "expires": self.expires,
        });
        if let Some(reason) = reason {
            detail["refusal_reason"] = serde_json::json!(reason);
        }
        sqlx::query(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
             VALUES (?,?,?,0,MAX(?,unixepoch()),?)",
        )
        .bind(&self.person)
        .bind(phase)
        .bind(&self.request)
        .bind(now)
        .bind(detail.to_string())
        .execute(database)
        .await?;
        Ok(())
    }
}

/// Check the operative role in the transaction that spends the action's proof.
pub(super) async fn spend_admin_tap(
    auth: &Auth,
    tx: &mut Transaction<'_, Sqlite>,
    session: &str,
    action: &TapAction,
    now: i64,
    command: Option<&CommandGrant>,
) -> Result<String> {
    let user: String = sqlx::query_scalar(
        concat!("SELECT u.id FROM sessions s JOIN users u ON u.id=s.user_id          WHERE s.token_hash=? AND ", crate::auth::primary_address!("s"), " AND (u.owner=1 OR u.admin=1) AND u.removed_at IS NULL"),
    )
    .bind(session)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::Denied)?;
    let bound;
    let action = if let Some(command) = command {
        let live: bool = sqlx::query_scalar("SELECT ?>MAX(?,unixepoch())")
            .bind(command.expires)
            .bind(now)
            .fetch_one(&mut **tx)
            .await?;
        if !live
            || command.person != user
            || auth
                .api_authorize_key_hash_tx(tx, &command.key, "people:write", None)
                .await?
                .as_deref()
                != Some(user.as_str())
        {
            return Err(Error::Denied);
        }
        if let Some(verified) = &command.verified {
            command
                .authorize_approver(tx, session, verified, now)
                .await?;
            command
                .audit(&mut **tx, "approval.approved", &command.target, now)
                .await?;
            return Ok(user);
        }
        bound = TapAction::PeopleCommand {
            request: command.binding.clone(),
        };
        &bound
    } else {
        action
    };
    super::require_tap_tx(tx, session, &user, action, now).await?;
    if let Some(command) = command {
        command
            .audit(&mut **tx, "approval.approved", &command.target, now)
            .await?;
    }
    Ok(user)
}

/// Record a successful People change inside the writer transaction. Only stable
/// identities and the requested role go in the audit trail.
pub(super) async fn audit_people(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    target: &str,
    action: &'static str,
    admin: Option<bool>,
    via_cli: bool,
    now: i64,
) -> Result<()> {
    let role = admin.map(|is_admin| {
        if is_admin {
            Role::Admin.name()
        } else {
            Role::Member.name()
        }
    });
    let source = if via_cli { "cli" } else { "browser" };
    let detail = serde_json::json!({"source":source,"outcome":"success","role":role});
    sqlx::query(
        "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
         VALUES (?,?,?,0,MAX(?,unixepoch()),?)",
    )
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(now)
    .bind(detail.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Invalidate all capabilities issued by a person losing People authority and audit each live link.
pub(super) async fn cancel_issued_invites(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    issuer: &str,
    via_cli: bool,
    now: i64,
) -> Result<()> {
    let cancelled: Vec<(String, bool, i64)> =
        sqlx::query_as("DELETE FROM people_invites WHERE inviter=? RETURNING id,admin,expires")
            .bind(issuer)
            .fetch_all(&mut **tx)
            .await?;
    let now: i64 = sqlx::query_scalar("SELECT MAX(?,unixepoch())")
        .bind(now)
        .fetch_one(&mut **tx)
        .await?;
    for (id, admin, expires) in cancelled {
        if expires > now {
            audit_people(
                tx,
                actor,
                &id,
                "people.invite.revoked",
                Some(admin),
                via_cli,
                now,
            )
            .await?;
        }
    }
    Ok(())
}

/// Exchange a reservation for a user inside the passkey and recovery envelope write.
pub(super) async fn redeem(
    tx: &mut Transaction<'_, Sqlite>,
    registration: &Registration,
    token: &str,
    now: i64,
) -> Result<()> {
    let admin: bool = sqlx::query_scalar(
        "DELETE FROM people_invites WHERE id=? AND username=? AND token_hash=?          AND expires>MAX(?,unixepoch()) AND ?>MAX(?,unixepoch()) AND EXISTS (SELECT 1 FROM users u WHERE u.id=people_invites.inviter AND u.removed_at IS NULL AND (u.owner=1 OR u.admin=1)) RETURNING admin",
    )
    .bind(&registration.user)
    .bind(&registration.username)
    .bind(token)
    .bind(now)
    .bind(registration.expires)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::Denied)?;
    // Spending the live reservation frees its seat inside this transaction.
    // If the account cannot take that place, rollback restores the reservation.
    if places_used(tx, now).await? >= COMMUNITY_PLACES {
        return Err(Error::PeopleFull);
    }
    sqlx::query(
        "INSERT INTO users(id,name,owner,recovery_hash,username,display_name,         recovery_version,recovery_wrap_version,admin,joined_at) VALUES (?,?,0,?,?,?,?,?,?,?)",
    )
    .bind(&registration.user)
    .bind(&registration.display_name)
    .bind(registration.recovery_hash.as_ref().ok_or(Error::Invalid)?)
    .bind(&registration.username)
    .bind(&registration.display_name)
    .bind(super::recovery::RECOVERY_FORMAT)
    .bind(super::recovery::RECOVERY_FORMAT)
    .bind(admin)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    if admin {
        super::people_ca::grant_people_ca(tx, &registration.user, &registration.user, false, now)
            .await?;
    }
    audit_people(
        tx,
        &registration.user,
        &registration.user,
        "people.invite.accepted",
        Some(admin),
        false,
        now,
    )
    .await?;
    Ok(())
}
