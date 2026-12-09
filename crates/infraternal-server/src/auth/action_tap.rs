//! Per-action passkey taps bound to the one action shown on screen (D333, D336).
//!
//! D333 asks a tap for each of these changes, even inside the browser's admin window: passkey
//! add, recovery-key rotation and the security settings. D336 binds each such tap to the one
//! action on screen ("agreed"), not to whichever change comes first after a sign-in.
//!
//! The browser names the action when it starts the passkey ceremony (`login-start` with
//! `action`). The server keeps only a digest of it on the pending ceremony, and a successful
//! finish writes that digest on the new session row (`sessions.tap_action`). The change spends it
//! inside its own writer transaction (`require_tap_tx`), and only when:
//! - the digest is this exact action with these exact parameters;
//! - the tap is younger than `ACTION_TAP_SECONDS`;
//! - it was not spent before (`tap_spent`).
//!
//! A rollback leaves the tap unspent. A plain sign-in has no `tap_action`, so it authorizes none
//! of these changes, though it still starts the admin window for everyday admin
//! actions.
//!
//! Three other per-action taps run their own ceremonies and do not use this module:
//! - Key approval (sign-in and machine join, #263): `devices::device_approve_start` starts a
//!   passkey ceremony bound to the session and the exact code. `device_approve_finish` spends it
//!   once.
//! - CA setup and CA role changes: `ca_administration` binds each ceremony to one operation
//!   (for a role change, the exact recipient and role).
use super::{Error, Result, hash};
use serde::Deserialize;

/// How long a per-action tap stays usable. The browser runs the change right after the tap
/// (local key unwrap included), so two minutes is ample and keeps a stolen session's window short.
pub(crate) const ACTION_TAP_SECONDS: i64 = 120;

/// The action a tap is for, with the parameters the screen shows. Closed list: a new per-action
/// change adds a variant here and calls `require_tap_tx` with it.
#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub(crate) enum TapAction {
    /// Start enrolling one more passkey on this account.
    #[serde(rename = "passkey.add")]
    AddPasskey,
    /// Replace this account's recovery key. The new key is made on the device after the tap,
    /// so the tap binds the action and the account (the session's user), not the key material.
    #[serde(rename = "recovery.rotate")]
    RotateRecovery,
    /// Set the server-wide API key inactivity lifetime to this many days.
    #[serde(rename = "security.settings")]
    SecuritySettings { api_key_lifetime_days: i64 },
    /// Set the server-wide browser admin window to this many minutes.
    #[serde(rename = "security.admin-window")]
    AdminWindow { admin_window_minutes: i64 },
    /// Reserve a Community place for this username and role.
    #[serde(rename = "people.invite")]
    InvitePerson {
        username: String,
        role: super::people::Role,
    },
    /// Invalidate one link and issue its replacement.
    #[serde(rename = "people.invite.rotate")]
    RotatePeopleInvite { id: String },
    /// Cancel one link and release its reservation.
    #[serde(rename = "people.invite.cancel")]
    CancelPeopleInvite { id: String },
    /// Change the role of this exact account.
    #[serde(rename = "people.role")]
    SetPersonRole {
        id: String,
        role: super::people::Role,
    },
    /// Permanently retire this exact account.
    #[serde(rename = "people.remove")]
    RemovePerson { id: String },
    /// Approve an immutable command submitted by a scoped CLI key.
    #[serde(rename = "people.command")]
    PeopleCommand { request: String },
    /// Create an API join key with the exact settings shown before the tap.
    #[serde(rename = "keys.create-join")]
    CreateJoinKey {
        /// Canonical digest of the immutable join settings.
        settings_digest: String,
    },
    /// Retire the exact API key and its signed setup policy together.
    #[serde(rename = "keys.revoke-join")]
    RevokeJoinKey {
        /// Public ID from the key's revoke review.
        key_id: String,
        /// Roster policy named in that review.
        policy_id: super::Uuid,
    },
    /// Approve exactly the immutable scope named by this request.
    #[cfg(feature = "credential-proxy")]
    #[serde(rename = "secrets.proxy.grant")]
    ProxyGrant {
        /// Digest of the one draft reviewed in the app.
        request: String,
        /// The specific host decision displayed beside the draft, when offered.
        #[serde(default)]
        host_approval: Option<infraternal_plugin_secrets::proxy_policy::HostApproval>,
    },
    /// Hand the result of this passkey sign-in to the app that holds the verifier.
    #[serde(rename = "native.sign-in")]
    NativeSignIn { challenge: String },
    /// Start moving this server to the new origin `address` (D478 M5, first owner tap).
    #[serde(rename = "server.move.start")]
    StartMove { address: String },
    /// End the open move, keeping the new address (`"new"`) or moving back (`"old"`) (D478 M1,
    /// M5, second owner tap).
    #[serde(rename = "server.move.end")]
    EndMove { keep: super::server_move::Keep },
}

impl TapAction {
    /// Refuse parameters no change could accept, before a ceremony is spent on them.
    pub(super) fn validate(&self) -> Result<()> {
        match self {
            Self::SecuritySettings {
                api_key_lifetime_days,
            } if !(1..=365).contains(api_key_lifetime_days) => Err(Error::Invalid),
            Self::AdminWindow {
                admin_window_minutes,
            } if !infraternal_plugin_api::valid_admin_window_minutes(*admin_window_minutes) => {
                Err(Error::Invalid)
            }
            Self::InvitePerson { username, .. } if !super::setup::valid_new_username(username) => {
                Err(Error::PeopleUsernameInvalid)
            }
            Self::PeopleCommand { request } => super::crypto::valid_secret(request),
            Self::CreateJoinKey { settings_digest } => super::crypto::valid_secret(settings_digest),
            Self::RevokeJoinKey { key_id, policy_id }
                if !infraternal_plugin_api::is_join_key_id(key_id) || policy_id.is_nil() =>
            {
                Err(Error::Invalid)
            }
            #[cfg(feature = "credential-proxy")]
            Self::ProxyGrant {
                request,
                host_approval,
            } => {
                super::crypto::valid_secret(request)?;
                if host_approval
                    .as_ref()
                    .is_some_and(|approval| !approval.valid())
                {
                    return Err(Error::Invalid);
                }
                Ok(())
            }
            Self::NativeSignIn { challenge } => super::crypto::valid_secret(challenge),
            // Only the serialized origin (`https://host[:port]`, no slash) is accepted, so the
            // tap's digest and the start's address can never differ by spelling.
            Self::StartMove { address } => {
                let (_, origin, _) = super::addresses::parse_origin(address)?;
                if &origin == address {
                    Ok(())
                } else {
                    Err(Error::Invalid)
                }
            }
            Self::RotatePeopleInvite { id }
            | Self::CancelPeopleInvite { id }
            | Self::SetPersonRole { id, .. }
            | Self::RemovePerson { id }
                if super::Uuid::parse_str(id).is_err() =>
            {
                Err(Error::Invalid)
            }
            _ => Ok(()),
        }
    }
}

/// Domain-separated digest of one action and its parameters, as stored on the session row.
/// The session row already binds the user, so the digest does not repeat it.
pub(crate) fn digest(action: &TapAction) -> String {
    hash(&match action {
        TapAction::AddPasskey => "infraternal/tap/v1|passkey.add".to_owned(),
        TapAction::RotateRecovery => "infraternal/tap/v1|recovery.rotate".to_owned(),
        TapAction::SecuritySettings {
            api_key_lifetime_days,
        } => format!("infraternal/tap/v1|security.settings|{api_key_lifetime_days}"),
        TapAction::AdminWindow {
            admin_window_minutes,
        } => format!("infraternal/tap/v1|security.admin-window|{admin_window_minutes}"),
        TapAction::InvitePerson { username, role } => {
            format!(
                "infraternal/tap/v1|people.invite|{username}|{}",
                role.name()
            )
        }
        TapAction::RotatePeopleInvite { id } => {
            format!("infraternal/tap/v1|people.invite.rotate|{id}")
        }
        TapAction::CancelPeopleInvite { id } => {
            format!("infraternal/tap/v1|people.invite.cancel|{id}")
        }
        TapAction::SetPersonRole { id, role } => {
            format!("infraternal/tap/v1|people.role|{id}|{}", role.name())
        }
        TapAction::RemovePerson { id } => format!("infraternal/tap/v1|people.remove|{id}"),
        TapAction::StartMove { address } => {
            format!("infraternal/tap/v1|server.move.start|{address}")
        }
        TapAction::EndMove { keep } => {
            format!("infraternal/tap/v1|server.move.end|{}", keep.name())
        }
        TapAction::PeopleCommand { request } => {
            format!("infraternal/tap/v1|people.command|{request}")
        }
        TapAction::CreateJoinKey { settings_digest } => {
            format!("infraternal/tap/v1|keys.create-join|{settings_digest}")
        }
        TapAction::RevokeJoinKey { key_id, policy_id } => {
            format!("infraternal/tap/v1|keys.revoke-join|{key_id}|{policy_id}")
        }
        #[cfg(feature = "credential-proxy")]
        TapAction::ProxyGrant {
            request,
            host_approval,
        } => host_approval.as_ref().map_or_else(
            || format!("infraternal/tap/v1|secrets.proxy.grant|{request}"),
            |approval| {
                format!(
                    "infraternal/tap/v1|secrets.proxy.grant|{request}|{}|{}",
                    approval.origin,
                    approval.choice.name(),
                )
            },
        ),
        TapAction::NativeSignIn { challenge } => {
            format!("infraternal/tap/v1|native.sign-in|{challenge}")
        }
    })
}

/// Spend this session's tap on `action`, inside the change's writer transaction.
///
/// One statement checks and spends: the session is live and unlocked, its tap was made for this
/// exact action, is younger than `ACTION_TAP_SECONDS` by both the caller's and SQLite's clock,
/// and is unspent. Any other session, action, age or a second use is `Denied`.
pub(crate) async fn require_tap_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    token_hash: &str,
    user: &str,
    action: &TapAction,
    now: i64,
) -> Result<()> {
    let spent = sqlx::query(concat!(
        "UPDATE sessions SET tap_spent=1 WHERE token_hash=? AND ",
        crate::auth::primary_address!(),
        " AND user_id=? AND unlocked=1 \
         AND expires>MAX(?,unixepoch()) AND tap_spent=0 AND tap_action=? \
         AND fresh>MAX(?,unixepoch())-? AND fresh<=MAX(?,unixepoch())"
    ))
    .bind(token_hash)
    .bind(user)
    .bind(now)
    .bind(digest(action))
    .bind(now)
    .bind(ACTION_TAP_SECONDS)
    .bind(now)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if spent != 1 {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Read-only form of `require_tap_tx`, for refusing a caller before costly work (the recovery
/// verifier's KDF). It grants nothing: the change still spends the tap in its transaction.
pub(super) async fn tap_ready(
    pool: &sqlx::SqlitePool,
    token_hash: &str,
    user: &str,
    action: &TapAction,
    now: i64,
) -> Result<bool> {
    Ok(sqlx::query_scalar(concat!(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND ",
        crate::auth::primary_address!(),
        " AND user_id=? AND unlocked=1 \
         AND expires>? AND tap_spent=0 AND tap_action=? AND fresh>?-? AND fresh<=?)"
    ))
    .bind(token_hash)
    .bind(user)
    .bind(now)
    .bind(digest(action))
    .bind(now)
    .bind(ACTION_TAP_SECONDS)
    .bind(now)
    .fetch_one(pool)
    .await?)
}

/// The session spent a tap on `action`. Passkey add spends its tap when the registration
/// starts; the finish, which may follow a slow new authenticator, checks it was this session.
pub(super) async fn tap_spent_on_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    token_hash: &str,
    user: &str,
    action: &TapAction,
    now: i64,
) -> Result<()> {
    let spent: bool = sqlx::query_scalar(concat!(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND ",
        crate::auth::primary_address!(),
        " AND user_id=? AND unlocked=1 \
         AND expires>MAX(?,unixepoch()) AND tap_spent=1 AND tap_action=?)"
    ))
    .bind(token_hash)
    .bind(user)
    .bind(now)
    .bind(digest(action))
    .fetch_one(&mut **tx)
    .await?;
    if !spent {
        return Err(Error::Denied);
    }
    Ok(())
}
