//! Who may approve a waiting request, how they name it, and what is recorded [#580].
//!
//! The device-code routes in [`super::devices`] start, inspect, approve and
//! redeem one request. This module holds the rules around the person who
//! approves:
//!
//! - [`can_approve_devices`] is the one answer to "may this person add a
//!   machine or a phone", used by every approval step;
//! - [`ApprovalTarget`] is how they name the request, by the code from its link
//!   or by its entry in the list of waiting devices;
//! - [`Auth::device_waiting`] is that list;
//! - [`record_approval`] writes the audit record in the transaction that
//!   grants the approval.
//!
//! A link or a list entry approves nothing by itself. Approval is always a
//! passkey ceremony started for that one request by a signed-in person whom
//! [`can_approve_devices`] admits.

use super::{
    Auth, Error, Result, Row, Value,
    devices::{APPROVAL_LIFETIME, JOIN_INSPECTIONS, JoinMachineRequest},
    hash, json,
};

/// Waiting devices are shared by approvers and have no account before approval.
const WAITING_DEVICES: &str = "";

/// Most waiting devices one answer lists; the newest come first.
const MAX_LISTED: i64 = 50;

/// How an approver names the one request they act on.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ApprovalTarget<'a> {
    /// The user code, from the link or the QR code the asking device showed.
    Link(&'a str),
    /// An entry of the list of waiting devices: the stored digest of that
    /// code. Only a phone or tablet that asks to join can be named this way,
    /// because only its screen shows the match words the approver compares.
    Waiting(&'a str),
}

impl<'a> From<&'a str> for ApprovalTarget<'a> {
    /// A bare string is a user code.
    fn from(code: &'a str) -> Self {
        Self::Link(code)
    }
}

impl<'a> From<&'a String> for ApprovalTarget<'a> {
    /// A bare string is a user code.
    fn from(code: &'a String) -> Self {
        Self::Link(code)
    }
}

impl ApprovalTarget<'_> {
    /// The key of the request's row. The code itself is never stored.
    pub(super) fn code_hash(self) -> String {
        match self {
            Self::Link(code) => hash(code),
            Self::Waiting(entry) => entry.to_owned(),
        }
    }

    /// Whether this way of naming a request may stand for one of this kind.
    pub(super) fn admits(self, kind: &str, request_json: Option<&str>) -> bool {
        match self {
            Self::Link(_) => true,
            Self::Waiting(_) => {
                kind == "join_machine"
                    && request_json
                        .and_then(|json| serde_json::from_str::<JoinMachineRequest>(json).ok())
                        .is_some_and(|request| request.mode == "device")
            }
        }
    }

    /// The word the audit record uses for how the request was reached.
    pub(super) fn via(self) -> &'static str {
        match self {
            Self::Link(_) => "link",
            Self::Waiting(_) => "waiting_list",
        }
    }
}

/// Read the join mode from the same request that is being inspected or approved.
pub(super) fn join_mode(request: Option<&str>) -> Option<String> {
    let request: JoinMachineRequest = serde_json::from_str(request?).ok()?;
    Some(request.mode)
}

/// Decide whether this live account may approve the stored join mode.
/// Any active person can add their own infraternal agent. Phones and tablets
/// need the Owner or an Admin, including when listed before approval.
///
/// # Errors
/// A database failure.
pub(crate) async fn can_approve_devices<'e>(
    database: impl sqlx::SqliteExecutor<'e>,
    user: &str,
    mode: Option<&str>,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL
        AND (? IN ('system','user') OR (?='device' AND (owner=1 OR admin=1))))",
    )
    .bind(user)
    .bind(mode)
    .bind(mode)
    .fetch_one(database)
    .await?)
}

/// The facts of one approval that its audit record keeps.
pub(super) struct Approved<'a> {
    /// Who approved.
    pub(super) user: &'a str,
    /// `join_machine` or `sign_in`.
    pub(super) kind: &'a str,
    /// The label the request carried.
    pub(super) device: &'a str,
    /// The scopes of a sign-in, as stored.
    pub(super) scopes: &'a str,
    /// The key lifetime of a sign-in, in seconds.
    pub(super) lifetime: i64,
    /// The machine facts of a join, as stored.
    pub(super) request_json: Option<&'a str>,
    /// The passkey that signed this approval. Absent only in tests that approve without one.
    pub(super) passkey: Option<&'a str>,
    /// How the approver reached the request; see [`ApprovalTarget::via`].
    pub(super) via: &'static str,
}

/// Record one approval in the transaction that grants it, so neither exists
/// without the other (D154 G9). It goes to the audit table that already holds
/// the other host and mesh changes. The record holds no code, token or key.
///
/// # Errors
/// A database failure, or a stored join request that no longer parses.
pub(super) async fn record_approval(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    approved: Approved<'_>,
    now: i64,
) -> Result<()> {
    let (action, resource, mut detail) = if approved.kind == "join_machine" {
        let request: JoinMachineRequest =
            serde_json::from_str(approved.request_json.ok_or(Error::Invalid)?)?;
        (
            "device.approve",
            request.host_id.to_string(),
            json!({
                "name": request.hostname,
                "mode": request.mode,
                "key_fingerprint": request.key_fingerprint,
            }),
        )
    } else {
        (
            "sign_in.approve",
            approved.device.to_owned(),
            json!({
                "scopes": serde_json::from_str::<Value>(approved.scopes)?,
                "lifetime_seconds": approved.lifetime,
            }),
        )
    };
    detail["via"] = json!(approved.via);
    detail["passkey"] = json!(approved.passkey);
    sqlx::query(
        "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
         VALUES (?,?,?,0,?,?)",
    )
    .bind(approved.user)
    .bind(action)
    .bind(resource)
    .bind(now)
    .bind(detail.to_string())
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Register before acknowledging a subscription. The socket gates the shared
    /// approval list by role and uses the authenticated account for report changes.
    pub(crate) fn inbox_events(&self, account: Option<&str>) -> super::AccountSubscription {
        self.inbox_changes
            .subscribe(account.unwrap_or(WAITING_DEVICES))
    }

    /// Wake just the owner whose authorized report list changed.
    #[cfg(feature = "remote")]
    pub(crate) fn publish_access_inbox(&self, owner: &str) {
        self.inbox_changes.publish(owner, None);
    }

    /// Finish the write and publish both affected views even if an HTTP caller leaves.
    pub(super) async fn commit_device_inbox(
        &self,
        tx: sqlx::Transaction<'static, sqlx::Sqlite>,
        waiting_changed: bool,
        poll_hash: Option<String>,
    ) -> Result<()> {
        if !waiting_changed && poll_hash.is_none() {
            return Ok(tx.commit().await?);
        }
        let auth = self.clone();
        super::committed::run(Box::pin(async move {
            tx.commit().await?;
            if waiting_changed {
                auth.inbox_changes.publish(WAITING_DEVICES, None);
            }
            if let Some(poll_hash) = poll_hash {
                auth.join_approval_changes.publish(&poll_hash, None);
            }
            Ok(())
        }))
        .await
    }

    /// The phones and tablets waiting to be approved, newest first, with the
    /// match words each one is showing. Only a person who may approve them sees
    /// the list. Listing spends none of a request's inspections.
    ///
    /// Anybody who can reach the server can start a request, so an entry proves
    /// nothing: the approver compares its words with the device in front of
    /// them.
    pub(crate) async fn device_waiting(&self, session_token: &str, now: i64) -> Result<Value> {
        let session = self.session(session_token, now).await?;
        if !can_approve_devices(&self.pool, &session.user_id, Some("device")).await? {
            return Err(Error::Denied);
        }
        let rows = sqlx::query(
            "SELECT code_hash,request_json,expires FROM approvals \
             WHERE kind='join_machine' AND user_id IS NULL AND expires>? AND inspect_attempts<? \
             AND json_extract(request_json,'$.mode')='device' \
             ORDER BY expires DESC, code_hash LIMIT ?",
        )
        .bind(now)
        .bind(JOIN_INSPECTIONS)
        .bind(MAX_LISTED)
        .fetch_all(&self.pool)
        .await?;
        let mut devices = Vec::with_capacity(rows.len());
        for row in rows {
            let entry: String = row.get("code_hash");
            let request: JoinMachineRequest = serde_json::from_str(row.get("request_json"))?;
            let words = infraternal_sign_in::stored_match_words(&entry, &request.key_digest()?)
                .map_err(|_| Error::Invalid)?;
            let expires: i64 = row.get("expires");
            devices.push(json!({
                "request": entry,
                "name": request.hostname,
                "match_words": words,
                "expires_in": (expires - now).clamp(0, APPROVAL_LIFETIME),
            }));
        }
        Ok(json!({ "devices": devices }))
    }
}
