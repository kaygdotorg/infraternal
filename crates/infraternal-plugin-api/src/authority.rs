//! The one authority check every caller of a governed action passes (D318, D333, D400, D410, #686).
//!
//! A *governed* action is declared once, in its plugin's descriptor: id, input, target, effect,
//! the grant on the target and the API-key scope. Every surface (the local command on the server
//! machine, a remote command, the HTTP API, the web canvas and MCP) reaches the same handler, and
//! that handler runs only through [`dispatch`]:
//!
//! 1. The caller's [`SocketHost`](crate::SocketHost) admits the call. The host knows who the caller
//!    is because it authenticated them itself: a browser session, an API key, or the local
//!    operator's kernel peer credentials. The server's single check decides. A host that does not
//!    implement admission refuses, so a new adapter cannot skip the check by forgetting it.
//! 2. The handler gets an [`Admission`]. It repeats the check after slow work and inside the
//!    writer transaction that commits, naming the target it resolved, so a key revoked or a window
//!    closed meanwhile changes nothing.
//! 3. The admission records the outcome on the call's single audit entry.
//!
//! The proof a call needs follows from the action itself ([`ActionDef::proof`], D333); who may act
//! on a target is the action's [`Grant`], evaluated by the same check inside the caller's
//! transaction.

use crate::{ActionDef, Effect};
#[cfg(feature = "socket-host")]
use crate::{Operation, SocketHost};
#[cfg(feature = "socket-host")]
use std::{future::Future, sync::Arc};

/// The request header with which a bearer client says which surface it is, for the audit record.
///
/// It is a label the client reports about itself. It grants nothing: authority comes only from the
/// key.
pub const SURFACE_HEADER: &str = "infraternal-surface";

/// Where a call came from, as the audit names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    /// A command on the server machine, over the private control socket (D400).
    Local,
    /// The web canvas, over the signed-in browser's socket.
    Web,
    /// The HTTP API with an API key, from a client that named no surface of its own.
    Api,
    /// The `infraternal` command on another machine, with its API key.
    Cli,
    /// The MCP server, with an API key.
    Mcp,
}

impl Surface {
    /// The word stored in the audit record and sent in [`SURFACE_HEADER`].
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Web => "web",
            Self::Api => "api",
            Self::Cli => "cli",
            Self::Mcp => "mcp",
        }
    }

    /// The surface of a bearer request from its [`SURFACE_HEADER`] value.
    ///
    /// Only the two client names are accepted. Anything else is plain [`Surface::Api`], so a
    /// bearer request can never be recorded as the local operator or as the web canvas.
    #[must_use]
    pub fn reported(header: Option<&str>) -> Self {
        match header {
            Some("cli") => Self::Cli,
            Some("mcp") => Self::Mcp,
            _ => Self::Api,
        }
    }
}

/// What D333 asks a caller to prove for an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// A read: a live session or an in-scope key.
    Live,
    /// An ordinary admin change uses the configured browser admin window or an approved key scope.
    AdminWindow,
    /// One of D333's tap-each-time changes: its own passkey approval on every surface (D425).
    EachTime,
}

impl ActionDef {
    /// The proof D333 asks for this action, derived from its declaration so it cannot drift:
    /// `fresh_passkey` marks the tap-each-time list, a read needs no tap, and every other change
    /// is an ordinary admin action.
    #[must_use]
    pub const fn proof(&self) -> Proof {
        if self.fresh_passkey {
            Proof::EachTime
        } else if matches!(self.effect, Effect::Read) {
            Proof::Live
        } else {
            Proof::AdminWindow
        }
    }
}

/// The policy result that asks for a sign-in step before an action may continue (D427).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Challenge {
    /// A recent browser tap or approval of these exact arguments.
    Passkey {
        /// What completing the tap proves.
        purpose: PasskeyPurpose,
    },
    /// A step-up through the configured identity provider.
    Oidc,
}

/// Why the route needs a passkey tap, separate from the adapter that displays it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyPurpose {
    /// Start a new browser admin window.
    RenewAdminWindow,
    /// Approve one action with the reviewed arguments.
    ApproveAction,
}

impl Challenge {
    /// The browser admin window has closed.
    pub const RENEW_ADMIN_WINDOW: Self = Self::Passkey {
        purpose: PasskeyPurpose::RenewAdminWindow,
    };
    /// The caller needs a tap bound to this exact action.
    pub const APPROVE_ACTION: Self = Self::Passkey {
        purpose: PasskeyPurpose::ApproveAction,
    };

    /// Stable code for this challenge on every surface and in the audit.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::RENEW_ADMIN_WINDOW => "proof_required",
            Self::APPROVE_ACTION | Self::Oidc => "approval_needed",
        }
    }

    /// Plain fallback for clients that render the server's error text.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::RENEW_ADMIN_WINDOW => crate::CONFIRM_AGAIN,
            Self::APPROVE_ACTION | Self::Oidc => "approval needed",
        }
    }
}

/// The issued request a challenge can carry. The link and code must stay out of logs.
#[derive(serde::Serialize)]
pub struct ChallengeDelivery {
    /// Stable request ID for resuming the same action.
    pub request_id: String,
    /// Opens the exact review. The adapter can render this as a QR code.
    pub approval_url: String,
    /// Short code that lets the person match the review to their request.
    pub user_code: String,
    /// Expiry of the request in Unix seconds.
    pub expires: i64,
}

/// A typed event returned by the action route. Adapters render its contents (D427).
#[derive(serde::Serialize)]
pub struct ChallengeEvent<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    code: &'static str,
    error: &'static str,
    action_id: &'a str,
    challenge: Challenge,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    delivery: Option<ChallengeDelivery>,
}

impl<'a> ChallengeEvent<'a> {
    /// Create the event for the action ID the route resolved.
    #[must_use]
    pub const fn new(action_id: &'a str, challenge: Challenge) -> Self {
        Self {
            event_type: "challenge",
            code: challenge.code(),
            error: challenge.message(),
            action_id,
            challenge,
            delivery: None,
        }
    }

    /// Attach the bound request issued by the shared approval service.
    #[must_use]
    pub fn with_delivery(mut self, delivery: ChallengeDelivery) -> Self {
        self.delivery = Some(delivery);
        self
    }
}

/// Why the check refused a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The caller is unknown or no longer live, lacks the key scope, or holds no grant on the
    /// target.
    NotPermitted,
    /// The caller has authority for the action and must complete this sign-in step.
    Challenge(Challenge),
    /// The check could not be made, so nothing was allowed.
    Unavailable,
}

impl Refusal {
    /// The fixed reply a caller sees. Only a missing proof asks the browser to renew its tap.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::NotPermitted => "not permitted",
            Self::Challenge(challenge) => challenge.message(),
            Self::Unavailable => "action unavailable",
        }
    }

    /// The word stored as the result of a refused audit entry.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotPermitted => "not_permitted",
            Self::Challenge(challenge) => challenge.code(),
            Self::Unavailable => "unavailable",
        }
    }
}

impl From<Refusal> for &'static str {
    fn from(refusal: Refusal) -> Self {
        refusal.message()
    }
}

/// A call failed with a known authority outcome or a fixed handler message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionError {
    /// The governed route's refusal or challenge.
    Refused(Refusal),
    /// A fixed message from the handler.
    Handler(&'static str),
}

impl ActionError {
    /// The fallback message used by text-only callers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Refused(refusal) => refusal.message(),
            Self::Handler(message) => message,
        }
    }

    /// Encode a challenge from this outcome for an adapter.
    #[must_use]
    pub const fn challenge_event(self, action_id: &str) -> Option<ChallengeEvent<'_>> {
        match self {
            Self::Refused(Refusal::Challenge(challenge)) => {
                Some(ChallengeEvent::new(action_id, challenge))
            }
            _ => None,
        }
    }
}

impl From<Refusal> for ActionError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl From<&'static str> for ActionError {
    /// Existing handlers use the shared admin-window message after their commit checks.
    fn from(message: &'static str) -> Self {
        if message == crate::CONFIRM_AGAIN {
            Self::Refused(Refusal::Challenge(Challenge::RENEW_ADMIN_WINDOW))
        } else {
            Self::Handler(message)
        }
    }
}

impl AuditReason for ActionError {
    fn reason(&self) -> &'static str {
        self.message()
    }
}

/// The fixed, public reason a handler's failure is recorded with. Never caller text.
pub trait AuditReason {
    /// A short sentence chosen by the code, safe to store and show.
    fn reason(&self) -> &'static str;
}

impl AuditReason for &'static str {
    fn reason(&self) -> &'static str {
        self
    }
}

/// Who may act on one target, evaluated for a person inside the check's own transaction.
///
/// A plugin describes the grant of the target it owns (the server itself, one mesh node, "any mesh
/// node"); the check decides whether to ask it. The local operator is never asked (D400).
#[cfg(feature = "socket-host")]
pub trait Grant: Send + Sync {
    /// Whether `person` holds this grant now.
    fn held<'a>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'static, sqlx::Sqlite>,
        person: &'a str,
    ) -> Operation<'a, Result<bool, Refusal>>;
}

/// The grant on the server itself: its owner or an administrator (D410, #643). A removed account
/// holds nothing, whatever its role columns still say.
#[cfg(feature = "socket-host")]
pub struct ServerAdmin;

#[cfg(feature = "socket-host")]
impl Grant for ServerAdmin {
    fn held<'a>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'static, sqlx::Sqlite>,
        person: &'a str,
    ) -> Operation<'a, Result<bool, Refusal>> {
        Box::pin(async move {
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND (owner=1 OR admin=1) AND removed_at IS NULL)")
                .bind(person)
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| Refusal::Unavailable)
        })
    }
}

/// One call to a governed action, as its handler describes it to the check.
#[cfg(feature = "socket-host")]
pub struct ActionCall<'a> {
    /// The declared action: its proof, key scope and audit id.
    pub action: ActionDef,
    /// What the call acts on, for the audit and the log. Only validated identifiers and setting
    /// values belong here; the handler can replace it with the resolved one
    /// ([`Admission::name_target`]).
    pub target: Option<String>,
    /// What the caller must hold to be admitted at all. A handler that resolves a narrower target
    /// checks that target's grant again with [`Admission::check`].
    pub grant: &'a dyn Grant,
}

/// The exact identity of a pending write handed to another server process.
#[cfg(feature = "socket-host")]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RestartAudit {
    /// SQLite's row number. A database restore can reuse it.
    pub row: i64,
    /// A unique admission ID. It stays the same through a restore or retry.
    pub admission: String,
}

/// A call the check admitted. The handler holds it while it works; it is the only way to ask
/// the same question again and to record the outcome.
#[cfg(feature = "socket-host")]
pub trait Admission: Send + Sync {
    /// The account the call acts for. `None` only for the local operator of a server that has no
    /// owner yet.
    fn person(&self) -> Option<&str>;

    /// Where the call came from.
    fn surface(&self) -> Surface;

    /// Record the target the handler resolved, replacing what the input named.
    fn name_target(&self, target: String);

    /// Record a refusal decided outside a database recheck so [`Admission::finish`] marks the
    /// entry denied with that refusal's code.
    fn note_refusal(&self, _refusal: Refusal) {}

    /// Check the same caller, proof and `grant` again, in a transaction of its own. Use it after
    /// slow work, right before an effect that is not a database write.
    ///
    /// The caller must not hold an open transaction on the same database.
    fn recheck<'a>(&'a self, grant: &'a dyn Grant) -> Operation<'a, Result<(), Refusal>>;

    /// The same check inside the caller's transaction, so the answer holds until that
    /// transaction commits.
    fn check<'a>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'static, sqlx::Sqlite>,
        grant: &'a dyn Grant,
    ) -> Operation<'a, Result<(), Refusal>>;

    /// Record a successful read before releasing its result.
    fn finish_read(&self) -> Operation<'_, Result<(), Refusal>> {
        Box::pin(async {
            self.finish(Ok(())).await;
            Ok(())
        })
    }

    /// Save the verified target and give the next server the pending write's stable identity.
    /// An unrecorded local call returns no audit.
    fn persist_restart_target(
        &self,
        target: String,
    ) -> Operation<'_, Result<Option<RestartAudit>, &'static str>> {
        self.name_target(target);
        Box::pin(async { Ok(None) })
    }

    /// Complete this call's audit entry with what happened.
    fn finish(&self, outcome: Result<(), &'static str>) -> Operation<'_, ()>;
}

/// Run a governed action: the only path from a call to its handler.
///
/// The host admits the call or nothing runs. `run` does the work with the admission. A read's
/// answer is released only if the caller still passes the check afterwards. The outcome is recorded
/// once. A cancelled call never reaches [`Admission::finish`]; the host records it when the
/// admission is dropped, or closes its open entry later.
///
/// # Errors
/// The refusal, or the handler's own error.
#[cfg(feature = "socket-host")]
pub async fn dispatch<T, E, F>(
    host: &dyn SocketHost,
    call: ActionCall<'_>,
    run: impl FnOnce(Arc<dyn Admission>) -> F,
) -> Result<T, E>
where
    E: From<Refusal> + AuditReason,
    F: Future<Output = Result<T, E>>,
{
    let admission = host.admit(&call).await?;
    let mut result = run(Arc::clone(&admission)).await;
    if call.action.proof() == Proof::Live
        && result.is_ok()
        && let Err(refusal) = admission.recheck(call.grant).await
    {
        result = Err(refusal.into());
    }
    if call.action.proof() == Proof::Live && result.is_ok() {
        admission.finish_read().await?;
    } else {
        admission
            .finish(result.as_ref().map(|_| ()).map_err(AuditReason::reason))
            .await;
    }
    result
}

/// The D333 proof of a declaration, the surface a bearer may report and the order of [`dispatch`].
#[cfg(test)]
#[path = "authority_tests.rs"]
mod tests;
