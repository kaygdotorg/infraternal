//! Persists release opt-in atomically and delegates bounded verified lookups without polling [198,226].
use crate::applier::{RollbackReview, Unavailable, UpdateApplier};
use crate::descriptor::{
    CHANNEL_GET, CHANNEL_SET, EDGE_WARNING, LATEST, LATEST_CANCEL, UPDATE_ACTIONS, UPDATE_APPLY,
    UPDATE_CANCEL, UPDATE_CHECK, UPDATE_HISTORY, UPDATE_ROLLBACK, UPDATE_SETTINGS, UPDATE_STATUS,
};
use crate::update::{Admission, Outcome, Updater};
use infraternal_plugin_api::{
    ActionDef, Operation, SocketHost,
    authority::{self, ActionCall, ActionError, ServerAdmin},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// The server supplies its existing download/signature engines; a disabled plugin owns no work.
pub trait ReleaseLookup: Send + Sync {
    fn latest<'a>(&'a self, channel: &'a str) -> Operation<'a, Result<Value, &'static str>>;
    /// Check whether a first-time Mac install can use the selected channel.
    fn latest_mac<'a>(&'a self, _channel: &'a str) -> Operation<'a, Result<Value, &'static str>> {
        Box::pin(async { Err("Mac release checks are unavailable") })
    }
    /// The persisted update state (#211 S3) as JSON; see [`crate::update::UpdateState`].
    /// Lookups without server state report that updates are unavailable.
    /// # Errors
    /// A fixed public reason when this lookup has no update state.
    fn update_status(&self) -> Result<Value, &'static str> {
        Err("updates unavailable")
    }
    /// The server's updater, when this host runs one (#211 S5): the check, apply and
    /// cancel actions work through it. A lookup without one answers those actions with
    /// its own reason (why updates are off here).
    /// # Errors
    /// A fixed public reason when this host has no updater.
    fn updater(&self) -> Result<Arc<Updater>, &'static str> {
        Err("updates unavailable")
    }
    /// The update history, oldest first (#211 S5).
    fn update_history(&self) -> Vec<crate::history::Entry> {
        Vec::new()
    }
}

/// The normal lookup accepts an empty object. A Mac install explicitly asks for stricter metadata.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LatestInput {
    #[serde(default)]
    platform: LatestPlatform,
    /// Optional socket identifier used to cancel this particular Mac check.
    pub(crate) request: Option<uuid::Uuid>,
}

/// Which metadata must be authenticated for this call.
#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum LatestPlatform {
    /// Read ordinary release metadata without checking installer availability.
    #[default]
    #[serde(skip_deserializing)]
    General,
    /// Require metadata a first-time Mac install can use.
    Macos,
}

/// The cancellation identifier must match the check that owns it on this connection.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelMacCheck {
    /// The identifier sent with the in-flight call.
    request: uuid::Uuid,
}

/// `release.latest.cancel`: the caller is admitted by the authority check as the owner or an
/// administrator, like the check it ends (D318). Only then `stop` gets the request identifier, and ends that check if it
/// belongs to the caller's connection.
///
/// # Errors
/// The check's refusal, or invalid input.
pub(crate) async fn cancel_latest(
    input: &[u8],
    host: &dyn SocketHost,
    stop: impl FnOnce(uuid::Uuid) + Send,
) -> Result<Value, &'static str> {
    authority::dispatch(
        host,
        ActionCall {
            action: LATEST_CANCEL,
            target: None,
            grant: &ServerAdmin,
        },
        |_| async move {
            let CancelMacCheck { request } =
                serde_json::from_slice(input).map_err(|_| "invalid input")?;
            stop(request);
            Ok(json!({}))
        },
    )
    .await
}

/// Recognize a Mac request without repeating the release input grammar in the worker.
pub(crate) fn mac_request(input: &[u8]) -> Option<LatestInput> {
    let parsed: LatestInput = serde_json::from_slice(input).ok()?;
    matches!(parsed.platform, LatestPlatform::Macos).then_some(parsed)
}

/// Read both channel settings from one row so a concurrent change cannot split them.
const CHANNEL_SETTINGS_SQL: &str = "SELECT enabled,COALESCE(json_extract(settings,'$.channel'),'stable') FROM plugin_settings WHERE role='server' AND plugin='release'";

/// Read the switch under the writer lock before replacing the channel.
const CHANNEL_ENABLED_SQL: &str = "SELECT COALESCE((SELECT enabled FROM plugin_settings WHERE role='server' AND plugin='release'),1)";

/// Change only the channel so updates to other settings are preserved.
const SAVE_CHANNEL_SQL: &str = "INSERT INTO plugin_settings(role,plugin,enabled,settings) VALUES('server','release',1,json_object('channel',?)) ON CONFLICT(role,plugin) DO UPDATE SET settings=json_set(plugin_settings.settings,'$.channel',?)";

/// Read the release plugin's switch and channel from the server database, with the
/// plugin's defaults (on, stable) when nothing is saved.
///
/// A disabled plugin reports `(false, _)` before its channel is validated, so a
/// switched-off feature never reports a configuration error.
/// # Errors
/// A fixed public reason when the database cannot be read or an enabled plugin's
/// saved channel is neither stable nor edge.
pub async fn settings(pool: &SqlitePool) -> Result<(bool, String), &'static str> {
    let saved = sqlx::query_as(CHANNEL_SETTINGS_SQL)
        .fetch_optional(pool)
        .await
        .map_err(|_| "release unavailable")?;
    checked_settings(saved)
}

/// Apply the shared defaults and validate the channel only when release is enabled.
fn checked_settings(saved: Option<(bool, String)>) -> Result<(bool, String), &'static str> {
    let (enabled, channel) = saved.unwrap_or_else(|| (true, "stable".into()));
    if enabled && !matches!(channel.as_str(), "stable" | "edge") {
        return Err("invalid release channel setting");
    }
    Ok((enabled, channel))
}

/// Read or change the channel of an existing server as its local operator.
///
/// The caller checks ownership and file permissions before calling this entry point.
/// Open without CREATE and leave the file's existing journal mode in place.
///
/// # Errors
/// Returns the same public errors as the socket service for unavailable or invalid
/// settings and unconfirmed edge changes.
pub async fn local_channel(
    path: std::path::PathBuf,
    new_channel: Option<String>,
    confirmed: bool,
) -> Result<String, &'static str> {
    use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};

    tokio::task::spawn_blocking(move || {
        let unavailable = |_| "release unavailable";
        let mut conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| "existing server unavailable")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| "existing server unavailable")?;
        conn.pragma_update(None, "foreign_keys", true)
            .map_err(|_| "existing server unavailable")?;

        if let Some(channel) = new_channel {
            check_channel_switch(&channel, confirmed)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(unavailable)?;
            let enabled: bool = tx
                .query_row(CHANNEL_ENABLED_SQL, [], |row| row.get(0))
                .map_err(unavailable)?;
            if !enabled {
                return Err("release unavailable");
            }
            tx.execute(SAVE_CHANNEL_SQL, [&channel, &channel])
                .map_err(unavailable)?;
            tx.commit().map_err(unavailable)?;
            return Ok(channel);
        }
        let saved = conn
            .query_row(CHANNEL_SETTINGS_SQL, [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()
            .map_err(unavailable)?;
        let (enabled, channel) = checked_settings(saved)?;
        enabled.then_some(channel).ok_or("release unavailable")
    })
    .await
    .map_err(|_| "release unavailable")?
}

/// [`settings`] as the reader the updater takes.
#[must_use]
pub fn settings_reader(pool: SqlitePool) -> crate::update::Settings {
    Arc::new(move || {
        let pool = pool.clone();
        Box::pin(async move { settings(&pool).await })
    })
}
/// One stateless service serves every adapter. The `release.update.*` actions and the Mac
/// release check run only through the authority check ([`ReleaseService::call`] with a host that
/// admits them).
#[derive(Clone)]
pub struct ReleaseService {
    pool: SqlitePool,
    lookup: Arc<dyn ReleaseLookup>,
    writer_admission: Arc<Semaphore>,
    /// Applies a staged release and undoes the last update (S4); refuses until S4 is built in.
    applier: Arc<dyn UpdateApplier>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelSet {
    channel: String,
    #[serde(default)]
    confirmed: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
/// The input of `release.update.check` and `release.update.apply`: an optional exact version.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Versioned {
    version: Option<String>,
}
/// The input of `release.update.settings`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuietSet {
    /// How long nobody may type or attach before an automatic update applies.
    quiet_minutes: Option<u32>,
    /// Whether a staged release applies by itself (J1130); `false` leaves applying to the owner.
    automatic: Option<bool>,
}
/// Parse an optional exact version (kept out of line, like the other parsers).
#[inline(never)]
fn parse_versioned(input: &[u8]) -> Result<Versioned, serde_json::Error> {
    serde_json::from_slice(input)
}
/// Parse the quiet-window setting (kept out of line, like the other parsers).
#[inline(never)]
fn parse_quiet(input: &[u8]) -> Result<QuietSet, serde_json::Error> {
    serde_json::from_slice(input)
}
/// The quiet window when nobody set one: no typing or attaching for 5 minutes.
pub const DEFAULT_QUIET_MINUTES: u32 = 5;
/// Longest quiet window the owner may set (one day).
pub const MAX_QUIET_MINUTES: u32 = 1440;
// Keep LTO from cloning these identical schema parsers into the local and socket call futures.
#[inline(never)]
fn parse_channel_set(input: &[u8]) -> Result<ChannelSet, serde_json::Error> {
    serde_json::from_slice(input)
}

/// Enforce the same channel names and edge confirmation for local and socket calls.
fn check_channel_switch(channel: &str, confirmed: bool) -> Result<(), &'static str> {
    if !matches!(channel, "stable" | "edge") {
        return Err("invalid input");
    }
    if channel == "edge" && !confirmed {
        return Err(EDGE_WARNING);
    }
    Ok(())
}
#[inline(never)]
fn parse_empty(input: &[u8]) -> Result<Empty, serde_json::Error> {
    serde_json::from_slice(input)
}
impl ReleaseService {
    /// Bind the service to the server database and its release lookup. Apply and rollback
    /// refuse until an applier is added with [`ReleaseService::with_applier`].
    #[must_use]
    pub fn new(pool: SqlitePool, lookup: Arc<dyn ReleaseLookup>) -> Self {
        Self {
            pool,
            lookup,
            writer_admission: Arc::new(Semaphore::new(1)),
            applier: Arc::new(Unavailable),
        }
    }
    /// Plug in the apply step (S4). Without it apply and rollback refuse with a plain reason.
    #[must_use]
    pub fn with_applier(mut self, applier: Arc<dyn UpdateApplier>) -> Self {
        self.applier = applier;
        self
    }
    /// Run one release action.
    ///
    /// The seven update actions ([`UPDATE_ACTIONS`]) and `release.latest` with a host go through
    /// the single authority check (D318): `host` must admit the call, so a call without a host
    /// reaches no update action and no Mac check. The channel actions and the plain
    /// `release.latest` keep their own rule without a host: they are the local `server release`
    /// and `server channel` commands on the private database. A host that changes the channel
    /// must be the owner or an administrator, with a fresh session rechecked at commit.
    /// # Errors
    /// Refuses disabled features, invalid input, unconfirmed edge, revoked authority and unverified releases.
    pub async fn call(
        &self,
        action: &str,
        input: &[u8],
        host: Option<&dyn SocketHost>,
    ) -> Result<Value, &'static str> {
        self.call_event(action, input, host)
            .await
            .map_err(ActionError::message)
    }

    /// Call the same route while retaining a challenge for the wire adapter.
    pub(crate) async fn call_event(
        &self,
        action: &str,
        input: &[u8],
        host: Option<&dyn SocketHost>,
    ) -> Result<Value, ActionError> {
        if input.len() > 1024 || input.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(ActionError::Handler("invalid input"));
        }
        if let Some(definition) = UPDATE_ACTIONS.iter().find(|update| update.id == action) {
            return self.update(*definition, input, host).await;
        }
        self.call_legacy(action, input, host)
            .await
            .map_err(ActionError::from)
    }

    /// Release checks and channel preferences use the legacy handler.
    async fn call_legacy(
        &self,
        action: &str,
        input: &[u8],
        host: Option<&dyn SocketHost>,
    ) -> Result<Value, &'static str> {
        if action == LATEST.id {
            return self.latest_for(input, host).await;
        }
        if let Some(host) = host {
            let owner: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND (owner=1 OR admin=1))",
            )
            .bind(host.user_id())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| "release unavailable")?;
            if !owner {
                return Err("not permitted");
            }
        }
        if action == CHANNEL_SET.id {
            let setting = parse_channel_set(input).map_err(|_| "invalid input")?;
            check_channel_switch(&setting.channel, setting.confirmed)?;
            // BEGIN IMMEDIATE may wait on another writer for SQLite's busy timeout.
            // Admit one release writer so waiters do not occupy shared authority slots.
            let _writer = self
                .writer_admission
                .acquire()
                .await
                .map_err(|_| "release unavailable")?;
            let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool)
                .await
                .map_err(|_| "release unavailable")?;
            let enabled: bool = sqlx::query_scalar(CHANNEL_ENABLED_SQL)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| "release unavailable")?;
            if !enabled {
                return Err("release unavailable");
            }
            sqlx::query(SAVE_CHANNEL_SQL)
                .bind(&setting.channel)
                .bind(&setting.channel)
                .execute(&mut *tx)
                .await
                .map_err(|_| "release unavailable")?;
            // Writes may trigger authority changes. Recheck owner/freshness after the write, where rollback still protects the setting.
            if let Some(host) = host {
                let live_admin: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND users.id=? AND (users.owner=1 OR users.admin=1) AND sessions.unlocked=1 AND sessions.expires>unixepoch())",
                )
                .bind(host.token_hash())
                .bind(host.user_id())
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| "release unavailable")?;
                let now: i64 = sqlx::query_scalar("SELECT unixepoch()")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|_| "release unavailable")?;
                if !live_admin {
                    return Err("not permitted");
                }
                if !infraternal_plugin_api::fresh_session_tx(
                    &mut tx,
                    host.token_hash(),
                    host.user_id(),
                    now,
                    infraternal_plugin_api::ADMIN_WINDOW_SECONDS,
                )
                .await
                .map_err(|_| "release unavailable")?
                {
                    return Err(infraternal_plugin_api::CONFIRM_AGAIN);
                }
            }
            tx.commit().await.map_err(|_| "release unavailable")?;
            return Ok(json!({"channel":setting.channel}));
        }
        parse_empty(input).map_err(|_| "invalid input")?;
        let (enabled, channel) = settings(&self.pool).await?;
        if !enabled {
            return Err("release unavailable");
        }
        if action == CHANNEL_GET.id {
            Ok(json!({"channel":channel}))
        } else {
            Err("invalid input")
        }
    }

    /// `release.latest` for its caller: the newest verified release, or whether a Mac can install
    /// from the channel (#685). A caller with a host is admitted by the authority check as the
    /// owner or an administrator and checked again before the answer is released (D318); it reads, so it needs no
    /// tap. A call without a host is the local `server release latest` command, which asks for
    /// no Mac check.
    async fn latest_for(
        &self,
        input: &[u8],
        host: Option<&dyn SocketHost>,
    ) -> Result<Value, &'static str> {
        let Some(host) = host else {
            if mac_request(input).is_some() {
                return Err("not permitted");
            }
            return self.latest(input).await;
        };
        authority::dispatch(
            host,
            ActionCall {
                action: LATEST,
                target: None,
                grant: &ServerAdmin,
            },
            |_| self.latest(input),
        )
        .await
    }

    /// Resolve the channel inside the same call that checks its metadata.
    async fn latest(&self, input: &[u8]) -> Result<Value, &'static str> {
        let input: LatestInput = serde_json::from_slice(input).map_err(|_| "invalid input")?;
        let (enabled, channel) = settings(&self.pool).await?;
        if !enabled {
            return Err("release unavailable");
        }
        match input.platform {
            LatestPlatform::General if input.request.is_none() => {
                self.lookup.latest(&channel).await
            }
            LatestPlatform::General => Err("invalid input"),
            LatestPlatform::Macos => {
                let result = self.lookup.latest_mac(&channel).await?;
                if settings(&self.pool).await? != (true, channel) {
                    return Err("the release channel changed during the check");
                }
                Ok(result)
            }
        }
    }

    /// The one path of an update action: the caller is admitted for the [`ServerAdmin`] grant, the handler
    /// runs, and the call's single audit entry records the outcome.
    async fn update(
        &self,
        definition: ActionDef,
        input: &[u8],
        host: Option<&dyn SocketHost>,
    ) -> Result<Value, ActionError> {
        // No caller, nobody to admit. The local operator is a host like every other caller.
        let host = host.ok_or("not permitted")?;
        let target = self.named_target(definition.id, input).await;
        authority::dispatch(
            host,
            ActionCall {
                action: definition,
                target,
                grant: &ServerAdmin,
            },
            |admission| async move {
                self.run_update(definition.id, input, admission)
                    .await
                    .map_err(ActionError::from)
            },
        )
        .await
    }

    /// What an update call acts on, for the audit and the log, known before anything happens: the
    /// release named or found waiting, the version a roll back restores, or the new settings. A
    /// check without a version names the channel until it finds a release. Only well-formed
    /// versions, channel names and the settings' own values; never other caller text.
    async fn named_target(&self, action: &str, input: &[u8]) -> Option<String> {
        if action == UPDATE_SETTINGS.id {
            return named_settings(input);
        }
        if action == UPDATE_ROLLBACK.id {
            return self.applier.rollback_plan().map(|plan| plan.to);
        }
        if action == UPDATE_CANCEL.id {
            return self.saved_release("hold");
        }
        if action == UPDATE_APPLY.id {
            return named_version(input).or_else(|| self.saved_release("staged"));
        }
        if action == UPDATE_CHECK.id {
            return match named_version(input) {
                Some(version) => Some(version),
                None => settings(&self.pool).await.ok().map(|(_, channel)| channel),
            };
        }
        None
    }

    /// The well-formed release version the update state holds under `field`.
    fn saved_release(&self, field: &str) -> Option<String> {
        let state = self.lookup.update_status().ok()?;
        state[field]
            .as_str()
            .filter(|version| infraternal_plugin_api::release_version::channel(version).is_some())
            .map(str::to_owned)
    }

    /// The effect of one admitted update action.
    async fn run_update(
        &self,
        action: &str,
        input: &[u8],
        admission: Arc<dyn authority::Admission>,
    ) -> Result<Value, &'static str> {
        if action == UPDATE_CHECK.id {
            return self.update_check(input, admission).await;
        }
        if action == UPDATE_APPLY.id {
            return self.update_apply(input, admission.as_ref()).await;
        }
        if action == UPDATE_SETTINGS.id {
            return self.update_settings(input, admission.as_ref()).await;
        }
        if action == UPDATE_ROLLBACK.id {
            let review: RollbackReview =
                serde_json::from_slice(input).map_err(|_| "invalid input")?;
            self.confirm_rollback(&review, admission.surface())?;
            let started = self.applier.rollback(admission.clone(), review).await?;
            admission.name_target(started.to.clone());
            return to_json(started);
        }
        parse_empty(input).map_err(|_| "invalid input")?;
        if action == UPDATE_CANCEL.id {
            self.lookup
                .updater()?
                .cancel_hold_for(admission.as_ref())
                .await?;
            return self.update_status().await;
        }
        if action == UPDATE_HISTORY.id {
            let mut entries = self.lookup.update_history();
            entries.reverse();
            return Ok(json!({"entries":entries}));
        }
        if action == UPDATE_STATUS.id {
            return self.update_status().await;
        }
        Err("invalid input")
    }

    /// A roll back discards data, and an API key (the remote command, the HTTP API and MCP)
    /// acts without a tap (D333), so such a caller must name the version it goes back to as its
    /// confirmation. The browser also supplies the copy it reviewed. The local recovery command
    /// can ask the server to use the current plan.
    fn confirm_rollback(
        &self,
        review: &RollbackReview,
        surface: authority::Surface,
    ) -> Result<(), &'static str> {
        use authority::Surface;
        if surface == Surface::Web && (review.version.is_none() || review.copy_id.is_none()) {
            return Err("review the version and database copy before rolling back");
        }
        if review.version.is_none() && matches!(surface, Surface::Api | Surface::Cli | Surface::Mcp)
        {
            return Err(NAME_THE_VERSION);
        }
        if review.version.is_some() || review.copy_id.is_some() {
            let plan = self.applier.rollback_plan().ok_or(OTHER_VERSION)?;
            if review
                .version
                .as_ref()
                .is_some_and(|version| version != &plan.to)
            {
                return Err(OTHER_VERSION);
            }
            if review
                .copy_id
                .as_ref()
                .is_some_and(|id| id != &plan.copy_id)
            {
                return Err(OTHER_COPY);
            }
        }
        Ok(())
    }

    /// `release.update.check`: a periodic check now, or with `version` an explicit stage of
    /// exactly that release. The release plugin must be on, as for every update action. The
    /// caller is checked again after every wait, right before the release is staged.
    async fn update_check(
        &self,
        input: &[u8],
        admission: Arc<dyn authority::Admission>,
    ) -> Result<Value, &'static str> {
        let Versioned { version } = parse_versioned(input).map_err(|_| "invalid input")?;
        let kind = if version.is_some() {
            Admission::Explicit
        } else {
            Admission::Forward
        };
        let updater = self.lookup.updater()?;
        let outcome = updater
            .check_for(version.as_deref(), kind, admission.clone())
            .await?;
        let (name, version, reason) = match outcome {
            Outcome::Empty => ("empty", None, None),
            Outcome::Current(v) => ("current", Some(v), None),
            Outcome::Staged(v) => ("staged", Some(v), None),
            Outcome::Held(v) => ("held", Some(v), None),
            Outcome::Refused(r) => ("refused", None, Some(r)),
        };
        if let Some(version) = &version {
            admission.name_target(version.clone());
        }
        Ok(
            json!({"outcome":name,"version":version,"reason":reason,"state":self.update_status().await?}),
        )
    }

    /// `release.update.apply`: re-verify the staged release and hand it to the apply step.
    /// `version`, when given, must be the staged release, so nobody applies something other than
    /// what they saw. The caller is checked again after the slow re-verification.
    async fn update_apply(
        &self,
        input: &[u8],
        admission: &dyn authority::Admission,
    ) -> Result<Value, &'static str> {
        let Versioned { version } = parse_versioned(input).map_err(|_| "invalid input")?;
        let updater = self.lookup.updater()?;
        let confirmed = updater.confirm_staged_for(admission).await?;
        if version.as_deref().is_some_and(|v| v != confirmed.version()) {
            return Err("a different release is staged");
        }
        admission.name_target(confirmed.version().to_owned());
        // Authority is checked again right before the switch, after the slow re-verification.
        admission.recheck(&ServerAdmin).await?;
        self.applier.apply(confirmed).await.and_then(to_json)
    }

    /// `release.update.settings`: save automatic apply and the quiet window in the update state.
    async fn update_settings(
        &self,
        input: &[u8],
        admission: &dyn authority::Admission,
    ) -> Result<Value, &'static str> {
        let QuietSet {
            quiet_minutes: minutes,
            automatic,
        } = parse_quiet(input).map_err(|_| "invalid input")?;
        if (minutes.is_none() && automatic.is_none())
            || minutes.is_some_and(|m| !(1..=MAX_QUIET_MINUTES).contains(&m))
        {
            return Err("invalid input");
        }
        self.write_settings(automatic, minutes, admission).await?;
        self.update_status().await
    }

    /// Ask for live authority after the folder and database writer waits, then publish
    /// both settings together. The transaction holds authority through the file replacement.
    async fn write_settings(
        &self,
        automatic: Option<bool>,
        minutes: Option<u32>,
        admission: &dyn authority::Admission,
    ) -> Result<(), &'static str> {
        // Preserve the refusal when authority ended even if this build has no updater.
        admission.recheck(&ServerAdmin).await?;
        let preferences = self.lookup.updater()?.hold_preferences().await?;
        let _writer = self
            .writer_admission
            .acquire()
            .await
            .map_err(|_| "release unavailable")?;
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool)
            .await
            .map_err(|_| "release unavailable")?;
        admission.check(&mut tx, &ServerAdmin).await?;
        preferences.set(automatic, minutes)
    }

    /// `release.update.status`: the update state with `mode` and `reason` (J725 P3-4).
    ///
    /// It answers even when the release plugin is off, because "updates are off, and
    /// why" is exactly what the owner needs then. A host-level reason (not Linux, a
    /// development build, not root) comes first, since switching the plugin on would
    /// not help; otherwise a switched-off plugin or an unusable channel setting is the
    /// reason. The channel shown is the saved setting, not the last check's.
    async fn update_status(&self) -> Result<Value, &'static str> {
        let mut state = self.lookup.update_status()?;
        let off = match settings(&self.pool).await {
            Ok((true, channel)) => {
                state["channel"] = Value::String(channel);
                None
            }
            Ok((false, _)) => Some(crate::update::UPDATES_OFF),
            Err("invalid release channel setting") => Some(NO_CHANNEL),
            Err(reason) => return Err(reason),
        };
        let saved_quiet = state["quiet_minutes"]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok());
        state["quiet_minutes"] = json!(quiet_minutes(&self.pool, saved_quiet).await);
        state["rollback"] =
            serde_json::to_value(self.applier.rollback_plan()).unwrap_or(Value::Null);
        if let Some(reason) = off
            && state["mode"] != "off"
        {
            state["mode"] = Value::String("off".to_owned());
            state["reason"] = Value::String(reason.to_owned());
        }
        Ok(state)
    }
}

/// The release an update input names, for the audit: only a well-formed release version, never
/// other caller text. Actions that name none record none.
fn named_version(input: &[u8]) -> Option<String> {
    parse_versioned(input)
        .ok()?
        .version
        .filter(|version| infraternal_plugin_api::release_version::channel(version).is_some())
}

/// The values a settings input asks for, as `automatic=false,quiet_minutes=30`, for the audit.
fn named_settings(input: &[u8]) -> Option<String> {
    let QuietSet {
        quiet_minutes,
        automatic,
    } = parse_quiet(input).ok()?;
    let values: Vec<String> = [
        automatic.map(|value| format!("automatic={value}")),
        quiet_minutes.map(|value| format!("quiet_minutes={value}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!values.is_empty()).then(|| values.join(","))
}

/// Turn an applier's answer into the wire JSON.
fn to_json(started: crate::applier::Started) -> Result<Value, &'static str> {
    serde_json::to_value(started).map_err(|_| "release unavailable")
}

/// Resolve the quiet window from the update state, with the previous database setting as fallback.
///
/// Returns [`DEFAULT_QUIET_MINUTES`] (5 minutes) when no value is saved, the database read
/// fails, or the saved value is outside `1..=MAX_QUIET_MINUTES`. Both `release.update.status`
/// and the server's apply loop call this so they always agree.
pub async fn quiet_minutes(pool: &SqlitePool, saved: Option<u32>) -> u32 {
    if let Some(minutes) = saved.filter(|m| (1..=MAX_QUIET_MINUTES).contains(m)) {
        return minutes;
    }
    let saved: Option<i64> = sqlx::query_scalar("SELECT json_extract(settings,'$.quiet_minutes') FROM plugin_settings WHERE role='server' AND plugin='release'")
        .fetch_optional(pool).await.ok().flatten().flatten();
    saved
        .and_then(|m| u32::try_from(m).ok())
        .filter(|m| (1..=MAX_QUIET_MINUTES).contains(m))
        .unwrap_or(DEFAULT_QUIET_MINUTES)
}

/// Why a key's roll back without a version is refused.
const NAME_THE_VERSION: &str =
    "name the version to go back to as confirmation; the update status shows it";
/// Why a roll back naming another version than the plan's is refused.
pub const OTHER_VERSION: &str = "a roll back would restore a different version";
/// The saved database copy differs from the one confirmed by the browser.
pub const OTHER_COPY: &str = "the database copy changed; review the roll back again";

/// The status reason when the saved channel is neither stable nor edge.
const NO_CHANNEL: &str = "no valid release channel is set; choose stable or edge";

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
