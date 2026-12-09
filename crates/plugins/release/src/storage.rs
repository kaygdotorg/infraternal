//! Release settings and authority read from the server's D379 database (D379, D421).

use infraternal_db::rusqlite::{OptionalExtension as _, Transaction, params};
use infraternal_db::{Database, Error as DatabaseError};
use infraternal_plugin_api::{AdminWindow, Operation};

/// Read the switch and channel using one snapshot of the settings row.
pub const CHANNEL_SETTINGS_SQL: &str = "SELECT enabled,COALESCE(json_extract(settings,'$.channel'),'stable') FROM plugin_settings WHERE role='server' AND plugin='release'";

/// Read the switch under the writer lock before replacing the channel.
pub const CHANNEL_ENABLED_SQL: &str = "SELECT COALESCE((SELECT enabled FROM plugin_settings WHERE role='server' AND plugin='release'),1)";

/// Change only the channel so updates to other settings are preserved.
pub const SAVE_CHANNEL_SQL: &str = "INSERT INTO plugin_settings(role,plugin,enabled,settings) VALUES('server','release',1,json_object('channel',?)) ON CONFLICT(role,plugin) DO UPDATE SET settings=json_set(plugin_settings.settings,'$.channel',?)";

/// A read of the owner or admin role in the same snapshot as a freshness check.
pub const OWNER_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND (owner=1 OR admin=1))";

/// Check that the account still holds a live administrator session at the channel write.
/// A session of an old address (D478) is not one.
pub const CHANNEL_ADMIN_SQL: &str = concat!(
    "SELECT EXISTS(SELECT 1 FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND ",
    infraternal_plugin_api::primary_address!("sessions"),
    " AND users.id=? AND (users.owner=1 OR users.admin=1) AND sessions.unlocked=1 AND sessions.expires>unixepoch())"
);

/// Read the saved quiet window or NULL when it has not been set.
pub const QUIET_SQL: &str = "SELECT json_extract(settings,'$.quiet_minutes') FROM plugin_settings WHERE role='server' AND plugin='release'";

/// Caller identity copied before submitting work to the database thread.
pub struct Authority {
    /// Account named by the authenticated socket.
    pub user: String,
    /// The socket's session hash.
    pub token_hash: String,
    /// Shared policy read again under the database writer lock.
    pub admin_window: AdminWindow,
}

/// The operations needed by release settings and update controls.
///
/// Disk-backed servers use the shared D379 pool. During the port the server may also
/// bind its existing in-memory fixtures with the same operations.
pub trait ReleaseStorage: Send + Sync {
    /// Read the opt-in row, with no row representing the built-in defaults.
    fn channel_settings(&self) -> Operation<'_, Result<Option<(bool, String)>, &'static str>>;

    /// Check the account's current owner or admin role.
    fn owner(&self, user: String) -> Operation<'_, Result<bool, &'static str>>;

    /// Update the channel in a writer transaction and recheck authority before it commits.
    fn save_channel(
        &self,
        channel: String,
        authority: Option<Authority>,
    ) -> Operation<'_, Result<String, &'static str>>;

    /// Read the configured quiet window without interpreting default or range.
    fn quiet(&self) -> Operation<'_, Option<i64>>;
}

/// Keep SQLite diagnostics private and retain the public release failure reasons.
enum StorageError {
    /// The database did not complete the operation.
    Unavailable,
    /// The live administrator session ended during the write.
    Refused,
    /// The live administrator needs a fresh passkey proof.
    ConfirmAgain,
}

impl From<DatabaseError> for StorageError {
    fn from(_: DatabaseError) -> Self {
        Self::Unavailable
    }
}

impl From<infraternal_db::rusqlite::Error> for StorageError {
    fn from(_: infraternal_db::rusqlite::Error) -> Self {
        Self::Unavailable
    }
}

impl StorageError {
    /// Return the established response for this class of storage error.
    fn reason(self) -> &'static str {
        match self {
            Self::Unavailable => "release unavailable",
            Self::Refused => "not permitted",
            Self::ConfirmAgain => infraternal_plugin_api::CONFIRM_AGAIN,
        }
    }
}

/// Use the same database clock and freshness predicates as the other admin surfaces.
fn is_fresh(
    tx: &Transaction<'_>,
    auth: &Authority,
    now: i64,
) -> infraternal_db::rusqlite::Result<bool> {
    tx.query_row(
        infraternal_plugin_api::FRESH_SESSION_SQL,
        params![
            auth.token_hash,
            auth.user,
            now,
            now,
            auth.admin_window.seconds(),
            now
        ],
        |row| row.get(0),
    )
}

/// A writer checks the current role and freshness before it lets its update commit.
fn check_write_authority(
    tx: &Transaction<'_>,
    authority: Option<&Authority>,
) -> Result<(), StorageError> {
    if let Some(authority) = authority {
        let live: bool = tx.query_row(
            CHANNEL_ADMIN_SQL,
            [&authority.token_hash, &authority.user],
            |row| row.get(0),
        )?;
        if !live {
            return Err(StorageError::Refused);
        }
        let now = tx.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
        if !is_fresh(tx, authority, now)? {
            return Err(StorageError::ConfirmAgain);
        }
    }
    Ok(())
}

impl ReleaseStorage for Database {
    fn channel_settings(&self) -> Operation<'_, Result<Option<(bool, String)>, &'static str>> {
        Box::pin(async {
            self.read(|tx| {
                Ok(tx
                    .query_row(CHANNEL_SETTINGS_SQL, [], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .optional()?)
            })
            .await
            .map_err(StorageError::reason)
        })
    }

    fn owner(&self, user: String) -> Operation<'_, Result<bool, &'static str>> {
        Box::pin(async move {
            self.read(move |tx| Ok(tx.query_row(OWNER_SQL, [user], |row| row.get(0))?))
                .await
                .map_err(StorageError::reason)
        })
    }

    fn save_channel(
        &self,
        channel: String,
        authority: Option<Authority>,
    ) -> Operation<'_, Result<String, &'static str>> {
        Box::pin(async move {
            self.write(move |tx| {
                let enabled: bool = tx.query_row(CHANNEL_ENABLED_SQL, [], |row| row.get(0))?;
                if !enabled {
                    return Err(StorageError::Unavailable);
                }
                tx.execute(SAVE_CHANNEL_SQL, [&channel, &channel])?;
                // A trigger can withdraw authority during the write. Roll back in that case.
                check_write_authority(tx, authority.as_ref())?;
                Ok(channel)
            })
            .await
            .map_err(StorageError::reason)
        })
    }

    fn quiet(&self) -> Operation<'_, Option<i64>> {
        Box::pin(async {
            self.read(|tx| -> Result<_, DatabaseError> {
                Ok(tx
                    .query_row(QUIET_SQL, [], |row| row.get(0))
                    .optional()?
                    .flatten())
            })
            .await
            .ok()
            .flatten()
        })
    }
}
