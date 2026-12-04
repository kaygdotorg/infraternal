//! Adapts legacy fixture databases to the release service while the server ports to D379.

use infraternal_plugin_api::{ADMIN_WINDOW_SECONDS, Operation, fresh_session_tx};
use infraternal_plugin_release::storage::{
    Authority, CHANNEL_ADMIN_SQL, CHANNEL_ENABLED_SQL, CHANNEL_SETTINGS_SQL, OWNER_SQL, QUIET_SQL,
    ReleaseStorage, SAVE_CHANNEL_SQL,
};
use std::sync::Arc;

/// Retains the old transactions for legacy databases with no on-disk D379 pool.
struct Legacy(sqlx::SqlitePool);

/// Use the already-open D379 writer and readers when the database has them.
pub(crate) fn storage(
    legacy: sqlx::SqlitePool,
    database: Option<&infraternal_db::Database>,
) -> Arc<dyn ReleaseStorage> {
    match database {
        Some(database) => Arc::new(database.clone()),
        None => Arc::new(Legacy(legacy)),
    }
}

/// Keep internal storage errors out of the release response.
fn unavailable(_: sqlx::Error) -> &'static str {
    "release unavailable"
}

/// Check legacy caller authority in the same SQLite transaction as the write.
async fn check_write_authority(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    authority: Option<&Authority>,
) -> Result<(), &'static str> {
    if let Some(authority) = authority {
        let live: bool = sqlx::query_scalar(CHANNEL_ADMIN_SQL)
            .bind(&authority.token_hash)
            .bind(&authority.user)
            .fetch_one(&mut **tx)
            .await
            .map_err(unavailable)?;
        if !live {
            return Err("not permitted");
        }
        let now = sqlx::query_scalar("SELECT unixepoch()")
            .fetch_one(&mut **tx)
            .await
            .map_err(unavailable)?;
        if !fresh_session_tx(
            tx,
            &authority.token_hash,
            &authority.user,
            now,
            ADMIN_WINDOW_SECONDS,
        )
        .await
        .map_err(unavailable)?
        {
            return Err(infraternal_plugin_api::CONFIRM_AGAIN);
        }
    }
    Ok(())
}

impl ReleaseStorage for Legacy {
    fn channel_settings(&self) -> Operation<'_, Result<Option<(bool, String)>, &'static str>> {
        Box::pin(async {
            sqlx::query_as(CHANNEL_SETTINGS_SQL)
                .fetch_optional(&self.0)
                .await
                .map_err(unavailable)
        })
    }

    fn owner(&self, user: String) -> Operation<'_, Result<bool, &'static str>> {
        Box::pin(async move {
            sqlx::query_scalar(OWNER_SQL)
                .bind(user)
                .fetch_one(&self.0)
                .await
                .map_err(unavailable)
        })
    }

    fn save_channel(
        &self,
        channel: String,
        authority: Option<Authority>,
    ) -> Operation<'_, Result<String, &'static str>> {
        Box::pin(async move {
            let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.0)
                .await
                .map_err(unavailable)?;
            let enabled: bool = sqlx::query_scalar(CHANNEL_ENABLED_SQL)
                .fetch_one(&mut *tx)
                .await
                .map_err(unavailable)?;
            if !enabled {
                return Err("release unavailable");
            }
            sqlx::query(SAVE_CHANNEL_SQL)
                .bind(&channel)
                .bind(&channel)
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
            check_write_authority(&mut tx, authority.as_ref()).await?;
            tx.commit().await.map_err(unavailable)?;
            Ok(channel)
        })
    }

    fn quiet(&self) -> Operation<'_, Option<i64>> {
        Box::pin(async {
            sqlx::query_scalar(QUIET_SQL)
                .fetch_optional(&self.0)
                .await
                .ok()
                .flatten()
                .flatten()
        })
    }
}
