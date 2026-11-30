//! Retire old People CA wraps after the SQLite revocation commits (D168, #643).
use super::{CaAdministration, CaError};
use std::{sync::Arc, time::Duration};

impl CaAdministration {
    /// Connect People transactions to the configured CA and retry durable file cleanup.
    pub(super) fn attach_people_retirement(self: &Arc<Self>) -> Result<(), CaError> {
        let authority = Arc::downgrade(self);
        self.auth
            .ca_administration
            .set(authority.clone())
            .map_err(|_| CaError)?;
        let changed = self.retirements.clone();
        tokio::spawn(async move {
            loop {
                let Some(service) = authority.upgrade() else {
                    return;
                };
                let result = service.drain_retired_copies().await;
                drop(service);
                if result.is_err() {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                } else {
                    while tokio::time::timeout(Duration::from_secs(60), changed.notified())
                        .await
                        .is_err()
                    {
                        if authority.strong_count() == 0 {
                            return;
                        }
                    }
                }
            }
        });
        Ok(())
    }

    /// Remove the now-inaccessible file or leave its durable retry pending.
    pub(crate) async fn finish_people_revocation(&self, user: &str, generation: i64) {
        if self.unlink_retired_copy(user, generation).await.is_err() {
            tracing::warn!("could not remove a retired CA wrap; will retry");
            self.retirements.notify_one();
        }
    }

    /// Retry committed cleanup after a restart or a transient storage failure.
    async fn drain_retired_copies(&self) -> Result<(), CaError> {
        let entries: Vec<(String, i64)> = sqlx::query_as(
            "SELECT user_id,generation FROM ca_copy_retirements ORDER BY user_id,generation",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|_| CaError)?;
        let mut result = Ok(());
        for (user, generation) in entries {
            if self.unlink_retired_copy(&user, generation).await.is_err() {
                result = Err(CaError);
            }
        }
        result
    }

    /// Unlink one committed, obsolete generation and clear its intent after durable deletion.
    async fn unlink_retired_copy(&self, user: &str, generation: i64) -> Result<(), CaError> {
        let copies = self.copy_store()?;
        let epoch = u64::try_from(generation).map_err(|_| CaError)?;
        let member = user.to_owned();
        tokio::task::spawn_blocking(move || copies.remove(&member, epoch))
            .await
            .map_err(|_| CaError)??;
        sqlx::query("DELETE FROM ca_copy_retirements WHERE user_id=? AND generation=?")
            .bind(user)
            .bind(generation)
            .execute(&self.pool)
            .await
            .map_err(|_| CaError)?;
        Ok(())
    }
}
