//! The server feeds trusted link state to the keeper and projects its signed removals into the Inbox.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use infraternal_plugin_api::storage::begin_immediate;
use infraternal_roster::keeper::{Keeper, KeeperError};
use infraternal_roster::{Delta, InstallationId, Operation};
use tokio::sync::{Mutex, Notify, oneshot};

use super::{Auth, Clock, Error, JoinKeys, Result};

/// One active monitor and its event wakeup for a deployment.
#[derive(Default)]
pub(super) struct Presence {
    /// Keep two roster runtimes from tracking the same keeper.
    monitor: Mutex<()>,
    /// Admit ephemeral setup policies only while the trusted runtime is attached.
    ready: AtomicBool,
    /// Wake the one deadline when an authenticated connection changes the schedule.
    changed: Notify,
}

impl Presence {
    /// Tell the create route whether a roster presence monitor is ready.
    pub(super) fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
}

/// Stop accepting ephemeral policies if the monitor stops.
struct Attached<'a>(&'a Presence);

impl Drop for Attached<'_> {
    fn drop(&mut self) {
        self.0.ready.store(false, Ordering::Release);
    }
}

impl JoinKeys {
    /// Keep synchronous keeper work off the async executor.
    pub(super) async fn presence_keeper<T: Send + 'static>(
        &self,
        op: impl FnOnce(&mut Keeper) -> std::result::Result<T, KeeperError> + Send + 'static,
    ) -> Result<T> {
        let keeper = self.keeper.clone();
        tokio::task::spawn_blocking(move || {
            let mut keeper = keeper.lock().map_err(|_| Error::RemoteUnavailable)?;
            op(&mut keeper).map_err(|_| Error::RemoteUnavailable)
        })
        .await
        .map_err(|_| Error::RemoteUnavailable)?
    }
}

impl Auth {
    /// Run the offline removal monitor for the verified roster link runtime.
    ///
    /// Provide an ordered snapshot of the installations already online,
    /// including watched terminals. Wait for `ready` before delivering further
    /// presence events. Drop this future when the link runtime stops.
    ///
    /// # Errors
    ///
    /// The keeper or projection could not safely start or continue. A
    /// stopped monitor disables new ephemeral policies.
    pub async fn run_setup_removal_monitor(
        &self,
        online: HashSet<InstallationId>,
        ready: oneshot::Sender<()>,
    ) -> Result<()> {
        let keys = self.join_keeper.as_ref().ok_or(Error::RemoteUnavailable)?;
        let _monitor = keys
            .presence
            .monitor
            .try_lock()
            .map_err(|_| Error::RemoteUnavailable)?;
        let _attached = Attached(&keys.presence);
        let clock = Clock::sample(self);
        keys.presence_keeper(move |keeper| keeper.begin_setup_presence(&online, &clock))
            .await?;
        keys.presence.ready.store(true, Ordering::Release);
        ready.send(()).map_err(|()| Error::RemoteUnavailable)?;

        let mut projection_due = Some(Instant::now());
        loop {
            let removal_due = keys
                .presence_keeper(|keeper| Ok(keeper.next_setup_removal()))
                .await?
                .map(|(deadline, _, _)| deadline);
            let Some(deadline) = removal_due.into_iter().chain(projection_due).min() else {
                keys.presence.changed.notified().await;
                continue;
            };
            tokio::select! {
                () = keys.presence.changed.notified() => continue,
                () = tokio::time::sleep_until(deadline.into()) => {}
            }
            let now = Instant::now();
            if removal_due.is_some_and(|deadline| deadline <= now) {
                let clock = Clock::sample(self);
                match keys
                    .presence_keeper(move |keeper| keeper.process_due_setup_removal(&clock))
                    .await
                {
                    Ok(true) => projection_due = Some(now),
                    Ok(false) => {}
                    Err(_) => {
                        tracing::warn!("Could not complete a due roster removal");
                        // The commit may already be durable even if it returned a file error.
                        projection_due = Some(now);
                    }
                }
            }
            if projection_due.is_some_and(|deadline| deadline <= now) {
                if self.project_setup_removals(keys).await.is_ok() {
                    projection_due = None;
                } else {
                    tracing::warn!("Could not project roster removals into the Inbox");
                    projection_due = Some(Instant::now() + Duration::from_mins(1));
                }
            }
        }
    }

    /// Observe the aggregate presence of an authenticated roster installation.
    ///
    /// The link runtime must send observations in order and treat a watched
    /// terminal as online. An old link closing during replacement cannot send
    /// offline while another verified link is still active.
    ///
    /// # Errors
    ///
    /// The monitor is detached, or the keeper cannot establish an offline window.
    pub async fn observe_setup_machine_presence(
        &self,
        installation: InstallationId,
        online: bool,
    ) -> Result<()> {
        let keys = self.join_keeper.as_ref().ok_or(Error::RemoteUnavailable)?;
        if !keys.presence.ready() {
            return Err(Error::RemoteUnavailable);
        }
        let clock = if online {
            Clock(None)
        } else {
            Clock::sample(self)
        };
        keys.presence_keeper(move |keeper| {
            if online {
                keeper.observe_setup_online(installation);
                Ok(())
            } else {
                keeper.observe_setup_offline(installation, &clock)
            }
        })
        .await?;
        keys.presence.changed.notify_one();
        Ok(())
    }

    /// Replay durable removal receipts in order. A projection crash cannot lose a notification.
    pub(super) async fn project_setup_removals(&self, keys: &JoinKeys) -> Result<()> {
        self.replay_setup_claims().await?;
        loop {
            let mut tx = begin_immediate(&self.pool).await?;
            let previous: i64 =
                sqlx::query_scalar("SELECT COALESCE(MAX(generation),0) FROM api_join_removals")
                    .fetch_one(&mut *tx)
                    .await?;
            let generation = u64::try_from(previous).map_err(|_| Error::Invalid)?;
            let removals = keys
                .presence_keeper(move |keeper| keeper.setup_removals_after(generation))
                .await?;
            if removals.is_empty() {
                tx.commit().await?;
                return Ok(());
            }
            for receipt in removals {
                let delta =
                    Delta::from_bytes(&receipt.change).map_err(|_| Error::RemoteUnavailable)?;
                let Operation::RemoveOfflineSetupMachine(removal) = delta.op else {
                    return Err(Error::RemoteUnavailable);
                };
                // An entry without a live creator remains in the log without an Inbox recipient.
                sqlx::query(
                    "INSERT INTO api_join_removals(generation,host_id,policy_id,owner_id,hostname,offline_since,removed_at)
                     VALUES (?1,?2,?3,
                       (SELECT id FROM users WHERE owner=1 AND removed_at IS NULL AND id=COALESCE(
                             (SELECT owner_id FROM api_join_hosts WHERE host_id=?2 AND policy_id=?3),
                             (SELECT k.user_id FROM api_join_policies p JOIN api_keys k ON k.token_hash=p.key_id
                              WHERE p.policy_id=?3))),
                       (SELECT hostname FROM api_join_hosts WHERE host_id=?2 AND policy_id=?3),?4,?5)",
                )
                .bind(i64::try_from(receipt.generation).map_err(|_| Error::Invalid)?)
                .bind(removal.installation_id.0.as_slice())
                .bind(removal.policy_id.0.as_slice())
                .bind(i64::try_from(removal.offline_since).map_err(|_| Error::Invalid)?)
                .bind(i64::try_from(removal.removed_at).map_err(|_| Error::Invalid)?)
                .execute(&mut *tx)
                .await?;
            }
            self.join_keys_events.commit(tx, true).await?;
        }
    }
}
