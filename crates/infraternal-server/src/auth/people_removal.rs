//! Retire an account and deliver only its login cleanup on shared machines (#643, D398).
use super::{
    Auth, Error, Result, TapAction, hash,
    people::{CommandGrant, audit_people, spend_admin_tap},
};
use crate::{
    access_report::{AccessReport, Reason},
    embedded::EmbeddedAgent,
    enrollment::EnrollmentStore,
    remote_runtime::RemoteHosts,
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

/// Runtime actors used by the durable account removal outbox.
#[derive(Clone)]
pub(super) struct PeopleRemoval(Arc<Delivery>);

/// Only the router owns this delivery state. The worker holds it across one delivery.
struct Delivery {
    store: EnrollmentStore,
    embedded: EmbeddedAgent,
    hosts: RemoteHosts,
    changed: tokio::sync::mpsc::Sender<()>,
}

/// One machine that must revoke a removed person's existing logins.
#[derive(sqlx::FromRow)]
struct Pending {
    person: String,
    host: Vec<u8>,
}

impl PeopleRemoval {
    /// Start one bounded dispatcher for existing and new cleanup work.
    pub(super) fn new(store: EnrollmentStore, embedded: EmbeddedAgent, hosts: RemoteHosts) -> Self {
        let (changed, mut wake) = tokio::sync::mpsc::channel(1);
        let state = Arc::new(Delivery {
            store,
            embedded,
            hosts,
            changed,
        });
        let weak = Arc::downgrade(&state);
        tokio::spawn(async move {
            loop {
                let Some(state) = weak.upgrade() else { return };
                let delay = match state.retry_delay().await {
                    Ok(Some(0)) => {
                        if state.deliver_one().await.is_ok() {
                            continue;
                        }
                        Some(Duration::from_secs(15))
                    }
                    Ok(wait) => wait.map(Duration::from_secs),
                    Err(_) => Some(Duration::from_secs(15)),
                };
                drop(state);
                // With an empty outbox, only a committed removal can wake us.
                let changed = if let Some(delay) = delay {
                    tokio::select! {
                        changed = wake.recv() => changed,
                        () = tokio::time::sleep(delay) => continue,
                    }
                } else {
                    wake.recv().await
                };
                if changed.is_none() {
                    return;
                }
            }
        });
        Self(state)
    }

    /// Erase live authority and record all outstanding host effects in one transaction.
    pub(super) async fn remove(
        &self,
        auth: &Auth,
        token: &str,
        target: String,
        now: i64,
    ) -> Result<Value> {
        self.remove_with_proof(auth, token, target, now, None).await
    }

    /// Retire an account after an exact browser tap for the selected command.
    pub(super) async fn remove_with_proof(
        &self,
        auth: &Auth,
        token: &str,
        target: String,
        now: i64,
        command: Option<&CommandGrant>,
    ) -> Result<Value> {
        let mut tx = auth.pool.begin_with("BEGIN IMMEDIATE").await?;
        let user = Uuid::parse_str(&target).map_err(|_| Error::Invalid)?;
        let action = TapAction::RemovePerson { id: target.clone() };
        let actor = spend_admin_tap(auth, &mut tx, &hash(token), &action, now, command).await?;
        let changed = sqlx::query(
            "UPDATE users SET admin=0, recovery_hash='', removed_at=MAX(?,unixepoch()), username='!'||id \
             WHERE id=? AND owner=0 AND id<>? AND removed_at IS NULL",
        )
        .bind(now)
        .bind(&target)
        .bind(&actor)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed != 1 {
            return Err(Error::Denied);
        }

        // Capture the hosts reached by terminals before marking those rows
        // closed. Include issued SSH certificates even with no terminal row.
        sqlx::query(
            "INSERT OR IGNORE INTO people_login_cleanup(person,host) \
             SELECT ?,COALESCE(t.remote_host_id,X'') FROM terminal_sessions t \
             WHERE t.user_id=? AND (t.remote_host_id IS NULL OR NOT EXISTS( \
                SELECT 1 FROM remote_hosts h WHERE h.id=t.remote_host_id AND (h.owner_id=? OR h.revoked_at IS NOT NULL))) \
             UNION SELECT ?,h.id FROM mesh_ssh_certificates c JOIN remote_hosts h \
             ON replace(c.host,'-','')=lower(hex(h.id)) WHERE c.person=? AND h.owner_id<>? AND h.revoked_at IS NULL \
             UNION SELECT ?,X'' FROM mesh_ssh_certificates WHERE person=? AND host='server'",
        )
        .bind(&target).bind(&target).bind(&target).bind(&target)
        .bind(&target).bind(&target).bind(&target).bind(&target)
        .execute(&mut *tx).await?;
        let sessions = sqlx::query("UPDATE terminal_sessions SET closed_at=MAX(?,unixepoch()) WHERE user_id=? AND closed_at IS NULL")
            .bind(now).bind(&target).execute(&mut *tx).await?.rows_affected();

        audit_people(
            &mut tx,
            &actor,
            &target,
            "people.person.removed",
            None,
            command.is_some(),
            now,
        )
        .await?;
        super::people::finish_command_receipt(&mut tx, command, &target, now).await?;
        let retirement = auth
            .retire_people_ca(&mut tx, &actor, &target, command.is_some(), now)
            .await?;
        super::people::cancel_issued_invites(&mut tx, &actor, &target, command.is_some(), now)
            .await?;
        erase_credentials(&mut tx, &target).await?;
        let owned: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT id FROM remote_hosts WHERE owner_id=? AND revoked_at IS NULL AND NOT EXISTS( \
             SELECT 1 FROM remote_login_cleanup r WHERE r.host_id=remote_hosts.id AND r.confirmed=0) ORDER BY id",
        )
        .bind(&target).fetch_all(&mut *tx).await?;
        let mut hosts = Vec::with_capacity(owned.len());
        for raw in &owned {
            let host = Uuid::from_slice(raw).map_err(|_| Error::Denied)?;
            let retired = retire_host(&mut tx, raw, &target, now).await?;
            hosts.push((host, retired));
        }

        // Account removal also exposes any unseen reports from foreign hosts.
        let inbox_owner: Option<String> = sqlx::query_scalar(
            "SELECT u.id FROM users u WHERE u.owner=1 AND u.removed_at IS NULL AND EXISTS(
              SELECT 1 FROM remote_access_reports r JOIN remote_hosts h ON h.id=r.host_id
              WHERE r.person_id=? AND r.seen_at IS NULL AND h.owner_id<>u.id)",
        )
        .bind(&target)
        .fetch_optional(&mut *tx)
        .await?;
        let inbox_recipient = inbox_owner.map(|owner| (auth.clone(), owner));
        let service = self.clone();
        let wake = auth.revocations.clone();
        let ended = auth.clone();
        let machines = hosts.len();
        super::committed::run(Box::pin(async move {
            // Cancellation leaves the finalizer in charge after the first cut.
            // If fencing or COMMIT fails, the temporary cuts release on drop.
            let mut fences = Vec::with_capacity(hosts.len());
            for &(host, _) in &hosts {
                fences.push(
                    service
                        .0
                        .store
                        .1
                        .quiesce_account_removal(host)
                        .await
                        .map_err(|_| Error::Denied)?,
                );
            }
            crate::access_report::commit_inbox(tx, inbox_recipient).await?;
            for (host, retired) in hosts {
                if retired {
                    service.0.store.1.tombstoned(host);
                }
            }
            wake.publish(&user.to_string(), None);
            ended.sessions_ended();
            service.0.store.2.publish();
            let _ = service.0.changed.try_send(());
            drop(fences);
            service.0.store.publish_revoked_authority().await;
            if let Some(retirement) = retirement {
                retirement.finish(&target).await;
            }
            Ok(())
        }))
        .await?;
        Ok(json!({"ok":true,"machines":machines,"terminals":sessions}))
    }
}

/// Let existing login cleanup reconnects close the sessions on each owned host.
async fn retire_host(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    host: &[u8],
    person: &str,
    now: i64,
) -> Result<bool> {
    sqlx::query(crate::enrollment::promotion::ABANDON_WHERE_HOST)
        .bind(now)
        .bind(host)
        .execute(&mut **tx)
        .await?;
    let host_uuid = Uuid::from_slice(host).map_err(|_| Error::Invalid)?;
    let device = sqlx::query(
        "UPDATE remote_hosts SET revoked_at=MAX(created_at,?,unixepoch()) WHERE id=? AND mode='device'",
    )
    .bind(now).bind(host).execute(&mut **tx).await?.rows_affected() > 0;
    if device {
        crate::enrollment::authority::clear_server_agent_mark(tx, host_uuid).await?;
        return Ok(true);
    }

    // Keep the certificate for cleanup-only reconnect while a receipt is due.
    let inserted = sqlx::query(
        "INSERT INTO remote_login_cleanup(host_id,person_id) VALUES(?,?) ON CONFLICT(host_id) DO NOTHING",
    )
    .bind(host)
    .bind(person)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if inserted == 1 {
        crate::enrollment::authority::clear_server_agent_mark(tx, host_uuid).await?;
        return Ok(false);
    }

    // A legacy live host may already have a confirmed receipt. Keep that
    // receipt and retire the host directly, since no delivery is outstanding.
    let retired = sqlx::query(
        "UPDATE remote_hosts SET revoked_at=MAX(created_at,?,unixepoch())
         WHERE id=? AND EXISTS(SELECT 1 FROM remote_login_cleanup WHERE host_id=? AND confirmed=1)",
    )
    .bind(now)
    .bind(host)
    .bind(host)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1;
    if retired {
        // The retirement trigger starts ordinary cleanup as pending. This
        // machine already gave its receipt, so keep it complete in this write.
        sqlx::query("UPDATE remote_login_cleanup SET confirmed=1 WHERE host_id=?")
            .bind(host)
            .execute(&mut **tx)
            .await?;
        crate::enrollment::authority::clear_server_agent_mark(tx, host_uuid).await?;
    }
    Ok(retired)
}

/// Remove bearer and credential rows together; keep the tombstone for audit and cleanup receipts.
async fn erase_credentials(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    person: &str,
) -> Result<()> {
    for sql in [
        "DELETE FROM sessions WHERE user_id=?",
        "DELETE FROM passkeys WHERE user_id=?",
        "DELETE FROM wraps WHERE user_id=?",
        "DELETE FROM recovery WHERE user_id=?",
        "DELETE FROM approvals WHERE user_id=?",
        "DELETE FROM api_keys WHERE user_id=?",
        "DELETE FROM mesh_user_roles WHERE user_id=?",
        "DELETE FROM login_rules WHERE subject=?",
        "DELETE FROM mesh_ssh_certificates WHERE person=?",
    ] {
        sqlx::query(sql).bind(person).execute(&mut **tx).await?;
    }
    // The person's rules are gone: the sessions they held on nodes are owed a check.
    crate::node_sign_in::bump_rules(tx).await?;
    Ok(())
}

impl Delivery {
    /// Wait until the earliest unfinished job is due, or idle if all jobs finished.
    async fn retry_delay(&self) -> Result<Option<u64>> {
        let seconds: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(0,MIN(retry_at)-unixepoch()) FROM people_login_cleanup WHERE report IS NULL",
        )
        .fetch_one(&self.store.0)
        .await?;
        Ok(seconds.map(i64::unsigned_abs))
    }

    /// Deliver one due job. Retain its obligation before attempting any transport.
    async fn deliver_one(&self) -> Result<()> {
        let mut tx = self.store.0.begin_with("BEGIN IMMEDIATE").await?;
        let next: Option<Pending> = sqlx::query_as(
            "UPDATE people_login_cleanup SET retry_at=unixepoch()+30 \
             WHERE rowid=(SELECT rowid FROM people_login_cleanup WHERE report IS NULL \
                           AND retry_at<=unixepoch() ORDER BY retry_at,rowid LIMIT 1) \
             RETURNING person,host",
        )
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        let Some(job) = next else { return Ok(()) };
        let report = self.report(&job).await?;
        if let Some(report) = report {
            let mut tx = self.store.0.begin_with("BEGIN IMMEDIATE").await?;
            let changed = sqlx::query("UPDATE people_login_cleanup SET report=? WHERE person=? AND host=? AND report IS NULL")
                .bind(serde_json::to_string(&report)?).bind(job.person).bind(job.host)
                .execute(&mut *tx).await?.rows_affected() != 0;
            let recipient = if changed && let Some(auth) = self.store.inbox_auth() {
                crate::access_report::inbox_owner(&mut tx)
                    .await?
                    .map(|owner| (auth, owner))
            } else {
                None
            };
            crate::access_report::commit_inbox(tx, recipient).await?;
        }
        Ok(())
    }

    /// Retire the person's logins without taking a shared host offline.
    async fn report(&self, job: &Pending) -> Result<Option<AccessReport>> {
        let person = Uuid::parse_str(&job.person).map_err(|_| Error::Denied)?;
        let (actor, rootless) = if job.host.is_empty() {
            (self.embedded.clone(), !nix::unistd::geteuid().is_root())
        } else {
            let host = Uuid::from_slice(&job.host).map_err(|_| Error::Denied)?;
            let mode: Option<String> = sqlx::query_scalar(
                "SELECT mode FROM remote_hosts WHERE id=? AND revoked_at IS NULL",
            )
            .bind(&job.host)
            .fetch_optional(&self.store.0)
            .await?;
            let Some(mode) = mode else {
                return Ok(Some(AccessReport::not_checked(Reason::NotRecorded)));
            };
            let Some(actor) = self.hosts.actor(host).await else {
                return Ok(None);
            };
            (actor, mode == "rootless")
        };
        let weak = actor.downgrade();
        let finished =
            tokio::time::timeout(Duration::from_secs(10), weak.revoke_login(person, true)).await;
        Ok(match finished {
            Ok(Ok(reply)) => Some(
                reply
                    .report
                    .unwrap_or_else(|| AccessReport::not_checked(Reason::OlderAgent))
                    .bounded()
                    .decided(rootless),
            ),
            _ => None,
        })
    }
}
