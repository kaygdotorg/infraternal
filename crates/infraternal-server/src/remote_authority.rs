//! Rechecks public host authority and persists overlapping renewals without extending revoked hosts [128][133][134], #78.

use crate::enrollment::{CertificateRecord, EnrollmentError, EnrollmentStore, Mode};
use uuid::Uuid;

/// Trusted enrolled identity; the execution uid never comes from browser input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAuthority {
    /// Host that owns this certificate and the remote sessions.
    pub host: Uuid,
    /// Immutable enrolled privilege mode.
    pub mode: Mode,
    /// Unix uid selected by the trusted enrollment operation on that host.
    pub execution_uid: u32,
    /// Exact current certificate validity cap, independent of host reconnects.
    pub not_after: i64,
}

/// The enrolled identity of a `device` (#580): a phone's certificate, admitted for
/// renewal, rotation and its place in the mesh, and for nothing else.
///
/// It has no `execution_uid` and no [`Mode`] field on purpose: code that needs a
/// uid or a place to run work cannot be handed one by mistake, because this type
/// is not a [`HostAuthority`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceAuthority {
    /// The device's host row.
    pub host: Uuid,
    /// Exact current certificate validity cap.
    pub not_after: i64,
}

/// How a host answered a removal while the request waited.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RemovalAnswer {
    /// The cleanup receipt arrived, so the host is retired. False after a refusal.
    pub(crate) confirmed: bool,
    /// The removal's `host_cleanup` state.
    pub(crate) cleanup: String,
    /// The kernel objects the host said it leaves.
    pub(crate) retained: Vec<String>,
}

/// One certificate's ledger row: host id, reported name, reported OS, host removed,
/// certificate revoked, end of validity.
type CertificateRow = (Vec<u8>, Option<String>, Option<String>, bool, bool, i64);

/// The ledger's facts about one certificate, as a refusal line states them.
#[derive(Debug)]
pub(crate) struct CertificateOnRecord {
    /// The host the certificate was issued to.
    pub(crate) host: Uuid,
    /// That host's display name.
    pub(crate) name: String,
    /// The host was removed.
    pub(crate) host_revoked: bool,
    /// This certificate was revoked on its own.
    pub(crate) revoked: bool,
    /// The end of its validity, in Unix seconds.
    pub(crate) not_after: i64,
}

/// How far a host's own retirement is when its request is answered (#717).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Retirement {
    /// The host is retired and no longer listed.
    Complete,
    /// Recorded. The host was linked, so its cleanup receipt is on its way.
    Waiting,
    /// Recorded. The host was not linked: the record stays until it returns or a person
    /// forgets it (D369).
    Unlinked,
}

/// How long after a join's approval the host may still call it unfinished (#713). An
/// approval lives ten minutes, and an install that fails does so within seconds of joining.
pub(crate) const UNFINISHED_JOIN_SECONDS: i64 = 900;

/// Clear the server agent mark when its host is revoked, in the same transaction as the
/// revocation (#901, Q10). The singleton's mark names at most one host, so only that host clears it.
pub(crate) async fn clear_server_agent_mark(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    host: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE server_settings SET server_agent_host_id=NULL WHERE id=1 AND server_agent_host_id=?")
        .bind(host.as_bytes().as_slice())
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

impl EnrollmentStore {
    /// Admit an exact certificate fingerprint against a live `device` row (#580).
    ///
    /// The same live checks as [`Self::admit`] (certificate window, no
    /// revocation of the certificate or the host, no unconfirmed cleanup), with
    /// the opposite mode rule: only a `device` host whose certificate carries
    /// no uid and a P-256 key passes. A rootless or rootful certificate never
    /// does, so this cannot be used to reach a host's terminals either way.
    /// # Errors
    /// Refuses unknown/expired/revoked certificates, non-device hosts, invalid time and storage failure.
    pub async fn admit_device(
        &self,
        fingerprint: &[u8; 32],
        now: i64,
    ) -> Result<DeviceAuthority, EnrollmentError> {
        if now < 0 {
            return Err(EnrollmentError::Denied);
        }
        let row: Option<(Vec<u8>, i64)> = sqlx::query_as(
            "SELECT h.id, c.not_after FROM remote_hosts h \
             JOIN remote_certificates c ON c.host_id=h.id \
             WHERE c.fingerprint=? AND c.not_before<=? AND c.not_after>? \
             AND c.revoked_at IS NULL AND h.revoked_at IS NULL \
             AND h.mode='device' AND h.execution_uid IS NULL \
             AND c.role='active' AND c.execution_uid IS NULL AND c.key_algorithm='p256' \
             AND NOT EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0)",
        )
        .bind(fingerprint.as_slice())
        .bind(now)
        .bind(now)
        .fetch_optional(&self.0)
        .await?;
        let (host, not_after) = row.ok_or(EnrollmentError::Denied)?;
        Ok(DeviceAuthority {
            host: Uuid::from_slice(&host).map_err(|_| EnrollmentError::Denied)?,
            not_after,
        })
    }

    /// Admit an exact certificate fingerprint against live, persisted host authority.
    ///
    /// Only the host's ordinary identity passes: a certificate with
    /// `role='active'` issued for the host's current uid (J415 R1). A root
    /// upgrade's successor certificate never does; it has its own check,
    /// [`EnrollmentStore::admit_successor`], whose result this guard can't take.
    /// After an upgrade, a leftover rootless certificate (issued for the old
    /// uid) is refused here too, even before the handover revoked it.
    /// A `device` certificate is refused as well (#580): this is the guard of
    /// the link that runs terminals and logins, and a device never does. A
    /// device is admitted by [`EnrollmentStore::admit_device`] for what it may do.
    /// # Errors
    /// Refuses unknown/expired/revoked certificates, invalid time and storage failure.
    pub async fn admit(
        &self,
        fingerprint: &[u8; 32],
        now: i64,
    ) -> Result<HostAuthority, EnrollmentError> {
        if now < 0 {
            return Err(EnrollmentError::Denied);
        }
        let row: Option<(Vec<u8>, String, i64, i64)> = sqlx::query_as(
            "SELECT h.id, h.mode, h.execution_uid, c.not_after FROM remote_hosts h \
             JOIN remote_certificates c ON c.host_id=h.id \
             WHERE c.fingerprint=? AND c.not_before<=? AND c.not_after>? \
             AND c.revoked_at IS NULL AND h.revoked_at IS NULL \
             AND h.mode IN ('rootless','rootful') \
             AND c.role='active' AND c.execution_uid=h.execution_uid \
             AND NOT EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0)",
        )
        .bind(fingerprint.as_slice())
        .bind(now)
        .bind(now)
        .fetch_optional(&self.0)
        .await?;
        let (host, mode, uid, not_after) = row.ok_or(EnrollmentError::Denied)?;
        let host = Uuid::from_slice(&host).map_err(|_| EnrollmentError::Denied)?;
        let execution_uid = u32::try_from(uid).map_err(|_| EnrollmentError::Denied)?;
        let mode = match mode.as_str() {
            "rootless" if execution_uid != 0 => Mode::Rootless,
            "rootful" if execution_uid == 0 => Mode::Rootful,
            _ => return Err(EnrollmentError::Denied),
        };
        Ok(HostAuthority {
            host,
            mode,
            execution_uid,
            not_after,
        })
    }

    /// What the ledger holds for a certificate a refused peer presented, for the server's
    /// log (#719). It grants nothing.
    pub(crate) async fn certificate_record(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<CertificateOnRecord>, EnrollmentError> {
        let row: Option<CertificateRow> = sqlx::query_as(
            "SELECT h.id,h.hostname,COALESCE(h.reported_os,h.device_os),h.revoked_at IS NOT NULL,c.revoked_at IS NOT NULL,c.not_after \
             FROM remote_certificates c JOIN remote_hosts h ON h.id=c.host_id WHERE c.fingerprint=?",
        )
        .bind(fingerprint.as_slice())
        .fetch_optional(&self.0)
        .await?;
        row.map(|(host, hostname, os, host_revoked, revoked, not_after)| {
            let host = Uuid::from_slice(&host).map_err(|_| EnrollmentError::Denied)?;
            Ok(CertificateOnRecord {
                host,
                name: crate::remote_inventory::host_display_name(
                    host,
                    "",
                    hostname.as_deref(),
                    os.as_deref(),
                ),
                host_revoked,
                revoked,
                not_after,
            })
        })
        .transpose()
    }

    /// Confirm that this exact certificate belongs to a permanently retired install.
    ///
    /// Preserve pending cleanup, temporary admission barriers and same-uid
    /// certificate rotations. An unknown fingerprint cannot prove retirement.
    pub(crate) async fn installation_retired(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<bool, EnrollmentError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM remote_certificates c
             JOIN remote_hosts h ON c.host_id=h.id
             WHERE c.fingerprint=? AND h.mode IN ('rootless','rootful')
             AND ((h.revoked_at IS NOT NULL AND NOT EXISTS(
                 SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0
             ) AND NOT EXISTS(
                 SELECT 1 FROM remote_host_promotions p WHERE p.host_id=h.id AND p.cleanup='uninstall'
             )) OR (h.mode='rootful' AND c.role='active' AND c.execution_uid>0
                 AND c.revoked_at IS NOT NULL)))",
        )
        .bind(fingerprint.as_slice())
        .fetch_one(&self.0)
        .await?)
    }

    /// Match an earlier bootstrap's local enrollment to the same person's retired host.
    /// The exact mode, execution uid and newest certificate key bind the old install.
    #[cfg(feature = "remote")]
    pub(crate) async fn retired_bootstrap_matches(
        &self,
        owner: &str,
        host: Uuid,
        uid: u32,
        digest: &[u8; 32],
    ) -> Result<bool, EnrollmentError> {
        let key = self.retired_bootstrap_key(owner, host, uid).await?;
        Ok(key.is_some_and(|key| openssl::sha::sha256(&key) == *digest))
    }

    /// Look up a retired enrollment by owner, host, and Unix account before runtime inspection.
    #[cfg(feature = "remote")]
    pub(crate) async fn retired_bootstrap_key(
        &self,
        owner: &str,
        host: Uuid,
        uid: u32,
    ) -> Result<Option<[u8; 32]>, EnrollmentError> {
        let key: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT c.public_key FROM remote_hosts h
             JOIN remote_certificates c ON c.host_id=h.id
             WHERE h.owner_id=? AND h.id=? AND h.execution_uid=?
               AND h.mode IN ('rootless','rootful') AND c.execution_uid=h.execution_uid
               AND c.role='active' AND c.key_algorithm='ed25519'
               AND (h.revoked_at IS NOT NULL OR EXISTS(
                   SELECT 1 FROM remote_host_removals r WHERE r.host_id=h.id AND r.owner_id=h.owner_id
               ))
             ORDER BY c.not_before DESC LIMIT 1",
        )
        .bind(owner)
        .bind(host.as_bytes().as_slice())
        .bind(i64::from(uid))
        .fetch_optional(&self.0)
        .await?;
        Ok(key.and_then(|key| key.try_into().ok()))
    }

    /// Admit a pending or retired host only for retained cleanup, never new work.
    /// The certificate must still be exact, valid and individually unrevoked.
    pub(crate) async fn admit_cleanup(
        &self,
        fingerprint: &[u8; 32],
        now: i64,
    ) -> Result<(HostAuthority, Uuid), EnrollmentError> {
        let row: Option<(Vec<u8>, String, i64, i64, String)> = sqlx::query_as(
            "SELECT h.id,h.mode,h.execution_uid,c.not_after,q.person_id FROM remote_hosts h \
             JOIN remote_certificates c ON c.host_id=h.id \
             JOIN remote_login_cleanup q ON q.host_id=h.id \
             WHERE c.fingerprint=? AND c.not_before<=? AND c.not_after>? \
             AND c.revoked_at IS NULL AND q.confirmed=0 \
             AND h.mode IN ('rootless','rootful') \
             AND c.role='active' AND c.execution_uid=h.execution_uid",
        )
        .bind(fingerprint.as_slice())
        .bind(now)
        .bind(now)
        .fetch_optional(&self.0)
        .await?;
        let (host, mode, uid, not_after, person) = row.ok_or(EnrollmentError::Denied)?;
        let host = Uuid::from_slice(&host).map_err(|_| EnrollmentError::Denied)?;
        let person = Uuid::parse_str(&person).map_err(|_| EnrollmentError::Denied)?;
        let execution_uid = u32::try_from(uid).map_err(|_| EnrollmentError::Denied)?;
        let mode = match mode.as_str() {
            "rootless" if execution_uid != 0 => Mode::Rootless,
            "rootful" if execution_uid == 0 => Mode::Rootful,
            _ => return Err(EnrollmentError::Denied),
        };
        Ok((
            HostAuthority {
                host,
                mode,
                execution_uid,
                not_after,
            },
            person,
        ))
    }

    /// Finalize retirement only on a durable daemon reply; lost replies stay pending.
    /// A removal keeps bootstrap coordinates for manual cleanup until this receipt.
    /// For a confirmation that carries no D356 report (the agent is gone), no
    /// report is kept (D398).
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn confirm_login_cleanup(
        &self,
        host: Uuid,
        person: Uuid,
    ) -> Result<(), EnrollmentError> {
        self.confirm_removal_cleanup(host, person, None, None).await
    }

    /// [`Self::confirm_login_cleanup`] with the host's D356 report of access
    /// files changed since the grant, in the same transaction as the
    /// #409 uninstall answer. Only tests call it
    /// directly; the outbox passes the report to `confirm_removal_cleanup`.
    #[cfg(test)]
    pub(crate) async fn confirm_login_cleanup_with_report(
        &self,
        host: Uuid,
        person: Uuid,
        report: Option<&crate::access_report::AccessReport>,
    ) -> Result<(), EnrollmentError> {
        self.confirm_removal_cleanup(host, person, None, report)
            .await
    }

    /// Wait up to `wait` for this host to answer its removal, then return the answer: its
    /// cleanup receipt (`confirmed`), with how it answered the uninstall (`host_cleanup`)
    /// and the kernel objects it said it leaves (#409), or a refusal, which confirms
    /// nothing and records `unreachable` (#715). `None` when neither has arrived in time;
    /// nothing changes then.
    ///
    /// Subscribes before reading, as [`Self::wait_login_cleanup`] does, so a
    /// receipt that commits in between is not missed.
    pub(crate) async fn wait_removal_outcome(
        &self,
        host: Uuid,
        wait: std::time::Duration,
    ) -> Result<Option<RemovalAnswer>, EnrollmentError> {
        let mut changed = self.2.subscribe();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let row: Option<(bool, String, Option<String>)> = sqlx::query_as("SELECT q.confirmed=1, r.host_cleanup, r.retained FROM remote_login_cleanup q JOIN remote_host_removals r ON r.host_id=q.host_id WHERE q.host_id=?")
                .bind(host.as_bytes().as_slice())
                .fetch_optional(&self.0)
                .await?;
            match row {
                Some((confirmed, cleanup, retained)) if confirmed || cleanup == "unreachable" => {
                    // A malformed column reads as "nothing reported", never as text.
                    let retained = retained
                        .and_then(|json| serde_json::from_str::<Vec<String>>(&json).ok())
                        .unwrap_or_default();
                    return Ok(Some(RemovalAnswer {
                        confirmed,
                        cleanup,
                        retained,
                    }));
                }
                None => return Ok(None),
                Some(_) => {}
            }
            match tokio::time::timeout_at(deadline, changed.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => return Ok(None),
            }
        }
    }

    /// Whether `host` is being removed (a removal request exists for it, with
    /// or without an uninstall). Only a revocation that leaves the host in
    /// place asks its agent for an access report, and only it keeps one (D398).
    pub(crate) async fn removal_requested(&self, host: Uuid) -> Result<bool, EnrollmentError> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM remote_host_removals WHERE host_id=?)")
                .bind(host.as_bytes().as_slice())
                .fetch_one(&self.0)
                .await?,
        )
    }

    /// Whether this host's removal asked for an uninstall that its infraternal
    /// agent has not accepted yet, so the removal outbox must still ask (#409).
    /// `unreachable` rows come from before the outbox delivered uninstalls,
    /// when the one live attempt failed; they are asked again too.
    pub(crate) async fn pending_uninstall(&self, host: Uuid) -> Result<bool, EnrollmentError> {
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM remote_host_removals WHERE host_id=? AND uninstall=1 AND host_cleanup IN ('pending','unreachable'))")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&self.0)
            .await?)
    }

    /// Record that the host refused to uninstall, leaving its cleanup receipt outstanding
    /// (#715): the entry stays listed and the next reconnect asks again.
    pub(crate) async fn record_uninstall_refused(
        &self,
        host: Uuid,
        person: Uuid,
    ) -> Result<(), EnrollmentError> {
        sqlx::query("UPDATE remote_host_removals SET host_cleanup='unreachable' WHERE host_id=? AND uninstall=1 AND host_cleanup='pending' AND EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=remote_host_removals.host_id AND q.person_id=? AND q.confirmed=0)")
            .bind(host.as_bytes().as_slice())
            .bind(person.to_string())
            .execute(&self.0)
            .await?;
        // A removal waiting at the click answers with the refusal at once.
        self.2.publish();
        Ok(())
    }

    /// [`Self::confirm_login_cleanup`], also recording how the host answered
    /// its removal's uninstall request (`host_cleanup`) and the server-known
    /// kernel objects it leaves (`retained`, #409), in the same
    /// transaction as the receipt. Once the receipt commits, the host is never
    /// admitted again, so an answer recorded later could be lost (#409).
    pub(crate) async fn confirm_removal_cleanup(
        &self,
        host: Uuid,
        person: Uuid,
        answer: Option<(&'static str, &[&'static str])>,
        report: Option<&crate::access_report::AccessReport>,
    ) -> Result<(), EnrollmentError> {
        // Take the write lock up front: without an `answer` the first statement is a read, and
        // SQLite refuses to upgrade a deferred transaction's stale snapshot (#562).
        let mut transaction = infraternal_plugin_api::storage::begin_immediate(&self.0).await?;
        // Like the receipt below, only this person's unconfirmed cleanup may
        // record an answer; a foreign or duplicate one changes nothing.
        if let Some((host_cleanup, retained)) = answer {
            let retained = serde_json::to_string(retained).map_err(|_| EnrollmentError::Denied)?;
            sqlx::query("UPDATE remote_host_removals SET host_cleanup=?,retained=? WHERE host_id=? AND uninstall=1 AND host_cleanup IN ('pending','unreachable') AND EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=remote_host_removals.host_id AND q.person_id=? AND q.confirmed=0)")
                .bind(host_cleanup)
                .bind(retained)
                .bind(host.as_bytes().as_slice())
                .bind(person.to_string())
                .execute(&mut *transaction)
                .await?;
        }
        let pending: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM remote_login_cleanup WHERE host_id=? AND person_id=? AND confirmed=0)")
            .bind(host.as_bytes().as_slice())
            .bind(person.to_string())
            .fetch_one(&mut *transaction)
            .await?;
        let mut recipient = None;
        if pending {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| {
                    i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
                });
            // D398: only revoking a person while the host stays keeps a
            // report (it becomes an Inbox item). A removal never does: it
            // deletes infraternal and its state and nothing else, so no scan
            // was asked for and nothing is stored. Neither does a
            // confirmation without a host reply (the Start fresh proof): no
            // agent answered, so there is nothing to say.
            // The outcome is decided here, by the server's rule, with the
            // host's mode from the server's own record (J334 P1-3).
            let removal: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM remote_host_removals WHERE host_id=?)",
            )
            .bind(host.as_bytes().as_slice())
            .fetch_one(&mut *transaction)
            .await?;
            if let (false, Some(report)) = (removal, report) {
                let mode: Option<String> =
                    sqlx::query_scalar("SELECT mode FROM remote_hosts WHERE id=?")
                        .bind(host.as_bytes().as_slice())
                        .fetch_optional(&mut *transaction)
                        .await?;
                let rootless = mode.as_deref() != Some("rootful");
                let report = report.clone().decided(rootless);
                crate::access_report::store(&mut transaction, host, person, &report, now).await?;
                // Mirror the authorized read: a report for a foreign host is
                // visible to the Owner only after the person has been removed.
                let owner: Option<String> = sqlx::query_scalar(
                    "SELECT u.id FROM users u JOIN remote_hosts h ON h.id=?
                     WHERE u.owner=1 AND u.removed_at IS NULL AND (h.owner_id=u.id OR EXISTS(
                       SELECT 1 FROM users p WHERE p.id=? AND p.removed_at IS NOT NULL))",
                )
                .bind(host.as_bytes().as_slice())
                .bind(person.to_string())
                .fetch_optional(&mut *transaction)
                .await?;
                recipient = owner.and_then(|owner| self.inbox_auth().map(|auth| (auth, owner)));
            }
        }
        if pending && answer.is_none() {
            // A signed local uninstall owns the files. The server only had
            // to complete the login receipt, and must never ask it to uninstall again.
            sqlx::query("UPDATE remote_host_removals SET host_cleanup='retained',completed_at=MAX(requested_at,unixepoch()) WHERE host_id=? AND owner_id=? AND uninstall=0 AND host_cleanup='pending'")
                .bind(host.as_bytes().as_slice()).bind(person.to_string()).execute(&mut *transaction).await?;
        }
        // Keep tombstoning and its trigger effects in the same transaction as
        // the durable receipt. A foreign or duplicate receipt changes nothing.
        let revoked = sqlx::query("UPDATE remote_hosts SET revoked_at=MAX(created_at,unixepoch()) WHERE id=? AND revoked_at IS NULL AND EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=remote_hosts.id AND q.person_id=? AND q.confirmed=0)")
            .bind(host.as_bytes().as_slice()).bind(person.to_string())
            .execute(&mut *transaction).await?.rows_affected();
        sqlx::query("UPDATE remote_login_cleanup SET confirmed=1 WHERE host_id=? AND person_id=?")
            .bind(host.as_bytes().as_slice())
            .bind(person.to_string())
            .execute(&mut *transaction)
            .await?;
        if revoked > 0 {
            clear_server_agent_mark(&mut transaction, host).await?;
        }
        sqlx::query("DELETE FROM remote_bootstrap_retirement_intents WHERE host_id=? AND EXISTS(SELECT 1 FROM remote_hosts WHERE id=host_id AND revoked_at IS NOT NULL)")
            .bind(host.as_bytes().as_slice()).execute(&mut *transaction).await?;
        // Only removal owns this deletion. Other revocation paths may retain
        // bootstrap coordinates for their existing restoration contract; a
        // foreign receipt cannot erase either kind of installation information.
        sqlx::query("DELETE FROM remote_host_bootstrap WHERE host_id=? AND EXISTS(SELECT 1 FROM remote_host_removals r WHERE r.host_id=remote_host_bootstrap.host_id) AND EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=remote_host_bootstrap.host_id AND q.person_id=? AND q.confirmed=1)")
            .bind(host.as_bytes().as_slice()).bind(person.to_string())
            .execute(&mut *transaction).await?;
        crate::access_report::commit_inbox(transaction, recipient).await?;
        self.1.tombstoned(host);
        self.publish_revoked_authority().await;
        self.2.publish();
        Ok(())
    }

    /// Persist a renewed certificate only for the live predecessor's same host key.
    ///
    /// The renewal inherits the predecessor's role and uid in the same
    /// statement, and only an admissible (`active`, current uid) predecessor
    /// renews; a successor never renews (its promotion is shorter than a week).
    /// # Errors
    /// Refuses expired/revoked predecessors, changed keys, invalid validity or storage failure.
    pub async fn renew(
        &self,
        predecessor: &[u8; 32],
        certificate: &CertificateRecord,
        now: i64,
    ) -> Result<(), EnrollmentError> {
        if now < 0
            || certificate.not_before < 0
            || certificate.not_before > now
            || certificate.not_before < now.saturating_sub(crate::ca::HOST_CERT_BACKDATE)
            || certificate.not_after <= now
            || certificate.not_before.checked_add(604_800) != Some(certificate.not_after)
        {
            return Err(EnrollmentError::Denied);
        }
        // INSERT SELECT is one serialized write. Revocation either precedes this
        // statement and refuses it, or follows it and denies both generations.
        let changed = sqlx::query(
            "INSERT INTO remote_certificates (fingerprint, host_id, issuer_fingerprint, public_key, key_algorithm, not_before, not_after, role, execution_uid) \
             SELECT ?, old.host_id, ?, ?, old.key_algorithm, ?, ?, old.role, old.execution_uid FROM remote_certificates old \
             JOIN remote_hosts h ON h.id=old.host_id \
             WHERE old.fingerprint=? AND old.public_key=? AND old.key_algorithm=? AND old.not_before<=? AND old.not_after>? \
             AND old.revoked_at IS NULL AND h.revoked_at IS NULL \
             AND old.role='active' AND old.execution_uid IS h.execution_uid \
             AND NOT EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0)",
        ).bind(certificate.fingerprint.as_slice()).bind(certificate.issuer_fingerprint.as_slice())
            .bind(certificate.public_key.as_bytes()).bind(certificate.not_before).bind(certificate.not_after)
            .bind(predecessor.as_slice()).bind(certificate.public_key.as_bytes())
            .bind(certificate.public_key.algorithm().as_str()).bind(now).bind(now)
            .execute(&self.0).await?.rows_affected();
        if changed != 1 {
            return Err(EnrollmentError::Denied);
        }
        Ok(())
    }

    /// Simulate owner-authorized denial in the isolated Mesh proof fixture.
    #[cfg(any(test, feature = "mesh-transport-proof"))]
    /// # Errors
    /// Refuses wrong owner, unknown host, invalid time and storage failure.
    pub async fn revoke(&self, owner: &str, host: Uuid, now: i64) -> Result<(), EnrollmentError> {
        if now < 0 {
            return Err(EnrollmentError::Denied);
        }
        let mut transaction = self.0.begin().await?;
        let changed = sqlx::query(
            "UPDATE remote_hosts SET id=id \
             WHERE id=? AND owner_id=? AND created_at<=?",
        )
        .bind(host.as_bytes().as_slice())
        .bind(owner)
        .bind(now)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        if changed != 1 {
            return Err(EnrollmentError::Denied);
        }
        self.commit_revocation(transaction, host, now).await
    }

    #[cfg(test)]
    /// Fixture-only authority is rechecked in the serialized intent write, including logout or
    /// role change racing a request. Cancellation follows authorization, before commit.
    pub(crate) async fn revoke_for_session(
        &self,
        session_hash: &str,
        host: Uuid,
        now: i64,
    ) -> Result<(), EnrollmentError> {
        if now < 0 {
            return Err(EnrollmentError::Denied);
        }
        let mut transaction = self.0.begin().await?;
        let changed = sqlx::query(concat!(
            "UPDATE remote_hosts SET id=id \
             WHERE id=? AND created_at<=? AND EXISTS( \
             SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id \
             WHERE s.token_hash=? AND s.user_id=remote_hosts.owner_id AND ",
            crate::auth::primary_address!("s"),
            " \
             AND s.unlocked=1 AND s.expires>unixepoch() AND u.removed_at IS NULL)"
        ))
        .bind(host.as_bytes().as_slice())
        .bind(now)
        .bind(session_hash)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        if changed != 1 {
            return Err(EnrollmentError::Denied);
        }
        self.commit_revocation(transaction, host, now).await
    }

    /// Retire only the installation that signed this request with its enrolled host key.
    /// Recheck authority under the writer lock so a replaced certificate cannot retire its successor.
    ///
    /// An `unfinished` join (#713) is accepted only within [`UNFINISHED_JOIN_SECONDS`] of the
    /// host's approval, and its removal completes at once: its service never ran, so no
    /// cleanup receipt will ever arrive. The signing key is the one that would send that
    /// receipt, so trusting its statement grants nothing new.
    ///
    /// Nothing here waits for the host (#717). A linked host reconnects to give its receipt,
    /// which can take longer than one request may, so the caller asks again until the answer
    /// is [`Retirement::Complete`]. A repeat while the receipt is outstanding changes nothing.
    pub(crate) async fn retire_from_installation(
        &self,
        request: &infraternal_plugin_remote::local_retirement::Request,
        now: i64,
    ) -> Result<Retirement, EnrollmentError> {
        // 64 bytes for Ed25519, at most 72 for a DER P-256 signature; `verify` checks the shape.
        if now < 0 || now.abs_diff(request.signed_at) > 120 || request.signature.len() > 72 {
            return Err(EnrollmentError::Denied);
        }
        let host = request.host_id;
        let stored: Option<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT key_algorithm, public_key FROM remote_certificates WHERE fingerprint=? AND host_id=?",
        )
        .bind(request.fingerprint.as_slice())
        .bind(host.as_bytes().as_slice())
        .fetch_optional(&self.0)
        .await?;
        let (algorithm, public_key) = stored.ok_or(EnrollmentError::Denied)?;
        let key = crate::identity_key::IdentityKey::from_stored(&algorithm, &public_key)
            .ok_or(EnrollmentError::Denied)?;
        if !key.verify(
            &infraternal_plugin_remote::local_retirement::transcript(request),
            &request.signature,
        ) {
            return Err(EnrollmentError::Denied);
        }
        match key.algorithm() {
            crate::identity_key::KeyAlgorithm::Ed25519 => {}
            // Only a device (an iPhone) holds a P-256 key (#580).
            crate::identity_key::KeyAlgorithm::P256 => {
                return self.retire_device_from_itself(request, &key, now).await;
            }
        }
        // The earliest approval an unfinished join may name; any age for an ordinary one.
        let oldest = if request.unfinished {
            now.saturating_sub(UNFINISHED_JOIN_SECONDS)
        } else {
            0
        };
        let mut transaction = self.0.begin().await?;
        let changed = sqlx::query(
            "UPDATE remote_hosts SET id=id WHERE id=? AND created_at<=? AND created_at>=? \
             AND mode IN ('rootless','rootful') AND EXISTS(SELECT 1 FROM remote_certificates c \
             WHERE c.fingerprint=? AND c.host_id=remote_hosts.id AND c.role='active' \
             AND c.execution_uid=remote_hosts.execution_uid AND c.key_algorithm='ed25519' AND c.public_key=? \
             AND c.not_before<=? AND c.not_after>? AND c.revoked_at IS NULL)",
        )
        .bind(host.as_bytes().as_slice()).bind(now).bind(oldest).bind(request.fingerprint.as_slice())
        .bind(key.as_bytes()).bind(now).bind(now)
        .execute(&mut *transaction).await?.rows_affected();
        if changed != 1 {
            return Err(EnrollmentError::Denied);
        }
        let retired: bool =
            sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM remote_hosts WHERE id=?")
                .bind(host.as_bytes().as_slice())
                .fetch_one(&mut *transaction)
                .await?;
        if retired {
            return Ok(Retirement::Complete);
        }
        // Whether an earlier request or another revocation already waits for the receipt.
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM remote_login_cleanup WHERE host_id=? AND confirmed=0)",
        )
        .bind(host.as_bytes().as_slice())
        .fetch_one(&mut *transaction)
        .await?;
        // Read before the commit cuts the link: only a linked host can answer soon.
        let linked = self.1.linked(host);
        sqlx::query(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
             SELECT u.id,'remote.host.uninstall',?,0,?,'{}' FROM remote_hosts h \
             JOIN users u ON u.id=h.owner_id WHERE h.id=? AND NOT EXISTS \
             (SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id)",
        )
        .bind(host.to_string())
        .bind(now)
        .bind(host.as_bytes().as_slice())
        .execute(&mut *transaction)
        .await?;
        // This host runs its own local uninstall. Mark removal so the login
        // receipt takes the short removal path without an access report or a
        // second uninstall request. Preserve an earlier browser removal.
        sqlx::query("INSERT INTO remote_host_removals(host_id,owner_id,requested_at,uninstall,host_cleanup) \
            SELECT id,owner_id,?,0,'pending' FROM remote_hosts WHERE id=? ON CONFLICT(host_id) DO NOTHING")
            .bind(now).bind(host.as_bytes().as_slice()).execute(&mut *transaction).await?;
        // Publishing the denial again would only disturb a delivery already under way.
        if waiting && !request.unfinished {
            transaction.commit().await?;
            return Ok(Retirement::Waiting);
        }
        let owner: String = sqlx::query_scalar("SELECT owner_id FROM remote_hosts WHERE id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&mut *transaction)
            .await?;
        if !self
            .commit_revocation_intent(transaction, host, now)
            .await?
        {
            return Ok(Retirement::Complete);
        }
        if request.unfinished {
            let person = Uuid::parse_str(&owner).map_err(|_| EnrollmentError::Denied)?;
            self.confirm_removal_cleanup(host, person, None, None)
                .await?;
            return Ok(Retirement::Complete);
        }
        Ok(if linked {
            Retirement::Waiting
        } else {
            Retirement::Unlinked
        })
    }

    /// Retire a `device` (#726) whose own enrolled P-256 key signed `request`; the
    /// caller has already checked that signature against the certificate's key.
    ///
    /// The iPhone's Forget sends this before it erases its key, so starting over never
    /// leaves the old device on the server, and only that device's record is retired:
    /// another device with the same name has its own key and stays.
    ///
    /// - A device has no cleanup receipt to wait for, so the removal completes here,
    ///   through the same commit path as removing it on the web ([`Self::commit_device_retirement`]).
    /// - An expired certificate still counts. A phone left alone for longer than its
    ///   certificate lives must be able to retire itself, and the request can only take
    ///   access away. A certificate revoked on its own, or not yet valid, does not count.
    /// - Asking again after the device is gone answers [`Retirement::Complete`], so a
    ///   Forget whose first reply was lost can finish.
    /// - `unfinished` (#713) is for host installs only and is refused.
    async fn retire_device_from_itself(
        &self,
        request: &infraternal_plugin_remote::local_retirement::Request,
        key: &crate::identity_key::IdentityKey,
        now: i64,
    ) -> Result<Retirement, EnrollmentError> {
        if request.unfinished {
            return Err(EnrollmentError::Denied);
        }
        let host = request.host_id;
        let mut transaction = self.0.begin().await?;
        // Takes SQLite's writer lock and rechecks the authority under it, so a removal
        // or a certificate change in between is seen.
        let changed = sqlx::query(
            "UPDATE remote_hosts SET id=id WHERE id=? AND mode='device' AND created_at<=? \
             AND EXISTS(SELECT 1 FROM remote_certificates c WHERE c.fingerprint=? \
             AND c.host_id=remote_hosts.id AND c.key_algorithm='p256' AND c.public_key=? \
             AND c.not_before<=? AND (remote_hosts.revoked_at IS NOT NULL \
             OR (c.role='active' AND c.revoked_at IS NULL)))",
        )
        .bind(host.as_bytes().as_slice())
        .bind(now)
        .bind(request.fingerprint.as_slice())
        .bind(key.as_bytes())
        .bind(now)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        if changed != 1 {
            return Err(EnrollmentError::Denied);
        }
        let retired: bool =
            sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM remote_hosts WHERE id=?")
                .bind(host.as_bytes().as_slice())
                .fetch_one(&mut *transaction)
                .await?;
        if retired {
            return Ok(Retirement::Complete);
        }
        sqlx::query(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
             SELECT u.id,'remote.device.forget',?,0,?,'{}' FROM remote_hosts h \
             JOIN users u ON u.id=h.owner_id WHERE h.id=?",
        )
        .bind(host.to_string())
        .bind(now)
        .bind(host.as_bytes().as_slice())
        .execute(&mut *transaction)
        .await?;
        sqlx::query("UPDATE remote_hosts SET revoked_at=MAX(created_at,?) WHERE id=? AND revoked_at IS NULL")
            .bind(now)
            .bind(host.as_bytes().as_slice())
            .execute(&mut *transaction)
            .await?;
        self.commit_device_retirement(transaction, host, now)
            .await?;
        Ok(Retirement::Complete)
    }

    /// Preserve the synchronous revocation contract for callers that require a
    /// durable host receipt. Only this request's watch is retained while offline.
    #[cfg(any(feature = "ssh", feature = "mesh-transport-proof", test))]
    pub(crate) async fn commit_revocation(
        &self,
        transaction: sqlx::Transaction<'static, sqlx::Sqlite>,
        host: Uuid,
        now: i64,
    ) -> Result<(), EnrollmentError> {
        if self
            .commit_revocation_intent(transaction, host, now)
            .await?
        {
            self.wait_login_cleanup(host).await?;
            self.1.tombstoned(host);
        }
        Ok(())
    }

    /// Commit and publish denial without waiting for an offline host. Removal
    /// admission ends here: the durable outbox owns delivery, not a task or slot.
    /// Returns true when a host receipt is required before retirement completes.
    pub(crate) async fn commit_revocation_intent(
        &self,
        mut transaction: sqlx::Transaction<'static, sqlx::Sqlite>,
        host: Uuid,
        now: i64,
    ) -> Result<bool, EnrollmentError> {
        let owner: Option<String> =
            sqlx::query_scalar("SELECT owner_id FROM remote_hosts WHERE id=?")
                .bind(host.as_bytes().as_slice())
                .fetch_optional(&mut *transaction)
                .await?;
        // Only UUID principals can have daemon person logins. Legacy ledger
        // identities have no login to revoke and retain direct retirement.
        let person = owner
            .as_deref()
            .and_then(|owner| Uuid::parse_str(owner).ok());
        // A removal ends any root upgrade of the host in the same write, so
        // its handover can never commit afterwards; a successor that had
        // joined is asked to uninstall itself (D376, J415 R5).
        sqlx::query(super::promotion::ABANDON_WHERE_HOST)
            .bind(now)
            .bind(host.as_bytes().as_slice())
            .execute(&mut *transaction)
            .await?;
        if let Some(person) = person {
            sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id) VALUES(?,?) ON CONFLICT(host_id) DO NOTHING")
                .bind(host.as_bytes().as_slice()).bind(person.to_string())
                .execute(&mut *transaction).await?;
        } else {
            sqlx::query("UPDATE remote_hosts SET revoked_at=COALESCE(revoked_at,?) WHERE id=?")
                .bind(now)
                .bind(host.as_bytes().as_slice())
                .execute(&mut *transaction)
                .await?;
            sqlx::query("DELETE FROM remote_bootstrap_retirement_intents WHERE host_id=?")
                .bind(host.as_bytes().as_slice())
                .execute(&mut *transaction)
                .await?;
        }
        clear_server_agent_mark(&mut transaction, host).await?;
        // D427: end every Console sign-in linked to this host in the same transaction.
        let revoked_consoles =
            crate::auth::Auth::revoke_host_console_sessions_tx(&mut transaction, host, now)
                .await
                .map_err(|_| {
                    EnrollmentError::Storage(sqlx::Error::Protocol(
                        "console session revocation failed".into(),
                    ))
                })?;
        let store = self.clone();
        // Ownership is detached only through COMMIT/publication, never through
        // an offline host wait. Request cancellation releases its watch promptly.
        tokio::spawn(async move {
            let _fence = store.1.quiesce(host).await.map_err(|_| {
                EnrollmentError::Storage(sqlx::Error::Protocol(
                    "revocation fence unavailable".into(),
                ))
            })?;
            transaction.commit().await?;
            store.publish_console_revocations(revoked_consoles);
            if person.is_none() {
                store.1.tombstoned(host);
            }
            store.2.publish();
            #[cfg(test)]
            store.1.after_commit().await;
            store.publish_revoked_authority().await;
            Ok::<_, EnrollmentError>(())
        })
        .await
        .map_err(|_| {
            EnrollmentError::Storage(sqlx::Error::Protocol("revocation finalizer failed".into()))
        })??;
        Ok(person.is_some())
    }

    /// Commit a `device`'s removal and publish its denial (#580, D427). A device has no
    /// agent link to cut and no cleanup receipt to wait for, so this ends any linked
    /// Console sign-ins in the same transaction, holds the revocation fence across the
    /// commit, tombstones the host in memory, and wakes Console and mesh subscribers.
    pub(crate) async fn commit_device_retirement(
        &self,
        mut transaction: sqlx::Transaction<'static, sqlx::Sqlite>,
        host: Uuid,
        now: i64,
    ) -> Result<(), EnrollmentError> {
        clear_server_agent_mark(&mut transaction, host).await?;
        let revoked_consoles =
            crate::auth::Auth::revoke_host_console_sessions_tx(&mut transaction, host, now)
                .await
                .map_err(|_| {
                    EnrollmentError::Storage(sqlx::Error::Protocol(
                        "console session revocation failed".into(),
                    ))
                })?;
        let store = self.clone();
        tokio::spawn(async move {
            let _fence = store.1.quiesce(host).await.map_err(|_| {
                EnrollmentError::Storage(sqlx::Error::Protocol(
                    "revocation fence unavailable".into(),
                ))
            })?;
            transaction.commit().await?;
            store.publish_console_revocations(revoked_consoles);
            store.1.tombstoned(host);
            store.2.publish();
            store.publish_revoked_authority().await;
            Ok::<_, EnrollmentError>(())
        })
        .await
        .map_err(|_| {
            EnrollmentError::Storage(sqlx::Error::Protocol("revocation finalizer failed".into()))
        })?
    }

    /// Attach the server's auth authority so every host-revocation sink can wake live
    /// Console links after committing session deletions (D427).
    pub(crate) fn set_auth(&self, auth: crate::auth::Auth) {
        *self
            .1
            .auth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(auth);
    }

    /// The runtime auth shared by the WebSocket and report writers.
    pub(crate) fn inbox_auth(&self) -> Option<crate::auth::Auth> {
        self.1
            .auth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Publish Console session revocations committed inside a host-revocation sink.
    pub(crate) fn publish_console_revocations(&self, revoked: Vec<(String, String)>) {
        if revoked.is_empty() {
            return;
        }
        let auth = self
            .1
            .auth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(auth) = auth {
            auth.publish_console_revocations(revoked);
        }
    }

    /// Subscribe before reading so a concurrent durable receipt cannot be lost.
    /// No background waiter, polling timer or database connection is held idle.
    /// The caller bounds the wait; dropping it changes nothing.
    pub(crate) async fn wait_login_cleanup(&self, host: Uuid) -> Result<(), EnrollmentError> {
        let mut changed = self.2.subscribe();
        loop {
            let confirmed: bool =
                sqlx::query_scalar("SELECT confirmed FROM remote_login_cleanup WHERE host_id=?")
                    .bind(host.as_bytes().as_slice())
                    .fetch_one(&self.0)
                    .await?;
            if confirmed {
                return Ok(());
            }
            changed
                .changed()
                .await
                .map_err(|_| EnrollmentError::Denied)?;
        }
    }

    /// Notify plugin readers after the denial or final retirement commits.
    pub(crate) async fn publish_revoked_authority(&self) {
        let plugins = self
            .1
            .plugins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .upgrade();
        if let Some(plugins) = plugins {
            plugins.authority_changed().await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    //! Real SQLite enrollment, retirement, and pending-cleanup authority boundaries.
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    pub(crate) async fn enrolled() -> (EnrollmentStore, sqlx::SqlitePool, Uuid) {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        enrolled_with_pool(pool).await
    }

    /// [`enrolled`] on a caller-supplied pool, so a test can keep the pool's options.
    pub(crate) async fn enrolled_with_pool(
        pool: sqlx::SqlitePool,
    ) -> (EnrollmentStore, sqlx::SqlitePool, Uuid) {
        enrolled_with_key(pool, [3; 32]).await
    }

    /// Enroll one fixture host with a key supplied by the test that will prove possession.
    async fn enrolled_with_key(
        pool: sqlx::SqlitePool,
        key: [u8; 32],
    ) -> (EnrollmentStore, sqlx::SqlitePool, Uuid) {
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query("INSERT INTO users (id, name, owner, recovery_hash, username, display_name) VALUES ('owner', 'owner', 1, 'test', 'owner', 'Owner')").execute(&pool).await.unwrap();
        let host = Uuid::from_u128(42);
        sqlx::query("INSERT INTO remote_hosts (id, owner_id, mode, execution_uid, created_at) VALUES (?, 'owner', 'rootless', 1002, 100)")
            .bind(host.as_bytes().as_slice()).execute(&pool).await.unwrap();
        let store = EnrollmentStore::new(pool.clone());
        let key_digest = openssl::sha::sha256(&key);
        let mut record = certificate(1, 100);
        record.public_key = crate::identity_key::IdentityKey::Ed25519(key);
        let token = store
            .issue("owner", host, Mode::Rootless, 100, &key_digest)
            .await
            .unwrap();
        store
            .redeem(token.secret(), host, Mode::Rootless, 100, &record)
            .await
            .unwrap();
        (store, pool, host)
    }

    /// Record the final cleanup receipt for a fixture with the legacy owner name.
    /// This name cannot send the production UUID-based receipt itself.
    pub(crate) async fn finish_fixture_cleanup(pool: &sqlx::SqlitePool, host: Uuid) {
        let receipt = sqlx::query(
            "UPDATE remote_login_cleanup SET confirmed=1 WHERE host_id=? AND confirmed=0",
        )
        .bind(host.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
        assert_eq!(receipt.rows_affected(), 1);
    }

    /// Turns the fixture's enrolled host into a `device` row (#580) so a test can give
    /// it P-256 certificates. The mode and uid are write-once for hosts, so the guard
    /// trigger is dropped for this fixture only, as the bootstrap tests do. The host's
    /// certificates and invitation are replaced: they were issued for a uid.
    pub(crate) async fn into_device(pool: &sqlx::SqlitePool, host: Uuid) {
        for statement in [
            "DROP TRIGGER remote_hosts_mode_write_once",
            "DELETE FROM remote_certificates WHERE host_id=?",
            "DELETE FROM remote_join_tokens WHERE host_id=?",
            "UPDATE remote_hosts SET mode='device', execution_uid=NULL WHERE id=?",
        ] {
            let mut query = sqlx::query(statement);
            if statement.contains('?') {
                query = query.bind(host.as_bytes().as_slice());
            }
            query.execute(pool).await.unwrap();
        }
    }

    /// The owner session the device fixtures approve with: its cookie hash.
    pub(crate) const DEVICE_SESSION: &str = "device-test-session";

    /// A migrated database holding the owner, a live unlocked owner session, and one
    /// `device` host row (#580): no uid, device-approved, named `phone`, never joined.
    pub(crate) async fn device_host() -> (EnrollmentStore, sqlx::SqlitePool, Uuid) {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query("INSERT INTO users (id, name, owner, recovery_hash, username, display_name) VALUES ('owner', 'owner', 1, 'test', 'owner', 'Owner')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,'owner','test',?,0,1)")
            .bind(DEVICE_SESSION)
            .bind(i64::MAX / 2)
            .execute(&pool)
            .await
            .unwrap();
        let host = Uuid::from_u128(77);
        sqlx::query("INSERT INTO remote_hosts (id, owner_id, mode, execution_uid, created_at, device_approved, hostname) VALUES (?, 'owner', 'device', NULL, 100, 1, 'phone')")
            .bind(host.as_bytes().as_slice()).execute(&pool).await.unwrap();
        (EnrollmentStore::new(pool.clone()), pool, host)
    }

    /// Publishes the receipt an approved join leaves for `host`, bound to `key_digest`,
    /// as the approval does at `now` (ten minutes of life). `mode` and `algorithm` are
    /// the caller's to get wrong, so tests can prove the pairing is refused.
    /// Returns the invitation secret, or the refusal.
    pub(crate) async fn device_receipt(
        store: &EnrollmentStore,
        pool: &sqlx::SqlitePool,
        host: Uuid,
        (mode, algorithm): (Mode, crate::identity_key::KeyAlgorithm),
        key_digest: &[u8; 32],
        now: i64,
    ) -> Result<String, EnrollmentError> {
        use base64::Engine;
        let secret =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        let mut connection = pool.acquire().await.unwrap();
        store
            .issue_approved_receipt_in(
                crate::enrollment::ApprovedJoinReceipt {
                    owner: "owner",
                    host,
                    mode,
                    issued_at: now,
                    expires_at: now + 600,
                    now,
                    session_hash: DEVICE_SESSION,
                    invitation_secret: &secret,
                    expected_key_digest: key_digest,
                    key_algorithm: algorithm,
                },
                &mut connection,
            )
            .await
            .map(|_| secret)
    }

    /// A fixture certificate record with fingerprint `seed`, valid for seven days from `now`, over a fixed Ed25519 key.
    fn certificate(seed: u8, now: i64) -> CertificateRecord {
        CertificateRecord {
            fingerprint: [seed; 32],
            issuer_fingerprint: [9; 32],
            public_key: crate::identity_key::IdentityKey::Ed25519([3; 32]),
            not_before: now,
            not_after: now + 604_800,
        }
    }

    /// The exact host key may revoke its host. Other keys and modified requests leave authority live.
    #[tokio::test]
    async fn installation_retirement_requires_the_enrolled_host_signature() {
        use infraternal_plugin_remote::local_retirement::{Request, transcript};
        use openssl::{pkey::PKey, sign::Signer};

        let key = PKey::generate_ed25519().unwrap();
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let (store, pool, host) =
            enrolled_with_key(pool, key.raw_public_key().unwrap().try_into().unwrap()).await;
        let mut request = Request {
            host_id: host,
            fingerprint: [1; 32],
            signed_at: 150,
            signature: vec![0; 64],
            unfinished: false,
        };
        assert!(matches!(
            store.retire_from_installation(&request, 150).await,
            Err(EnrollmentError::Denied)
        ));
        request.signature = Signer::new_without_digest(&key)
            .unwrap()
            .sign_oneshot_to_vec(&transcript(&request))
            .unwrap();
        assert!(matches!(
            store.retire_from_installation(&request, 271).await,
            Err(EnrollmentError::Denied)
        ));
        let other = Uuid::from_u128(43);
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootless',1002,100)")
            .bind(other.as_bytes().as_slice()).execute(&pool).await.unwrap();
        let other_key = PKey::generate_ed25519().unwrap();
        let other_public: [u8; 32] = other_key.raw_public_key().unwrap().try_into().unwrap();
        let other_digest = openssl::sha::sha256(&other_public);
        let mut other_certificate = certificate(2, 100);
        other_certificate.public_key = crate::identity_key::IdentityKey::Ed25519(other_public);
        let invite = store
            .issue("owner", other, Mode::Rootless, 100, &other_digest)
            .await
            .unwrap();
        store
            .redeem(
                invite.secret(),
                other,
                Mode::Rootless,
                100,
                &other_certificate,
            )
            .await
            .unwrap();

        let mut foreign = Request {
            host_id: other,
            fingerprint: request.fingerprint,
            signed_at: request.signed_at,
            signature: Vec::new(),
            unfinished: false,
        };
        // The signature is valid for the changed target. The enrolled certificate
        // still belongs to the first installation and cannot retire the second.
        foreign.signature = Signer::new_without_digest(&key)
            .unwrap()
            .sign_oneshot_to_vec(&transcript(&foreign))
            .unwrap();
        assert!(matches!(
            store.retire_from_installation(&foreign, 150).await,
            Err(EnrollmentError::Denied)
        ));
        assert!(store.admit(&[2; 32], 150).await.is_ok());
        let foreign_intent: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM remote_host_removals WHERE host_id=?)")
                .bind(other.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(!foreign_intent);
        assert!(store.admit(&[1; 32], 150).await.is_ok());
        store.retire_from_installation(&request, 150).await.unwrap();
        assert!(store.admit(&[1; 32], 150).await.is_err());
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM mesh_audit WHERE action='remote.host.uninstall'"
            )
            .fetch_one(&pool)
            .await
            .unwrap(),
            1
        );
    }

    /// #713: a join whose service never ran is removed at once, because no cleanup receipt
    /// will ever come. The claim is signed, and only a just-approved join may make it.
    #[tokio::test]
    async fn an_unfinished_join_is_removed_without_a_cleanup_receipt() {
        use infraternal_plugin_remote::local_retirement::{Request, transcript};
        use openssl::{pkey::PKey, sign::Signer};

        let key = PKey::generate_ed25519().unwrap();
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let (store, pool, host) =
            enrolled_with_key(pool, key.raw_public_key().unwrap().try_into().unwrap()).await;
        let person = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO users (id, name, owner, recovery_hash, username, display_name) VALUES (?, 'p', 0, 'test', 'p', 'P')").bind(&person).execute(&pool).await.unwrap();
        sqlx::query("UPDATE remote_hosts SET owner_id=?")
            .bind(&person)
            .execute(&pool)
            .await
            .unwrap();
        let signed = |signed_at, unfinished| {
            let mut request = Request {
                host_id: host,
                fingerprint: [1; 32],
                signed_at,
                signature: Vec::new(),
                unfinished,
            };
            request.signature = Signer::new_without_digest(&key)
                .unwrap()
                .sign_oneshot_to_vec(&transcript(&request))
                .unwrap();
            request
        };
        // An ordinary statement cannot be turned into an unfinished one.
        let mut forged = signed(150, false);
        forged.unfinished = true;
        assert!(matches!(
            store.retire_from_installation(&forged, 150).await,
            Err(EnrollmentError::Denied)
        ));
        // A join older than the window cannot claim that it never ran.
        assert!(matches!(
            store
                .retire_from_installation(&signed(1001, true), 1001)
                .await,
            Err(EnrollmentError::Denied)
        ));
        assert!(store.admit(&[1; 32], 150).await.is_ok());
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            store.retire_from_installation(&signed(150, true), 150),
        )
        .await
        .expect("an unfinished join waits for no receipt")
        .unwrap();
        let row: (bool, bool, String) = sqlx::query_as(
            "SELECT h.revoked_at IS NOT NULL, q.confirmed, r.host_cleanup FROM remote_hosts h \
             JOIN remote_login_cleanup q ON q.host_id=h.id \
             JOIN remote_host_removals r ON r.host_id=h.id WHERE h.id=?",
        )
        .bind(host.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row, (true, true, "retained".to_owned()));
    }

    /// #717: retirement never holds the request until the host answers. A linked host is
    /// waited for by asking again, a repeat changes nothing, and the record completes with
    /// the host's receipt; an unlinked host says at once that waiting will not help.
    #[tokio::test]
    async fn retirement_answers_at_once_and_completes_with_the_hosts_receipt() {
        use infraternal_plugin_remote::local_retirement::{Request, transcript};
        use openssl::{pkey::PKey, sign::Signer};

        for linked in [true, false] {
            let key = PKey::generate_ed25519().unwrap();
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect("sqlite::memory:")
                .await
                .unwrap();
            let (store, pool, host) =
                enrolled_with_key(pool, key.raw_public_key().unwrap().try_into().unwrap()).await;
            let person = Uuid::new_v4();
            sqlx::query("INSERT INTO users (id, name, owner, recovery_hash, username, display_name) VALUES (?, 'p', 0, 'test', 'p', 'P')").bind(person.to_string()).execute(&pool).await.unwrap();
            sqlx::query("UPDATE remote_hosts SET owner_id=?")
                .bind(person.to_string())
                .execute(&pool)
                .await
                .unwrap();
            let link = linked.then(|| store.1.register(host, 1002).unwrap());
            let mut request = Request {
                host_id: host,
                fingerprint: [1; 32],
                signed_at: 150,
                signature: Vec::new(),
                unfinished: false,
            };
            request.signature = Signer::new_without_digest(&key)
                .unwrap()
                .sign_oneshot_to_vec(&transcript(&request))
                .unwrap();
            let ask = || async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    store.retire_from_installation(&request, 150),
                )
                .await
                .expect("a retirement request never waits for the host")
                .unwrap()
            };
            let first = if linked {
                Retirement::Waiting
            } else {
                Retirement::Unlinked
            };
            assert_eq!(ask().await, first, "linked: {linked}");
            assert_eq!(ask().await, Retirement::Waiting, "a repeat");
            assert_eq!(
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM mesh_audit WHERE action='remote.host.uninstall'"
                )
                .fetch_one(&pool)
                .await
                .unwrap(),
                1
            );
            store.confirm_login_cleanup(host, person).await.unwrap();
            assert_eq!(ask().await, Retirement::Complete);
            drop(link);
        }
    }

    #[tokio::test]
    async fn admission_uses_enrolled_uid_and_exact_public_identity_validity() {
        let (store, _, host) = enrolled().await;
        assert_eq!(
            store.admit(&[1; 32], 100).await.unwrap(),
            HostAuthority {
                host,
                mode: Mode::Rootless,
                execution_uid: 1002,
                not_after: 604_900,
            }
        );
        for time in [-1, 99, 604_900, i64::MAX] {
            assert!(matches!(
                store.admit(&[1; 32], time).await,
                Err(EnrollmentError::Denied)
            ));
        }
        assert!(matches!(
            store.admit(&[2; 32], 101).await,
            Err(EnrollmentError::Denied)
        ));
    }

    /// Renewal keeps the predecessor's validity overlap, and refuses a changed key or an expired predecessor.
    #[tokio::test]
    async fn renewal_preserves_overlap_and_refuses_changed_key_or_expired_predecessor() {
        let (store, pool, _) = enrolled().await;
        let mut changed = certificate(2, 200);
        changed.public_key = crate::identity_key::IdentityKey::Ed25519([4; 32]);
        assert!(matches!(
            store.renew(&[1; 32], &changed, 200).await,
            Err(EnrollmentError::Denied)
        ));
        store
            .renew(&[1; 32], &certificate(2, 200), 200)
            .await
            .unwrap();
        assert!(store.admit(&[1; 32], 201).await.is_ok());
        assert!(store.admit(&[2; 32], 201).await.is_ok());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM remote_certificates")
                .fetch_one(&pool)
                .await
                .unwrap(),
            2
        );
        assert!(matches!(
            store
                .renew(&[1; 32], &certificate(3, 604_900), 604_900)
                .await,
            Err(EnrollmentError::Denied)
        ));
        assert!(matches!(
            store.renew(&[2; 32], &certificate(3, 203), 202).await,
            Err(EnrollmentError::Denied)
        ));
        assert!(matches!(
            store
                .renew(
                    &[2; 32],
                    &certificate(3, 201),
                    201 + crate::ca::HOST_CERT_BACKDATE + 1
                )
                .await,
            Err(EnrollmentError::Denied)
        ));
    }

    #[tokio::test]
    async fn revocation_is_owner_bound_and_denies_admission_and_renewal_after_commit() {
        let (store, _, host) = enrolled().await;
        assert!(matches!(
            store.revoke("stranger", host, 200).await,
            Err(EnrollmentError::Denied)
        ));
        assert!(store.admit(&[1; 32], 201).await.is_ok());
        store.revoke("owner", host, 200).await.unwrap();
        assert!(matches!(
            store.admit(&[1; 32], 201).await,
            Err(EnrollmentError::Denied)
        ));
        assert!(matches!(
            store.renew(&[1; 32], &certificate(2, 201), 201).await,
            Err(EnrollmentError::Denied)
        ));
        // Repeating removal retains the original tombstone instead of restoring authority.
        store.revoke("owner", host, 202).await.unwrap();
        assert!(matches!(
            store.admit(&[1; 32], 203).await,
            Err(EnrollmentError::Denied)
        ));
    }
    /// An undelivered denial refuses fresh join authority even before final retirement.
    #[tokio::test]
    async fn pending_cleanup_refuses_join_token_issuance() {
        let (store, pool, host) = enrolled().await;
        sqlx::query(
            "INSERT INTO remote_login_cleanup(host_id,person_id,confirmed) VALUES(?,'owner',0)",
        )
        .bind(host.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
        let digest = openssl::sha::sha256(&[3u8; 32]);
        assert!(matches!(
            store
                .issue_authorized("owner", host, Mode::Rootless, 200, None, Some(&digest))
                .await,
            Err(EnrollmentError::Denied)
        ));
    }

    /// A removal receipt is recorded while connected hosts keep writing (#562). Reading before
    /// writing in a deferred transaction makes SQLite refuse the write with
    /// `SQLITE_BUSY_SNAPSHOT` once another writer has committed in between, without waiting
    /// the busy timeout out, so the receipt was lost and the host asked again.
    #[cfg(all(feature = "remote", feature = "ssh"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn removal_receipts_beside_other_writers_all_commit() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        const CONFIRMERS: usize = 4;
        const PER_TASK: usize = 25;
        let directory = std::env::temp_dir().join(format!("receipt-{}", Uuid::new_v4().simple()));
        let pool = crate::runtime::test_open_database(&directory)
            .await
            .unwrap();
        let (store, pool, busy_host) = enrolled_with_pool(pool).await;
        // The person who owns the hosts being removed: the receipt's cleanup rows name them,
        // and retiring a host rewrites its row to its owner.
        let person = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, name, owner, recovery_hash, username, display_name) VALUES (?, 'person', 0, 'test', 'person', 'Person')")
            .bind(person.to_string())
            .execute(&pool)
            .await
            .unwrap();
        let hosts: Vec<Uuid> = (0..CONFIRMERS * PER_TASK).map(|_| Uuid::new_v4()).collect();
        for host in &hosts {
            sqlx::query("INSERT INTO remote_hosts (id, owner_id, mode, execution_uid, created_at) VALUES (?, ?, 'rootless', 1002, 100)")
                .bind(host.as_bytes().as_slice())
                .bind(person.to_string())
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("INSERT INTO remote_login_cleanup(host_id, person_id) VALUES (?, ?)")
                .bind(host.as_bytes().as_slice())
                .bind(person.to_string())
                .execute(&pool)
                .await
                .unwrap();
        }
        // Connected hosts: small autocommit writes, as their reports are.
        let stop = Arc::new(AtomicBool::new(false));
        let writers: Vec<_> = (0..2)
            .map(|writer| {
                let (pool, stop) = (pool.clone(), stop.clone());
                tokio::spawn(async move {
                    let mut turn = 0_u64;
                    while !stop.load(Ordering::Relaxed) {
                        turn += 1;
                        sqlx::query("UPDATE remote_hosts SET hostname=? WHERE id=?")
                            .bind(format!("busy-{writer}-{turn}"))
                            .bind(busy_host.as_bytes().as_slice())
                            .execute(&pool)
                            .await
                            .unwrap();
                        // sleep: leave the write lock free between reports, as separate hosts do.
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                })
            })
            .collect();
        let confirmers: Vec<_> = hosts
            .chunks(PER_TASK)
            .map(|chunk| {
                let (store, chunk) = (store.clone(), chunk.to_vec());
                tokio::spawn(async move {
                    let mut lost = Vec::new();
                    for host in chunk {
                        if let Err(error) = store.confirm_login_cleanup(host, person).await {
                            lost.push(error.to_string());
                        }
                    }
                    lost
                })
            })
            .collect();
        let mut lost = Vec::new();
        for confirmer in confirmers {
            lost.extend(confirmer.await.unwrap());
        }
        stop.store(true, Ordering::Relaxed);
        for writer in writers {
            writer.await.unwrap();
        }
        let confirmed: i64 =
            sqlx::query_scalar("SELECT count(*) FROM remote_login_cleanup WHERE confirmed=1")
                .fetch_one(&pool)
                .await
                .unwrap();
        pool.close().await;
        std::fs::remove_dir_all(&directory).unwrap();
        assert!(
            lost.is_empty(),
            "{} of {} receipts were lost: {:?}",
            lost.len(),
            hosts.len(),
            lost.first()
        );
        assert_eq!(confirmed, i64::try_from(hosts.len()).unwrap());
    }

    /// A pre-existing invitation cannot revive a pending-removed identity or be consumed.
    #[tokio::test]
    async fn pending_cleanup_refuses_join_token_redemption() {
        let (store, pool, host) = enrolled().await;
        let digest = openssl::sha::sha256(&[3u8; 32]);
        let token = store
            .issue("owner", host, Mode::Rootless, 200, &digest)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO remote_login_cleanup(host_id,person_id,confirmed) VALUES(?,'owner',0)",
        )
        .bind(host.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
        assert!(matches!(
            store
                .redeem(
                    token.secret(),
                    host,
                    Mode::Rootless,
                    200,
                    &certificate(2, 200)
                )
                .await,
            Err(EnrollmentError::Denied)
        ));
        let consumed: Option<i64> =
            sqlx::query_scalar("SELECT consumed_at FROM remote_join_tokens WHERE host_id=?")
                .bind(host.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(consumed, None);
    }
}
