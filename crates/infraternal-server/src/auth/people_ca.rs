//! Grant and revoke People CA authority in the same write as the account change (D168, #643).
use super::{Auth, Error, Result, people::audit_people};
#[cfg(feature = "remote")]
use crate::ca_administration::CaAdministration;
use sqlx::{Sqlite, Transaction};
#[cfg(feature = "remote")]
use std::sync::{Arc, Weak};

/// A committed revocation's exact encrypted-file cleanup.
pub(super) struct CaRetirement {
    #[cfg(feature = "remote")]
    service: Option<Arc<CaAdministration>>,
    #[cfg(feature = "remote")]
    generation: i64,
}

#[cfg(feature = "remote")]
impl CaRetirement {
    /// Start cleanup only after the caller has committed the revocation.
    pub(super) async fn finish(self, person: &str) {
        if let Some(service) = self.service {
            service
                .finish_people_revocation(person, self.generation)
                .await;
        }
    }
}

/// Record a grant with the People role. The recipient completes their own passkey
/// ceremony before this generation can unlock a cold server.
pub(super) async fn grant_people_ca(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    person: &str,
    via_cli: bool,
    now: i64,
) -> Result<()> {
    let granted = sqlx::query(
        "INSERT INTO ca_administrators(user_id,generation,active,copy_pending) VALUES (?,1,1,1)
         ON CONFLICT(user_id) DO UPDATE SET generation=generation+1,active=1,copy_pending=1
         WHERE ca_administrators.active=0",
    )
    .bind(person)
    .execute(&mut **tx)
    .await?;
    if granted.rows_affected() != 0 {
        audit_people(tx, actor, person, "people.ca.granted", None, via_cli, now).await?;
    }
    Ok(())
}

impl Auth {
    /// Retire the active generation, preserving it as a tombstone and recording
    /// its cleanup and audit in the caller's People writer transaction.
    pub(super) async fn retire_people_ca(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        actor: &str,
        person: &str,
        via_cli: bool,
        now: i64,
    ) -> Result<Option<CaRetirement>> {
        let membership: Option<(i64, bool)> = sqlx::query_as(
            "SELECT generation,copy_pending FROM ca_administrators WHERE user_id=? AND active=1",
        )
        .bind(person)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((generation, copy_pending)) = membership else {
            return Ok(None);
        };
        #[cfg(feature = "remote")]
        let service = self.ca_administration.get().and_then(Weak::upgrade);
        if !copy_pending {
            // The durable membership check also applies with the remote component off.
            // When it runs, verify that another completed copy actually matches the issuer.
            let remaining: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM ca_administrators a JOIN users u ON u.id=a.user_id
                 WHERE a.active=1 AND a.copy_pending=0 AND a.user_id!=? AND u.removed_at IS NULL)",
            )
            .bind(person)
            .fetch_one(&mut **tx)
            .await?;
            if !remaining {
                return Err(Error::PeopleLastCaAdmin);
            }
            #[cfg(feature = "remote")]
            if let Some(service) = &service {
                service
                    .require_other_retained_copy(tx, person)
                    .await
                    .map_err(|_| Error::PeopleLastCaAdmin)?;
            }
        }
        let next = generation.checked_add(1).ok_or(Error::Denied)?;
        sqlx::query("UPDATE ca_administrators SET active=0,generation=? WHERE user_id=?")
            .bind(next)
            .bind(person)
            .execute(&mut **tx)
            .await?;
        sqlx::query("INSERT INTO ca_copy_retirements(user_id,generation) VALUES (?,?)")
            .bind(person)
            .bind(generation)
            .execute(&mut **tx)
            .await?;
        audit_people(tx, actor, person, "people.ca.revoked", None, via_cli, now).await?;
        Ok(Some(CaRetirement {
            #[cfg(feature = "remote")]
            service,
            #[cfg(feature = "remote")]
            generation,
        }))
    }
}
