//! Revoke People CA authority in the same write as the account change (D168, #643).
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
        let generation: Option<i64> = sqlx::query_scalar(
            "SELECT generation FROM ca_administrators WHERE user_id=? AND active=1",
        )
        .bind(person)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(generation) = generation else {
            return Ok(None);
        };
        #[cfg(feature = "remote")]
        let service = self.ca_administration.get().and_then(Weak::upgrade);
        #[cfg(feature = "remote")]
        if let Some(service) = &service {
            service
                .require_other_retained_copy(tx, person)
                .await
                .map_err(|_| Error::Denied)?;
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
