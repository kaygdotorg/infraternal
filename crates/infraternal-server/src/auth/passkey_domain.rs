//! Which domain this server's passkeys belong to (the WebAuthn RP ID), and how it stays put
//! (D416 UI1, #580).
//!
//! **A server's passkeys belong to its own address** (kayg 2026-12-10, replacing the 12-09
//! "Immediate parent" answer: "kayg.my.infraternal.cloud passkey should apply to
//! *.kayg.my.infraternal.cloud and kayg.my.infraternal.cloud but NOT *.NOT-KAYG.my.infraternal.cloud
//! OR NOT-KAYG.my.infraternal.cloud", and "yes" to the same rule for self-hosted servers). A
//! passkey is bound to one RP ID for its whole life, and every page whose host is that RP ID or
//! under it may ask the browser for it and get the same PRF output. So the RP ID is the
//! public origin's host and never a parent: `ssh.kayg.org` keeps `ssh.kayg.org`, and
//! `kayg.my.infraternal.cloud` keeps `kayg.my.infraternal.cloud`. A parent would reach siblings:
//! `my.infraternal.cloud` is every hosted account (and browsers accept it until it is on the
//! Public Suffix List), `kayg.org` is every other service of that owner. Pages under the
//! address (`x.kayg.my.infraternal.cloud`) are still covered, because that is how RP IDs work.
//!
//! - **The first passkey pins** the RP ID it was made for ([`pin_first`], in the same
//!   transaction that stores it), so a deployment never holds passkeys for two RP IDs.
//! - **Existing deployments keep their pin.** One that already has passkeys and no pin gets
//!   its host pinned at startup. One whose passkeys were pinned to a parent by an earlier build
//!   keeps that parent, because changing it would lock everyone out; "Move to a new address"
//!   (D478) is the way to its own address.
//! - `--passkey-domain` accepts only the server's own host. It names nothing new any more and
//!   is kept so a unit that passes it still starts.
//!
//! A ceremony may come from the address or any address under it (kayg 2026-12-10: "passkeys
//! are tied to the server's address and its childern"); the verifier refuses parents and
//! siblings (`addresses::verifier`).
//!
//! Hosts are compared in their ASCII form (IDNs as punycode, lower case), the form `url`
//! gives for an `https` origin.
use super::{Error, Result};
use sqlx::SqlitePool;

/// Why the passkey domain cannot be used. Each message tells the owner what to change.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasskeyDomainRefusal {
    /// `--passkey-domain` is not a host name or address.
    #[error("--passkey-domain must be this server's own host, such as ssh.example.org")]
    NotADomain,
    /// `--passkey-domain` names anything other than the server's own host, such as a parent
    /// domain, which would share the passkey with sibling addresses.
    #[error(
        "--passkey-domain must be this server's own host ({host}); passkeys never belong to a wider domain"
    )]
    NotOwnAddress {
        /// The server's own host, the only value accepted.
        host: String,
    },
    /// Passkeys already exist for another domain; changing it would lock everyone out.
    #[error(
        "this server's passkeys belong to {pinned}; remove --passkey-domain, or use \"Move to a new address\" to change it"
    )]
    Pinned {
        /// The domain the existing passkeys belong to.
        pinned: String,
    },
    /// The public address moved out from under the pinned domain.
    #[error(
        "this server's passkeys belong to {pinned}, but its public address is not under it; use \"Move to a new address\" to change address"
    )]
    AddressOutside {
        /// The domain the existing passkeys belong to.
        pinned: String,
    },
}

/// Check the owner's `--passkey-domain` against the server's host: it must name that host,
/// in any spelling `url` folds to the same ASCII form (case, IDN).
fn checked_named(host: &str, named: &str) -> std::result::Result<(), PasskeyDomainRefusal> {
    let named = url::Host::parse(named).map_err(|_| PasskeyDomainRefusal::NotADomain)?;
    if named.to_string() == host {
        Ok(())
    } else {
        Err(PasskeyDomainRefusal::NotOwnAddress {
            host: host.to_owned(),
        })
    }
}

/// Whether `domain` equals `host` or is one of its parents. `badexample.org` is not above
/// `example.org`: the match must end on a label boundary.
fn is_at_or_above(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Decide the RP ID, given what the database already holds. Pure, so the rules can be tested
/// without storage; [`settle`] reads and writes the pin around it.
///
/// - no passkeys: the host. A stale pin means nothing.
/// - passkeys exist: the pin (or, from before UI1, the host). A host no longer at or under it
///   is refused.
///
/// A `named` domain other than the host is refused either way.
pub(crate) fn decide(
    host: &str,
    named: Option<&str>,
    pinned: Option<&str>,
    has_passkeys: bool,
) -> std::result::Result<String, PasskeyDomainRefusal> {
    if let Some(named) = named {
        checked_named(host, named)?;
    }
    if !has_passkeys {
        return Ok(host.to_owned());
    }
    let pinned = pinned.unwrap_or(host).to_owned();
    // Only an earlier build pinned anything but the host, and only a parent of it.
    if named.is_some() && pinned != host {
        return Err(PasskeyDomainRefusal::Pinned { pinned });
    }
    if !is_at_or_above(host, &pinned) {
        return Err(PasskeyDomainRefusal::AddressOutside { pinned });
    }
    Ok(pinned)
}

/// Read the pin and decide (see [`decide`]) at startup, after migrations and before the
/// verifier is built, and return the RP ID. Stores only what is already final: a deployment
/// from before UI1 gets its host pinned, and a pin left without passkeys is cleared. The first
/// registration pins the rest ([`pin_first`]). One write transaction, so two starts cannot
/// disagree. `host` is the public origin's host as `url` gives it.
pub(crate) async fn settle(pool: &SqlitePool, host: &str, named: Option<&str>) -> Result<String> {
    let mut transaction = infraternal_plugin_api::storage::begin_immediate(pool).await?;
    let pinned: Option<String> =
        sqlx::query_scalar("SELECT passkey_rp_id FROM server_settings WHERE id=1")
            .fetch_one(&mut *transaction)
            .await?;
    // A pending setup account's passkey holds nothing: the start removes the account right
    // after this (`Auth::reset_setup_on_start`), so a server that moved before its setup
    // finished still starts at its new address (D26 as amended 2026-12-12; JSETUP review P3-2).
    let has_passkeys: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM passkeys
           WHERE user_id NOT IN (SELECT user_id FROM setup_pending))",
    )
    .fetch_one(&mut *transaction)
    .await?;
    let rp_id =
        decide(host, named, pinned.as_deref(), has_passkeys).map_err(Error::PasskeyDomain)?;
    let stored = has_passkeys.then_some(rp_id.as_str());
    if pinned.as_deref() != stored {
        sqlx::query("UPDATE server_settings SET passkey_rp_id=? WHERE id=1")
            .bind(stored)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    // Public data: browsers show it on every passkey prompt.
    tracing::info!(
        passkey_domain = %rp_id,
        frozen = has_passkeys,
        "passkey domain settled"
    );
    Ok(rp_id)
}

/// Pin `rp_id` in the transaction that stores a new passkey. The first passkey writes it;
/// later ones must match it, so a deployment never holds passkeys for two RP IDs (for example
/// a registration that started before a move and finishes after it).
pub(crate) async fn pin_first(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    rp_id: &str,
) -> Result<()> {
    let pinned = sqlx::query(
        "UPDATE server_settings SET passkey_rp_id=? WHERE id=1 AND (passkey_rp_id IS NULL OR passkey_rp_id=?)",
    )
    .bind(rp_id)
    .bind(rp_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if pinned == 1 {
        Ok(())
    } else {
        Err(Error::Webauthn)
    }
}

/// Unit tests for the candidate, the owner's domain and the pin rules.
#[cfg(test)]
#[path = "passkey_domain_tests.rs"]
mod tests;
