//! Which domain this server's passkeys belong to (the WebAuthn RP ID), and how it stays put
//! (D416 UI1, #580; kayg 2026-12-09: Q-RP1 "Browser decides", Q-RP2 "Immediate parent").
//!
//! A passkey is bound to one RP ID for its whole life. Every page whose host is that RP ID,
//! or a subdomain of it, may ask the browser for it. So the choice is made once per
//! deployment and then pinned in `server_settings.passkey_rp_id`:
//!
//! - **New deployments** offer the immediate parent of their host first (`ssh.example.org`
//!   offers `example.org`), so every UI served under it can share one passkey, never a wider
//!   domain. No public-suffix list ships: some parents are public suffixes (`github.io`,
//!   `co.uk`) that browsers refuse as RP IDs, and the browser is the authority on that. So
//!   the first registration also offers the host as a fallback ceremony; a browser refuses a
//!   public-suffix RP ID before it shows any prompt, and the page then uses the fallback
//!   without an extra tap. The owner can name the domain with `--passkey-domain`, which offers
//!   no fallback: an explicit choice is never silently replaced.
//! - **The first passkey pins** the RP ID it was made for ([`pin_first`], in the same
//!   transaction that stores it). From then on that is the only RP ID, and the fallback is
//!   dropped (`Verifiers::settle`).
//! - **Existing deployments** keep their host: a deployment that already has passkeys and no
//!   pin gets its host pinned at startup.
//!
//! The server still checks the exact origin of every ceremony (no subdomain wildcard), so
//! sharing the RP ID lets other pages *use* the passkey in the browser, not sign in to this
//! server.
//!
//! `localhost`, `*.localhost` and IP addresses never get a parent: a local UI never gets a
//! server passkey (it signs in through the server's page and then with its device key, D248
//! and D437).
//!
//! Hosts and domains are compared in their ASCII form (IDNs as punycode, lower case), the form
//! `url` gives for an `https` origin.
use super::{Error, Result};
use sqlx::SqlitePool;
use std::sync::Arc;
use webauthn_rs::prelude::Webauthn;

/// What a deployment offers for its next passkey: `rp_id` first and, until the first passkey
/// exists, the host as `fallback` for a browser that refuses `rp_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Choice {
    /// The RP ID offered first; once a passkey exists, the only one.
    pub(crate) rp_id: String,
    /// The host, offered beside a parent `rp_id` until the first passkey pins one of them.
    pub(crate) fallback: Option<String>,
}

/// The passkey verifiers in use, swapped as one snapshot (see [`Verifiers::settle`]).
///
/// Invariant: `fallback` is `Some` only while no passkey exists, so no sign-in can be in
/// flight when the swap drops it.
pub(crate) struct Verifiers {
    /// The RP ID of `current`.
    pub(crate) rp_id: Arc<str>,
    /// Registers and verifies passkeys for `rp_id`.
    pub(crate) current: Arc<Webauthn>,
    /// The host and its verifier, offered as a second ceremony before the first passkey.
    pub(crate) fallback: Option<(Arc<str>, Arc<Webauthn>)>,
    /// Whether a registration pins its RP ID (the server). Fixed-RP-ID test and tool
    /// constructors store nothing.
    pub(crate) pins: bool,
}

impl Verifiers {
    /// The verifiers after a registration for `rp_id` committed: keep only that RP ID. `None`
    /// when nothing changes (already settled, or `rp_id` is neither offered domain).
    pub(crate) fn settle(&self, rp_id: &str) -> Option<Self> {
        let (fallback_id, fallback) = self.fallback.as_ref()?;
        let (rp_id, current) = if **fallback_id == *rp_id {
            (fallback_id.clone(), fallback.clone())
        } else if *self.rp_id == *rp_id {
            (self.rp_id.clone(), self.current.clone())
        } else {
            return None;
        };
        Some(Self {
            rp_id,
            current,
            fallback: None,
            pins: self.pins,
        })
    }
}

/// Why the passkey domain cannot be used. Each message tells the owner what to change.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasskeyDomainRefusal {
    /// `--passkey-domain` is not a domain name.
    #[error("--passkey-domain must be a domain name, such as example.org")]
    NotADomain,
    /// `--passkey-domain` names `localhost` or an IP address.
    #[error("--passkey-domain cannot be localhost or an IP address")]
    Local,
    /// `--passkey-domain` has one label (`org`); browsers refuse top-level domains.
    #[error("--passkey-domain needs at least two labels, such as example.org")]
    TopLevel,
    /// `--passkey-domain` is neither the server's host nor a domain above it.
    #[error(
        "--passkey-domain must be the server's own host or a domain above it, such as example.org for ssh.example.org"
    )]
    NotAbove,
    /// Passkeys already exist for another domain; changing it would lock everyone out.
    #[error(
        "this server's passkeys belong to {pinned}; remove --passkey-domain or set it to {pinned}"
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

/// Parse a domain the owner typed (or a host from an origin) into its ASCII, lower-case
/// form. Returns `Err(Local)` for IP addresses and `localhost` names.
fn parse_domain(input: &str) -> std::result::Result<String, PasskeyDomainRefusal> {
    match url::Host::parse(input) {
        Ok(url::Host::Domain(domain)) if is_local(&domain) => Err(PasskeyDomainRefusal::Local),
        Ok(url::Host::Domain(domain)) if domain_labels(&domain).is_some() => Ok(domain),
        Ok(url::Host::Domain(_)) | Err(_) => Err(PasskeyDomainRefusal::NotADomain),
        Ok(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => Err(PasskeyDomainRefusal::Local),
    }
}

/// `localhost` and its subdomains resolve to this machine in every browser.
fn is_local(domain: &str) -> bool {
    domain == "localhost" || domain.ends_with(".localhost")
}

/// The labels of a plain DNS name, or `None` for an empty label (which includes a trailing
/// dot: `example.org.` is a different origin from `example.org` in browsers, so it is left
/// alone rather than guessed at).
fn domain_labels(domain: &str) -> Option<Vec<&str>> {
    let labels: Vec<&str> = domain.split('.').collect();
    labels
        .iter()
        .all(|label| !label.is_empty())
        .then_some(labels)
}

/// The immediate parent of `host` to offer as RP ID: `host` is a DNS name with three or more
/// labels and not local. Whether the parent is a public suffix is the browser's call.
pub(crate) fn parent_candidate(host: &str) -> Option<String> {
    let Ok(host) = parse_domain(host) else {
        return None;
    };
    let labels = domain_labels(&host)?;
    if labels.len() < 3 {
        return None;
    }
    Some(labels[1..].join("."))
}

/// Check an owner-named domain against the server's host: it must be the host itself or a
/// domain above it, with two or more labels. Returns its ASCII form.
fn checked_override(host: &str, domain: &str) -> std::result::Result<String, PasskeyDomainRefusal> {
    let domain = parse_domain(domain)?;
    if domain_labels(&domain).is_none_or(|labels| labels.len() < 2) {
        return Err(PasskeyDomainRefusal::TopLevel);
    }
    if !is_at_or_above(host, &domain) {
        return Err(PasskeyDomainRefusal::NotAbove);
    }
    Ok(domain)
}

/// Whether `domain` equals `host` or is one of its parents. `badexample.org` is not above
/// `example.org`: the match must end on a label boundary.
fn is_at_or_above(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Decide what a deployment offers, given what the database already holds. Pure, so the
/// rules can be tested without storage; [`settle`] reads and writes the pin around it.
///
/// - passkeys exist: the pin (or, from before UI1, the host) and nothing else. A different
///   `named` domain, or a host no longer under it, is refused.
/// - no passkeys: the owner's `named` domain alone; else the parent with the host as fallback;
///   else the host alone. A stale pin means nothing yet.
pub(crate) fn decide(
    host: &str,
    named: Option<&str>,
    pinned: Option<&str>,
    has_passkeys: bool,
) -> std::result::Result<Choice, PasskeyDomainRefusal> {
    if !has_passkeys {
        if let Some(named) = named {
            return Ok(Choice {
                rp_id: checked_override(host, named)?,
                fallback: None,
            });
        }
        return Ok(match parent_candidate(host) {
            Some(parent) => Choice {
                rp_id: parent,
                fallback: Some(host.to_owned()),
            },
            None => Choice {
                rp_id: host.to_owned(),
                fallback: None,
            },
        });
    }
    let pinned = pinned.unwrap_or(host).to_owned();
    // A flag startup would refuse anyway gets its own refusal: `Pinned` must only ever suggest
    // a value that works ("set it to localhost" would be refused next, #580 review).
    if let Some(named) = named
        && checked_override(host, named)? != pinned
    {
        return Err(PasskeyDomainRefusal::Pinned { pinned });
    }
    if !is_at_or_above(host, &pinned) {
        return Err(PasskeyDomainRefusal::AddressOutside { pinned });
    }
    Ok(Choice {
        rp_id: pinned,
        fallback: None,
    })
}

/// Read the pin and decide (see [`decide`]) at startup, after migrations and before the
/// verifiers are built. Stores only what is already final: a deployment from before UI1 gets
/// its host pinned, and a pin left without passkeys is cleared. The first registration pins
/// the rest ([`pin_first`]). One write transaction, so two starts cannot disagree. `host` is
/// the public origin's host as `url` gives it.
pub(crate) async fn settle(pool: &SqlitePool, host: &str, named: Option<&str>) -> Result<Choice> {
    let mut transaction = infraternal_plugin_api::storage::begin_immediate(pool).await?;
    let pinned: Option<String> =
        sqlx::query_scalar("SELECT passkey_rp_id FROM server_settings WHERE id=1")
            .fetch_one(&mut *transaction)
            .await?;
    let has_passkeys: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passkeys)")
        .fetch_one(&mut *transaction)
        .await?;
    let choice =
        decide(host, named, pinned.as_deref(), has_passkeys).map_err(Error::PasskeyDomain)?;
    let stored = has_passkeys.then_some(choice.rp_id.as_str());
    if pinned.as_deref() != stored {
        sqlx::query("UPDATE server_settings SET passkey_rp_id=? WHERE id=1")
            .bind(stored)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    // Public data: browsers show it on every passkey prompt.
    tracing::info!(
        passkey_domain = %choice.rp_id,
        fallback = choice.fallback.as_deref().unwrap_or(""),
        frozen = has_passkeys,
        "passkey domain settled"
    );
    Ok(choice)
}

/// Pin `rp_id` in the transaction that stores a new passkey. The first passkey writes it;
/// later ones must match it. A registration for the other offered domain that lost a race to
/// the first passkey is refused, so a deployment never holds passkeys for two RP IDs.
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
