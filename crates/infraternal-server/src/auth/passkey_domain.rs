//! Which domain this server's passkeys belong to (the WebAuthn RP ID), and how it stays put
//! (D416 UI1, #580).
//!
//! A passkey is bound to one RP ID for its whole life. Every page whose host is that RP ID,
//! or a subdomain of it, may ask the browser for it. So the choice is made once per
//! deployment and then pinned in `server_settings.passkey_rp_id`:
//!
//! - **New deployments** use the parent domain of their host (`ssh.example.org` gives
//!   `example.org`), so every UI served under it can share one passkey. Only the immediate
//!   parent is used, never a wider domain, and never a public suffix (`foo.github.io` keeps
//!   its host because `github.io` is one). The owner can name the domain with
//!   `--passkey-domain`.
//! - **Existing deployments** keep their host: a deployment that already has passkeys and no
//!   pin gets its host pinned.
//! - **Frozen once used.** As soon as one passkey exists, the pinned value is the only one this
//!   deployment accepts. Before that, it is recomputed on every start, so a config fixed
//!   before setup takes effect.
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

/// Answers whether a domain is a public suffix (`com`, `co.uk`, `github.io`), so it can
/// never be an RP ID. Takes the ASCII, lower-case domain.
pub(crate) type PublicSuffixCheck = fn(&str) -> bool;

/// The production check until the source of the suffix list is decided (#580 Q-RP1): every
/// candidate counts as a possible public suffix, so new deployments keep their host unless
/// the owner names a domain with `--passkey-domain`. That is the behaviour from before UI1.
pub(crate) fn no_suffix_list(_domain: &str) -> bool {
    true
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

/// The parent domain of `host` to use as RP ID, if it is safe: `host` is a DNS name with three
/// or more labels, not local, and its immediate parent is not a public suffix.
pub(crate) fn parent_candidate(host: &str, is_public_suffix: PublicSuffixCheck) -> Option<String> {
    let Ok(host) = parse_domain(host) else {
        return None;
    };
    let labels = domain_labels(&host)?;
    if labels.len() < 3 {
        return None;
    }
    let parent = labels[1..].join(".");
    (!is_public_suffix(&parent)).then_some(parent)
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

/// The RP ID a deployment with no passkeys yet would use: the owner's domain if named, else
/// the parent candidate, else the host itself.
pub(crate) fn choose(
    host: &str,
    named: Option<&str>,
    is_public_suffix: PublicSuffixCheck,
) -> std::result::Result<String, PasskeyDomainRefusal> {
    if let Some(named) = named {
        return checked_override(host, named);
    }
    Ok(parent_candidate(host, is_public_suffix).unwrap_or_else(|| host.to_owned()))
}

/// Decide the RP ID for a deployment, given what the database already holds. Pure, so the
/// rules can be tested without storage; [`settle`] reads and writes the pin around it.
///
/// - `pinned` with passkeys: frozen. A different `named` domain, or a host no longer under it,
///   is refused.
/// - no `pinned` but passkeys: a deployment from before UI1; its host is its RP ID.
/// - no passkeys: [`choose`].
pub(crate) fn decide(
    host: &str,
    named: Option<&str>,
    pinned: Option<&str>,
    has_passkeys: bool,
    is_public_suffix: PublicSuffixCheck,
) -> std::result::Result<String, PasskeyDomainRefusal> {
    if !has_passkeys {
        return choose(host, named, is_public_suffix);
    }
    let pinned = pinned.unwrap_or(host).to_owned();
    if let Some(named) = named
        && checked_override(host, named).ok().as_deref() != Some(pinned.as_str())
    {
        return Err(PasskeyDomainRefusal::Pinned { pinned });
    }
    if !is_at_or_above(host, &pinned) {
        return Err(PasskeyDomainRefusal::AddressOutside { pinned });
    }
    Ok(pinned)
}

/// Read the pin, decide (see [`decide`]) and store the result, in one write transaction so
/// two starts cannot disagree. Runs at startup after migrations, before the passkey verifier
/// is built. `host` is the public origin's host as `url` gives it.
pub(crate) async fn settle(
    pool: &SqlitePool,
    host: &str,
    named: Option<&str>,
    is_public_suffix: PublicSuffixCheck,
) -> Result<String> {
    let mut transaction = infraternal_plugin_api::storage::begin_immediate(pool).await?;
    let pinned: Option<String> =
        sqlx::query_scalar("SELECT passkey_rp_id FROM server_settings WHERE id=1")
            .fetch_one(&mut *transaction)
            .await?;
    let has_passkeys: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passkeys)")
        .fetch_one(&mut *transaction)
        .await?;
    let rp_id = decide(
        host,
        named,
        pinned.as_deref(),
        has_passkeys,
        is_public_suffix,
    )
    .map_err(Error::PasskeyDomain)?;
    if pinned.as_deref() != Some(rp_id.as_str()) {
        sqlx::query("UPDATE server_settings SET passkey_rp_id=? WHERE id=1")
            .bind(&rp_id)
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

/// Unit tests for the candidate, the owner's domain and the pin rules.
#[cfg(test)]
#[path = "passkey_domain_tests.rs"]
mod tests;
