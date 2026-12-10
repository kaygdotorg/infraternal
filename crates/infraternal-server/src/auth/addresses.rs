//! The server's public addresses and their passkey verifiers (D478, #784).
//!
//! Normally the server answers on exactly one HTTPS origin, and passkeys belong to that
//! origin's host (the RP ID). While a "Move to a new address" window is open it answers on
//! two: the **primary** origin (the new address) and the **previous** one (the old address).
//!
//! Invariants:
//! - Every exact `Origin` check in the server compares with the primary origin only. The
//!   previous origin is accepted only by the few move routes that name it on purpose
//!   (`move-status`, `move-handoff-start` and the owner's "move back").
//! - Each verifier holds exactly one RP ID. The previous verifier keeps the old RP ID and
//!   accepts the old and the new origin, so an old passkey can sign in on the new address
//!   through WebAuthn Related Origin Requests. It exists only while the move is open.
//! - A ceremony keeps the verifier it started with (see `Login::verifier`), so a switch in the
//!   middle of a ceremony never mixes RP IDs.
//! - Swaps happen only after the database commit that decided them; the startup reads the
//!   same database, so a restart lands on the committed addresses.
//! - Before a server's first passkey the primary may also offer its host as `fallback`, beside
//!   a parent RP ID the browser might refuse (`passkey_domain`, D416 UI1, #580). The first
//!   registration's commit drops the RP ID it did not use ([`Addresses::settled`]); a move
//!   never starts before that (it needs the owner's passkey), so `fallback` and `previous`
//!   are never set together.
//! - A change holds `Auth::address_change` for writing from before its transaction until
//!   after the swap. Whoever needs the database and these addresses to agree (a
//!   registration's finish, the push to machines) holds it for reading.
use super::{Error, Result};
use std::sync::{Arc, RwLock};
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder};

/// The previous address of an open move and its Related-Origin verifier.
pub(crate) struct Previous {
    /// The old origin, such as `https://ssh.example.org`.
    pub(crate) origin: Arc<str>,
    /// The old host: the RP ID of the passkeys made before the move.
    pub(crate) rp_id: Arc<str>,
    /// Verifies old passkeys, used on either the old or the new origin.
    pub(crate) verifier: Arc<Webauthn>,
}

/// One consistent view of the server's addresses. Read it with `Auth::addresses` and keep the
/// snapshot for the whole request, so one request never sees two different primaries.
pub(crate) struct Addresses {
    /// The origin every page, link and `Origin` check uses.
    pub(crate) primary: Arc<str>,
    /// The primary host, which is the RP ID of new passkeys.
    pub(crate) rp_id: Arc<str>,
    /// Verifies and registers passkeys for the primary RP ID.
    pub(crate) verifier: Arc<Webauthn>,
    /// The host and its verifier, offered beside a parent `rp_id` until the first passkey
    /// settles which of the two this deployment uses.
    pub(crate) fallback: Option<(Arc<str>, Arc<Webauthn>)>,
    /// Set only while a move window is open.
    pub(crate) previous: Option<Previous>,
    /// After a move ended: the address it left. Nothing signs in there any more; API-key
    /// clients that still call it are told where the server went (`moved_to_header`).
    pub(crate) former: Option<Arc<str>>,
}

/// Shared, swappable addresses. Readers take a cheap `Arc` snapshot.
pub(crate) type SharedAddresses = Arc<RwLock<Arc<Addresses>>>;

/// Parse a public origin the same strict way the server always has: HTTPS, no path, query,
/// fragment or user info. Returns the serialized origin and its host.
pub(crate) fn parse_origin(origin: &str) -> Result<(Url, String, String)> {
    let url = Url::parse(origin).map_err(|_| Error::Invalid)?;
    if url.scheme() != "https"
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(Error::Invalid);
    }
    let host = url.host_str().ok_or(Error::Invalid)?.to_owned();
    let serialized = url.origin().ascii_serialization();
    Ok((url, serialized, host))
}

/// Build the verifier for one RP ID on its own origin, plus `extra` allowed origins.
fn verifier(rp_id: &str, origin: &Url, extra: Option<&Url>) -> Result<Webauthn> {
    let mut builder = WebauthnBuilder::new(rp_id, origin)
        .map_err(|_| Error::Invalid)?
        .rp_name("infraternal");
    if let Some(extra) = extra {
        builder = builder.append_allowed_origin(extra);
    }
    builder.build().map_err(|_| Error::Invalid)
}

impl Addresses {
    /// One address, no move. `rp_id` must be the host of `origin` or a parent of it, as before.
    pub(crate) fn single(rp_id: &str, origin: &str) -> Result<Self> {
        let (url, primary, _) = parse_origin(origin)?;
        Ok(Self {
            primary: primary.into(),
            rp_id: rp_id.into(),
            verifier: Arc::new(verifier(rp_id, &url, None)?),
            fallback: None,
            previous: None,
            former: None,
        })
    }

    /// The same addresses, remembering `former` as the address a finished move left.
    pub(crate) fn after_move_from(mut self, former: &str) -> Self {
        self.former = Some(former.into());
        self
    }

    /// The address a client reached through, when it is one this server moved away from: the
    /// old address of the open move or of the finished one. `origin` is `https://<Host>`.
    pub(crate) fn moved_from(&self, origin: &str) -> Option<&str> {
        self.previous
            .as_ref()
            .map(|previous| &*previous.origin)
            .or(self.former.as_deref())
            .filter(|old| *old == origin)
    }

    /// Both addresses of an open move: `new` is primary, `old` keeps answering for old passkeys,
    /// whose RP ID is `old_rp_id` (the old host, or the parent the passkey domain pinned).
    pub(crate) fn moving(old: &str, old_rp_id: &str, new: &str) -> Result<Self> {
        let (old_url, old_origin, _) = parse_origin(old)?;
        let (new_url, new_origin, new_host) = parse_origin(new)?;
        if old_origin == new_origin {
            return Err(Error::Invalid);
        }
        Ok(Self {
            primary: new_origin.into(),
            rp_id: new_host.as_str().into(),
            verifier: Arc::new(verifier(&new_host, &new_url, None)?),
            previous: Some(Previous {
                origin: old_origin.into(),
                rp_id: old_rp_id.into(),
                verifier: Arc::new(verifier(old_rp_id, &old_url, Some(&new_url))?),
            }),
            fallback: None,
            former: None,
        })
    }

    /// One address offering `rp_id` and, before the first passkey, `fallback` (the host) for
    /// a browser that refuses `rp_id`.
    pub(crate) fn offering(rp_id: &str, fallback: Option<&str>, origin: &str) -> Result<Self> {
        let mut addresses = Self::single(rp_id, origin)?;
        if let Some(host) = fallback {
            let (url, _, _) = parse_origin(origin)?;
            addresses.fallback = Some((host.into(), Arc::new(verifier(host, &url, None)?)));
        }
        Ok(addresses)
    }

    /// Whether a new passkey for `rp_id` belongs to the current address: it is the primary RP
    /// ID or its fallback.
    pub(crate) fn offers(&self, rp_id: &str) -> bool {
        *self.rp_id == *rp_id
            || self
                .fallback
                .as_ref()
                .is_some_and(|(fallback, _)| **fallback == *rp_id)
    }

    /// The addresses after the first passkey, made for `rp_id`, committed: that RP ID alone.
    /// `None` when nothing changes (no fallback is offered, or `rp_id` is neither offer).
    pub(crate) fn settled(&self, rp_id: &str) -> Option<Self> {
        let (fallback_id, fallback) = self.fallback.as_ref()?;
        let (rp_id, verifier) = if **fallback_id == *rp_id {
            (fallback_id.clone(), fallback.clone())
        } else if *self.rp_id == *rp_id {
            (self.rp_id.clone(), self.verifier.clone())
        } else {
            return None;
        };
        // `fallback` is only offered with no move open, so there is no `previous` to carry.
        Some(Self {
            primary: self.primary.clone(),
            rp_id,
            verifier,
            fallback: None,
            previous: None,
            former: self.former.clone(),
        })
    }

    /// True when `origin` (an `Origin` header value) is the primary origin.
    pub(crate) fn is_primary(&self, origin: Option<&str>) -> bool {
        origin == Some(&*self.primary)
    }

    /// True when `origin` is the previous origin of an open move.
    pub(crate) fn is_previous(&self, origin: Option<&str>) -> bool {
        self.previous
            .as_ref()
            .is_some_and(|previous| origin == Some(&*previous.origin))
    }
}

/// Unit tests: which origins each address set accepts, and what a move changes.
#[cfg(test)]
mod tests {
    use super::*;

    /// With no move, only the configured origin is accepted.
    #[test]
    fn single_address_accepts_only_its_origin() {
        let addresses = Addresses::single("old.example.test", "https://old.example.test").unwrap();
        assert!(addresses.is_primary(Some("https://old.example.test")));
        assert!(!addresses.is_primary(Some("https://new.example.test")));
        assert!(!addresses.is_previous(Some("https://old.example.test")));
    }

    /// During a move the new origin is primary and the old one is kept only for its few uses.
    #[test]
    fn a_move_makes_the_new_origin_primary_and_keeps_the_old_one_aside() {
        let addresses = Addresses::moving(
            "https://old.example.test",
            "old.example.test",
            "https://new.example.test",
        )
        .unwrap();
        assert_eq!(&*addresses.primary, "https://new.example.test");
        assert_eq!(&*addresses.rp_id, "new.example.test");
        assert!(addresses.is_previous(Some("https://old.example.test")));
        assert!(!addresses.is_primary(Some("https://old.example.test")));
        let previous = addresses.previous.as_ref().unwrap();
        assert_eq!(&*previous.rp_id, "old.example.test");
        // The old verifier accepts the old origin and, for Related Origin Requests, the new one.
        let allowed: Vec<String> = previous
            .verifier
            .get_allowed_origins()
            .iter()
            .map(|url| url.origin().ascii_serialization())
            .collect();
        assert_eq!(
            allowed,
            ["https://old.example.test", "https://new.example.test"]
        );
    }

    /// Only a call to the address the server left gets a moved-to notice; the new one gets none.
    #[test]
    fn api_clients_are_told_only_about_the_address_the_server_left() {
        let moving = Addresses::moving(
            "https://old.example.test",
            "old.example.test",
            "https://new.example.test",
        )
        .unwrap();
        assert_eq!(
            moving.moved_from("https://old.example.test"),
            Some("https://old.example.test")
        );
        assert_eq!(moving.moved_from("https://new.example.test"), None);
        let ended = Addresses::single("new.example.test", "https://new.example.test")
            .unwrap()
            .after_move_from("https://old.example.test");
        assert_eq!(
            ended.moved_from("https://old.example.test"),
            Some("https://old.example.test")
        );
        assert_eq!(ended.moved_from("https://other.example.test"), None);
        let never = Addresses::single("old.example.test", "https://old.example.test").unwrap();
        assert_eq!(never.moved_from("https://old.example.test"), None);
    }

    /// A move to a malformed address, or to the same address, is refused.
    #[test]
    fn malformed_or_identical_addresses_are_refused() {
        assert!(
            Addresses::moving(
                "https://a.example.test",
                "a.example.test",
                "https://a.example.test"
            )
            .is_err()
        );
        assert!(
            Addresses::moving(
                "https://a.example.test",
                "a.example.test",
                "http://b.example.test"
            )
            .is_err()
        );
        assert!(
            Addresses::moving(
                "https://a.example.test",
                "a.example.test",
                "https://b.example.test/x"
            )
            .is_err()
        );
        assert!(
            Addresses::moving(
                "https://a.example.test",
                "a.example.test",
                "https://u@b.example.test"
            )
            .is_err()
        );
    }
}
