//! Check extension tickets and keep admitted browser mesh relays tied to a live profile.

use super::{
    Auth, HttpResult, TerminalTicket, WebSession, crypto, now, proof_headers, session_expiry,
    verify_enrollment_proof,
};
use axum::http::{HeaderMap, StatusCode};
use infraternal_sig::BROWSER_EXTENSION_CONTEXT;
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;
use uuid::Uuid;

/// The domain of the relay scope derived from a profile id. Distinct from the cookie session's
/// domain in `crate::browser_mesh`, so no profile scope can equal a cookie scope.
const PROFILE_SCOPE_DOMAIN: &[u8] = b"infraternal.browser.extension-profile.v1";

/// The relay scope of the terminals one browser profile opens: the first 16 bytes of
/// `SHA-256(domain ":" id)`, the construction `crate::browser_mesh` uses for its cookie scopes,
/// under the profile's own domain. The lease carries it and the relay looks the profile up by it.
pub(crate) fn extension_profile_scope(id: &str) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(PROFILE_SCOPE_DOMAIN);
    hasher.update(b":");
    hasher.update(id.as_bytes());
    let mut scope = [0_u8; 16];
    scope.copy_from_slice(&hasher.finalize()[..16]);
    scope
}

/// What an extension terminal request may do once its ticket and proof verified.
#[derive(Clone, Copy)]
pub(crate) enum TerminalUse {
    /// Read the key of `host` to pin it. Does not spend the ticket.
    Pin {
        /// The host the request names.
        host: Uuid,
    },
    /// Lease a link to `host`, for a new shell or to reattach `attach`. Spends the ticket.
    Lease {
        /// The host the request names.
        host: Uuid,
        /// The terminal session the request names, if any.
        attach: Option<Uuid>,
    },
}

impl TerminalUse {
    /// The action word signed into the proof's transcript.
    fn action(self) -> &'static str {
        match self {
            Self::Pin { .. } => "pin",
            Self::Lease { .. } => "lease",
        }
    }

    /// Whether the request names exactly what the ticket was minted for. A pin names only the
    /// host; a lease names the host and the same terminal session (or none, for a new shell).
    fn matches(self, ticket: &TerminalTicket) -> bool {
        match self {
            Self::Pin { host } => host == ticket.host,
            Self::Lease { host, attach } => host == ticket.host && attach == ticket.attach,
        }
    }
}

/// A verified extension terminal request: who asks, under which web session and profile.
pub(crate) struct ExtensionTerminal {
    /// The account.
    pub(crate) user: String,
    /// The hash of the web session that approved the profile and minted the ticket. The
    /// terminal checks and the terminal's record use it as a cookie lease uses its cookie's.
    pub(crate) session_hash: String,
    /// The profile id, from which the lease's relay scope is derived.
    pub(crate) profile: String,
}

/// A live profile the relay admitted a stream for, with what the stream must watch.
pub(crate) struct ExtensionRelay {
    /// The account.
    pub(crate) user: String,
    /// The hash of the web session that approved the profile.
    session_hash: String,
    /// Closes when the profile is removed (disconnect, sign-out of its session, restart).
    pub(crate) ended: watch::Receiver<()>,
}

/// Whether `headers` carry an extension ticket and proof of the right shape: the
/// `Infraternal-Extension` ticket and a fixed-size composite proof. Routes that take the
/// ticket check this before they read or parse a body, so a request without them costs
/// nothing; [`Auth::extension_terminal`] still verifies both in full.
///
/// Its only callers are the browser mesh routes, so it has the gate of its re-export in
/// `extension_profiles`: a no-mesh test build compiles this module but has no caller.
#[cfg(all(feature = "mesh", any(test, feature = "remote")))]
pub(crate) fn extension_proof_headers_well_formed(headers: &HeaderMap) -> bool {
    proof_headers(headers).is_ok()
}

impl Auth {
    /// Verify an extension terminal request and, for a lease, spend its ticket.
    ///
    /// `headers` carry `authorization: Infraternal-Extension <ticket>` and `x-infraternal-proof`,
    /// the profile key's D434 composite signature over the JSON transcript
    /// `[BROWSER_EXTENSION_CONTEXT, origin, action, ticket, body]` (as `redeem` checks it), with
    /// `body` the exact request bytes. The ticket must be unexpired, its profile still linked, and
    /// the request must name what the ticket was minted for (`wants`). The approving web session
    /// must still be live and unlocked. A lease removes the ticket under the same lock that
    /// disconnect and sign-out take, so of two concurrent uses only one spends it.
    ///
    /// # Errors
    /// `401` for a missing, unknown, expired, spent or revoked ticket, a bad proof, or an ended
    /// web session; `403` for a request naming another host or session; `400` for a body that is
    /// not UTF-8; `503` when the clock or the session store cannot be read.
    pub(crate) async fn extension_terminal(
        &self,
        headers: &HeaderMap,
        wants: TerminalUse,
        body: &[u8],
    ) -> HttpResult<ExtensionTerminal> {
        let (ticket, proof) = proof_headers(headers)?;
        let time = now(self)?;
        let ticket_hash = crypto::hash(ticket);
        let (session, profile, key, matches) = {
            let grants = self.extension_profiles.grants();
            let minted = grants
                .terminals
                .get(&ticket_hash)
                .filter(|minted| minted.expires > time)
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let key = grants
                .profiles
                .get(&minted.profile)
                .filter(|profile| profile.session == minted.session && profile.expires > time)
                .map(|profile| profile.key)
                .ok_or(StatusCode::UNAUTHORIZED)?;
            (
                minted.session.clone(),
                minted.profile.clone(),
                key,
                wants.matches(minted),
            )
        };
        let body = std::str::from_utf8(body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let transcript = serde_json::to_vec(&[
            BROWSER_EXTENSION_CONTEXT,
            &*self.origin(),
            wants.action(),
            ticket,
            body,
        ])
        .map_err(|_| StatusCode::BAD_REQUEST)?;
        verify_enrollment_proof(&key, &transcript, &proof)?;
        if !matches {
            return Err(StatusCode::FORBIDDEN);
        }
        let expires = session_expiry(self, &session, now(self)?).await?;
        let time = now(self)?;
        let mut grants = self.extension_profiles.grants();
        // Recheck under the lock that disconnect and sign-out take: a profile removed or a
        // ticket spent since the reads above refuses here.
        let unspent = grants
            .terminals
            .get(&ticket_hash)
            .is_some_and(|minted| minted.expires > time);
        if !unspent || expires <= time {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let linked = grants
            .profiles
            .get_mut(&profile)
            .filter(|linked| linked.session == session && linked.key == key)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        // A profile in use stays linked as long as its session, as `status` keeps it.
        linked.expires = expires;
        if matches!(wants, TerminalUse::Lease { .. }) {
            grants.terminals.remove(&ticket_hash);
        }
        Ok(ExtensionTerminal {
            user: session.user,
            session_hash: session.hash,
            profile,
        })
    }

    /// Find the live profile whose terminals carry relay scope `scope`, and subscribe to its
    /// removal under the lock that removes it, so a disconnect or sign-out that lands after
    /// this call still ends the stream. `None` for any scope that is not a live profile's.
    pub(crate) fn extension_relay(&self, scope: [u8; 16]) -> Option<ExtensionRelay> {
        let time = now(self).ok()?;
        let grants = self.extension_profiles.grants();
        grants
            .profiles
            .values()
            .find(|profile| profile.scope == scope && profile.expires > time)
            .map(|profile| ExtensionRelay {
                user: profile.session.user.clone(),
                session_hash: profile.session.hash.clone(),
                ended: profile.ended.subscribe(),
            })
    }

    /// Whether a relay admitted by [`Self::extension_relay`] may go on: its profile is still
    /// linked, its approving web session still live and unlocked, and the account may open the
    /// app (D478 M2). Call it after subscribing to the account's revocation events, and again
    /// on each event.
    pub(crate) async fn extension_relay_live(&self, relay: &ExtensionRelay) -> bool {
        if relay.ended.has_changed().is_err() {
            return false;
        }
        let Ok(time) = now(self) else {
            return false;
        };
        let session = WebSession {
            user: relay.user.clone(),
            hash: relay.session_hash.clone(),
        };
        session_expiry(self, &session, time).await.is_ok()
            && self.may_open_app(&relay.user).await
            && relay.ended.has_changed().is_ok()
    }
}
