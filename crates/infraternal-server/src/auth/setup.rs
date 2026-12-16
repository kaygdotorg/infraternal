//! One-time owner setup token and initial enrollment [24,26,53].
//!
//! # The token is spent only when setup finishes (D26, as amended by kayg on 2026-12-12)
//!
//! kayg: "it should not be able to use up a token and then also not finish the onboarding."
//! Setup finishes when the owner's account **and** the deployment's roster genesis both exist, so
//! the token is spent by the genesis finish, in the one transaction that makes the account the
//! owner (`roster_genesis.rs`). Until then:
//!
//! 1. `infraternal server setup-token` issues a token that lives [`SETUP_TOKEN_LIFE`] (30 minutes).
//! 2. The setup registration makes a **pending** account: a plain account (not owner, not admin)
//!    and one `setup_pending` row binding it to the token's hash. The token stays. The account's
//!    enrollment session is stamped with [`SETUP_ADDRESS`], which is not the primary address, so
//!    every query that authenticates a session refuses it (`primary_address!`). Only the setup
//!    ceremony's own routes (`roster-genesis-start`/`-finish`, `roster-signer-save`, and the
//!    reads `roster` and `wraps`) accept it, through [`Auth::setup_caller`], and only while the
//!    token is live.
//! 3. A second setup registration with the live token replaces the pending account. A new token,
//!    an expired token or a server start removes it ([`purge_setup_pending`]).
//! 4. The pending account cannot sign in or prove anything with its passkey
//!    ([`Error::SetupUnfinished`]).
//!
//! So an unfinished setup leaves no owner and an unspent token, and an expired token leaves
//! nothing: the operator runs the setup command again and starts over.
use super::{Auth, Authority, Error, Result, Uuid, Value, hash, random};

/// Stand-in digest compared when no setup token is stored, so a missing
/// token costs the same constant-time comparison as a wrong one.
const DUMMY_HASH: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// How long a setup token lives, in seconds: 30 minutes (D26 as amended by kayg on 2026-12-12:
/// "the tokens should have like a 15 minute or ... thirty minutes expiry time"). Long enough to
/// make a passkey, save the recovery key and let the genesis retry; short enough that a token
/// left in a terminal's scrollback is soon worth nothing.
pub(crate) const SETUP_TOKEN_LIFE: i64 = 30 * 60;

/// The `sessions.address` stamp of a pending setup account's enrollment session. It is not an
/// origin (no scheme), so no move ever matches it, and not NULL, so `primary_address!` refuses the
/// session everywhere. The genesis finish sets it back to NULL with the owner promotion.
pub(super) const SETUP_ADDRESS: &str = "setup:pending";

/// A caller of the setup ceremony's routes (`roster-genesis-*`, `roster-signer-save`, `roster`,
/// `wraps`): either a signed-in account, or the pending setup account while its token is live.
// Without `remote` only the roster page asks, and it reads no field.
#[cfg_attr(not(feature = "remote"), allow(dead_code))]
pub(super) struct SetupCaller {
    /// The caller's account ID.
    pub user_id: String,
    /// Whether the caller may start or finish a genesis: an owner or admin, or the pending setup
    /// account.
    pub may_sign_genesis: bool,
    /// Whether the caller is the pending setup account (its session is stamped [`SETUP_ADDRESS`]).
    pub pending: bool,
}

/// Remove pending setup accounts whose token is gone or expired at `now`, or every pending
/// account with `all`. Deletes the account with all it could have made: its sessions, passkeys
/// and wraps (a pending account reaches nothing else).
///
/// Each removed account goes into `ends`, which the caller commits with
/// [`Auth::commit_session_ends`] (#1042). A pending account's session is stamped
/// [`SETUP_ADDRESS`] and so never backs a live socket, but the rule that every session delete
/// publishes has no exceptions to reason about.
pub(super) async fn purge_setup_pending(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    ends: &mut super::SessionEnds,
    now: i64,
    all: bool,
) -> Result<()> {
    let stale: Vec<String> = sqlx::query_scalar(
        "SELECT user_id FROM setup_pending WHERE ? OR NOT EXISTS(
             SELECT 1 FROM setup WHERE setup.token_hash=setup_pending.token_hash
                AND setup.expires>MAX(?,unixepoch()))",
    )
    .bind(all)
    .bind(now)
    .fetch_all(&mut **tx)
    .await?;
    for user in &stale {
        for sql in [
            "DELETE FROM setup_pending WHERE user_id=?",
            "DELETE FROM sessions WHERE user_id=?",
            "DELETE FROM wraps WHERE user_id=?",
            "DELETE FROM passkeys WHERE user_id=?",
            "DELETE FROM recovery WHERE user_id=?",
            // Never the owner: a pending account is never promoted without leaving this table.
            "DELETE FROM users WHERE id=? AND owner=0",
        ] {
            sqlx::query(sql).bind(user).execute(&mut **tx).await?;
        }
        ends.account(user.as_str());
    }
    if !stale.is_empty() {
        // The pending account's passkey pinned the passkey domain (`passkey_domain::pin_first`).
        // With no passkey left nothing holds it, so the next registration pins afresh, for the
        // address the server then answers on (JSETUP review P3-2).
        sqlx::query(
            "UPDATE server_settings SET passkey_rp_id=NULL WHERE id=1
               AND NOT EXISTS(SELECT 1 FROM passkeys)",
        )
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Report whether the first owner still needs to enroll, independently of token issuance.
    pub(crate) async fn setup_required(&self) -> Result<bool> {
        Ok(
            sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM users WHERE owner=1)")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    /// Forget any unspent setup token, and the pending setup account it made, before the server
    /// starts accepting requests. A restart drops the genesis start in memory too, so the setup
    /// starts over with a new token.
    pub(crate) async fn reset_setup_on_start(&self) -> Result<()> {
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        sqlx::query("DELETE FROM setup WHERE singleton=1")
            .execute(&mut *tx)
            .await?;
        let mut ends = super::SessionEnds::new();
        purge_setup_pending(&mut tx, &mut ends, 0, true).await?;
        self.commit_session_ends(tx, ends).await
    }

    /// Issue a new local setup token, living [`SETUP_TOKEN_LIFE`], while no owner exists.
    /// One writer transaction replaces the previous hash and removes the pending setup account
    /// of the token it replaced, so it serializes with registration and the genesis finish.
    pub async fn issue_setup_token(&self, now: i64) -> Result<zeroize::Zeroizing<String>> {
        let token = zeroize::Zeroizing::new(random());
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        let inserted = sqlx::query("INSERT INTO setup(singleton,token_hash,expires) SELECT 1,?,? WHERE NOT EXISTS (SELECT 1 FROM users WHERE owner=1) ON CONFLICT(singleton) DO UPDATE SET token_hash=excluded.token_hash, expires=excluded.expires")
            .bind(hash(&token)).bind(now + SETUP_TOKEN_LIFE).execute(&mut *tx).await?.rows_affected();
        if inserted == 0 {
            return Err(Error::SetupClosed);
        }
        let mut ends = super::SessionEnds::new();
        purge_setup_pending(&mut tx, &mut ends, now, false).await?;
        self.commit_session_ends(tx, ends).await?;
        Ok(token)
    }

    /// The caller of a setup ceremony route: a signed-in account (any role), or else the pending
    /// setup account whose session `token` is stamped [`SETUP_ADDRESS`], while its setup token is
    /// live at `now`. Refused with [`Error::Denied`] otherwise.
    pub(super) async fn setup_caller(&self, token: &str, now: i64) -> Result<SetupCaller> {
        match self.session(token, now).await {
            Ok(session) => {
                return Ok(SetupCaller {
                    user_id: session.user_id,
                    may_sign_genesis: session.people_admin,
                    pending: false,
                });
            }
            Err(Error::Denied) => {}
            Err(error) => return Err(error),
        }
        let user_id: String = sqlx::query_scalar(SQL_SETUP_SESSION)
            .bind(hash(token))
            .bind(SETUP_ADDRESS)
            .bind(now)
            .bind(now)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(Error::Denied)?;
        Ok(SetupCaller {
            user_id,
            may_sign_genesis: true,
            pending: true,
        })
    }

    /// The cookie state of a pending setup account's enrollment session (the registration's
    /// answer sets its cookie): `None` unless `token` is that live, stamped session.
    pub(super) async fn setup_cookie_state(
        &self,
        token: &str,
        now: i64,
    ) -> Result<Option<super::sessions::CookieState>> {
        let row: Option<(i64, i64)> = sqlx::query_as(
            "SELECT login_sequence,expires FROM sessions WHERE token_hash=? AND address=?
               AND unlocked=1 AND expires>?",
        )
        .bind(hash(token))
        .bind(SETUP_ADDRESS)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(
            row.map(|(login_sequence, expires)| super::sessions::CookieState {
                login_sequence,
                expires,
                unlocked: true,
            }),
        )
    }

    /// How many seconds the setup token has left (0 when there is none or it has run out). The
    /// registration's answer carries it, so the owner page stops its genesis retries and its
    /// "Finish setup" offer when the token can no longer finish the setup (D26 amended 2026-12-12).
    pub(super) async fn setup_token_left(&self, now: i64) -> Result<i64> {
        let expires: Option<i64> =
            sqlx::query_scalar("SELECT expires FROM setup WHERE singleton=1")
                .fetch_optional(&self.pool)
                .await?;
        Ok(expires.map_or(0, |expires| expires.saturating_sub(now).max(0)))
    }

    /// Preserve the original setup request by treating its name as both account labels.
    pub async fn setup_start(&self, token: &str, name: &str, now: i64) -> Result<Value> {
        self.setup_start_with_identity(token, name, Some(name), now)
            .await
    }

    /// Check the setup token without consuming or changing enrollment state.
    pub async fn setup_check(&self, token: &str, now: i64) -> Result<()> {
        if !self.setup_required().await? {
            return Err(Error::SetupClosed);
        }

        let stored = sqlx::query_as::<_, (String, i64)>(
            "SELECT token_hash,expires FROM setup WHERE singleton=1",
        )
        .fetch_optional(&self.pool)
        .await?;
        // Stored and candidate SHA-256 hashes are fixed-size base64url strings.
        // Compare a dummy digest when setup is absent so failure still takes the
        // same constant-time comparison path as a wrong or expired token.
        let stored_hash = stored
            .as_ref()
            .map_or(DUMMY_HASH, |(hash, _)| hash.as_str());
        let matches = openssl::memcmp::eq(hash(token).as_bytes(), stored_hash.as_bytes());
        if matches && stored.is_some_and(|(_, expires)| expires > now) {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }

    /// Start owner enrollment with separate public and display labels.
    pub async fn setup_start_with_identity(
        &self,
        token: &str,
        username: &str,
        display_name: Option<&str>,
        now: i64,
    ) -> Result<Value> {
        if sqlx::query("SELECT singleton FROM setup WHERE token_hash=? AND expires>?")
            .bind(hash(token))
            .bind(now)
            .fetch_optional(&self.pool)
            .await?
            .is_none()
        {
            return Err(Error::Denied);
        }
        if !valid_new_username(username) {
            return Err(Error::Invalid);
        }
        let display_name = display_name
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(username);
        if display_name.chars().count() > 64 {
            return Err(Error::Invalid);
        }
        // A pending setup account is replaced by this registration when it finishes, so its name
        // is free to take again (a retried setup keeps its name).
        let username_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE username=?
                AND id NOT IN (SELECT user_id FROM setup_pending))",
        )
        .bind(username)
        .fetch_one(&self.pool)
        .await?;
        if username_exists {
            return Err(Error::Conflict);
        }
        self.registration(
            Uuid::new_v4().to_string(),
            username,
            display_name,
            Authority::Setup(hash(token)),
            true,
            now,
        )
        .await
    }
}

/// Test-only ways through a setup without a roster genesis.
#[cfg(test)]
impl Auth {
    /// Finish the pending setup account `user` as the genesis finish would, without a genesis
    /// or a signer wrap: tests of everything after setup start from an owner. Never compiled into
    /// a server.
    pub(crate) async fn finish_setup_for_test(&self, user: &str, now: i64) -> Result<()> {
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        promote_setup_tx(&mut tx, user, now).await?;
        tx.commit().await?;
        self.setup_consumed.send_replace(());
        Ok(())
    }
}

/// The pending setup account behind a stamped session, while its token is live. Binds: session
/// token hash, [`SETUP_ADDRESS`], now (session expiry), now (token expiry).
const SQL_SETUP_SESSION: &str = "SELECT sessions.user_id FROM sessions
    JOIN setup_pending ON setup_pending.user_id=sessions.user_id
    JOIN setup ON setup.token_hash=setup_pending.token_hash
    WHERE sessions.token_hash=? AND sessions.address=? AND sessions.unlocked=1
      AND sessions.expires>? AND setup.expires>MAX(?,unixepoch())";

#[cfg(feature = "remote")]
/// Inside a writer transaction, require that `token_hash` is still the live, stamped session of
/// the pending setup account `user` and that its setup token is live at `now`: a replacement
/// registration, a new token or the token's expiry that committed first refuses the write.
pub(super) async fn require_live_setup_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    token_hash: &str,
    user: &str,
    now: i64,
) -> Result<()> {
    let found: Option<String> = sqlx::query_scalar(SQL_SETUP_SESSION)
        .bind(token_hash)
        .bind(SETUP_ADDRESS)
        .bind(now)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await?;
    if found.as_deref() == Some(user) {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}

#[cfg(feature = "remote")]
/// Check, inside the genesis finish's writer transaction, that `user` is still the pending setup
/// account and its token is live at `now`, then finish the setup: spend the token, make the
/// account the owner with the owner's defaults, and let its sessions authenticate. The caller
/// commits this together with the genesis rows; any refusal or error leaves the token unspent and
/// nobody owner. `admin_key` is the base64url composite public key of the genesis's one admin
/// record. Refused with [`Error::Denied`] when the account holds no roster signer wrap of that
/// key, and with [`Error::SetupUnfinished`] when the token is gone or expired, or another
/// registration replaced the account.
pub(super) async fn finish_setup_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user: &str,
    admin_key: &str,
    now: i64,
) -> Result<()> {
    // The genesis must have been signed with the seed whose wrap the server holds: a seed whose
    // wrap never saved would leave the owner unable to sign again (#801 JSIGNER r4 P2-1; a second
    // guard beside the page's own), and every wrap of the account carries the same signer key
    // (JSIGNER r6 review P3-E), so the genesis admin key must be that one. The save stores the
    // key in canonical base64url, so the text compare is exact.
    let wrapped: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM wraps WHERE user_id=? AND kind=?
             AND json_extract(blob,'$.signer_public')=?)",
    )
    .bind(user)
    .bind(super::roster_genesis::SIGNER_KIND)
    .bind(admin_key)
    .fetch_one(&mut **tx)
    .await?;
    if !wrapped {
        return Err(Error::Denied);
    }
    promote_setup_tx(tx, user, now).await
}

#[cfg(any(feature = "remote", test))]
/// The part of [`finish_setup_tx`] after its signer wrap check: spend the token, promote the
/// pending account to owner with the owner's defaults, and let its sessions authenticate.
async fn promote_setup_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user: &str,
    now: i64,
) -> Result<()> {
    let spent = sqlx::query(
        "DELETE FROM setup WHERE singleton=1 AND expires>MAX(?,unixepoch()) AND token_hash=(
             SELECT token_hash FROM setup_pending WHERE user_id=?)",
    )
    .bind(now)
    .bind(user)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if spent != 1 {
        return Err(Error::SetupUnfinished);
    }
    sqlx::query("DELETE FROM setup_pending WHERE user_id=?")
        .bind(user)
        .execute(&mut **tx)
        .await?;
    let promoted =
        sqlx::query("UPDATE users SET owner=1 WHERE id=? AND owner=0 AND removed_at IS NULL")
            .bind(user)
            .execute(&mut **tx)
            .await?
            .rows_affected();
    if promoted != 1 {
        return Err(Error::SetupUnfinished);
    }
    // The `ca_administrator_on_initial_owner` trigger runs only when an owner row is inserted;
    // this owner is promoted, so it gets the same first CA administrator row here.
    sqlx::query("INSERT INTO ca_administrators(user_id,generation,active) VALUES (?,1,1)")
        .bind(user)
        .execute(&mut **tx)
        .await?;
    crate::login_access::add_owner_defaults(tx, user).await?;
    sqlx::query("UPDATE sessions SET address=NULL WHERE user_id=? AND address=?")
        .bind(user)
        .bind(SETUP_ADDRESS)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Accepts usernames of 2 to 32 bytes made only of lowercase ASCII letters,
/// digits, `_` and `-`. Anything else, including uppercase, is rejected so one
/// name cannot be spelled two ways.
pub(super) fn valid_username(username: &str) -> bool {
    (2..=32).contains(&username.len())
        && username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

/// Refuse service and shared account names at enrollment (D235).
/// Existing accounts keep their names when they add or recover a passkey.
pub(super) fn valid_new_username(username: &str) -> bool {
    valid_username(username)
        && !username.starts_with('_')
        && !matches!(
            username,
            "root"
                | "admin"
                | "daemon"
                | "system"
                | "nobody"
                | "nogroup"
                | "sshd"
                | "bin"
                | "sys"
                | "sync"
                | "mail"
                | "operator"
                | "www-data"
                | "messagebus"
                | "deploy"
                | "ci"
        )
}

/// Verify that legacy names still pass credential enrollment's syntax check.
#[cfg(test)]
#[test]
fn signup_rejects_reserved_names() {
    for name in [
        "root", "admin", "daemon", "nobody", "sshd", "system", "_www", "deploy", "ci",
    ] {
        assert!(valid_username(name));
        assert!(!valid_new_username(name));
    }
    assert!(valid_new_username("asha-42"));
    assert!(!valid_new_username("Asha"));
}
