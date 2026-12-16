//! "Move to a new address" (D478 as amended by M1-M5, #784).
//!
//! The owner moves the server from one HTTPS origin to another without a clean break:
//!
//! 1. **Start** (owner tap `server.move.start`): one transaction records the move, marks every
//!    existing passkey with the old RP ID and every live browser session with the old origin.
//!    After the commit the new origin becomes primary and the old one stays as "previous"
//!    ([`super::addresses`]). Machines are told the new address over leg B.
//! 2. **Window.** The old origin serves `/.well-known/webauthn` naming the new origin, so old
//!    passkeys sign in there (Related Origin Requests), and the handoff: a browser with a live
//!    old session asks for a one-use code ([`Auth::move_handoff_start`]) and redeems it on the
//!    new origin ([`Auth::move_handoff_redeem`]), which swaps its old session for a new one.
//!    No key material crosses: the browser never keeps the account key between sign-ins.
//! 3. **End** (owner tap `server.move.end`), allowed at any time (M1): keep the new address,
//!    which deletes old passkeys and old sessions, or move back, which deletes the new ones.
//!
//! Invariants:
//! - At most one open move (`server_moves_one_open`).
//! - `passkeys.rp_id` and `sessions.address` are NULL for the current address only.
//! - `server_settings.passkey_rp_id` (the pin, `passkey_domain`) is the RP ID of the current
//!   address's passkeys: the start sets it to the new host in its transaction, "move back"
//!   restores the old RP ID, which the move records (`previous_rp_id`) because it may be a
//!   parent of the old host. Startup reads the move before it settles the passkey domain.
//! - Addresses in memory change only after the commit that decided them.
//! - Handoff codes are single use, live 120 s, are stored only as hashes and are bounded.
use super::{
    Auth, Error, Result, SessionEnds, TapAction, addresses::Addresses, hash, insert_session,
    random, require_tap_tx,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

/// How long a handoff code stays usable. The old page navigates at once, so two minutes is
/// ample and keeps a leaked fragment short-lived.
pub(crate) const HANDOFF_SECONDS: i64 = 120;
/// Most open handoff codes. Each needs a live old session, so this only bounds memory.
const HANDOFF_LIMIT: usize = 1024;

/// Which address the owner keeps when the move ends.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Keep {
    /// Finish the move: the new address stays, the old one stops working for sign-in.
    New,
    /// Move back: the old address is primary again, as before the start.
    Old,
}

impl Keep {
    /// The word used in the tap digest and the audit record.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Old => "old",
        }
    }
}

/// One open handoff: the old session it will replace.
struct Handoff {
    session_hash: String,
    expires: i64,
}

/// Open handoff codes, keyed by the hash of the code.
#[derive(Default)]
pub(crate) struct Handoffs(HashMap<String, Handoff>);

/// The newest move, as stored.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct MoveRecord {
    pub(crate) id: String,
    pub(crate) previous_origin: String,
    pub(crate) new_origin: String,
    pub(crate) state: String,
    pub(crate) started_at: i64,
    pub(crate) ended_at: Option<i64>,
    /// The RP ID of the passkeys the move left (the old host, or the parent the passkey domain
    /// pinned). Internal: the move's public record is unchanged.
    #[serde(skip)]
    pub(crate) previous_rp_id: String,
}

/// The RP ID of the passkeys a move left: as recorded, or the old host for a move recorded
/// before the passkey domain could be a parent (`previous_rp_id` NULL).
fn previous_rp_id(stored: Option<String>, previous_origin: &str) -> Result<String> {
    match stored {
        Some(rp_id) => Ok(rp_id),
        None => Ok(super::addresses::parse_origin(previous_origin)?.2),
    }
}

/// Read the newest move, if the server ever moved.
pub(crate) async fn latest(pool: &SqlitePool) -> Result<Option<MoveRecord>> {
    let row = sqlx::query(
        "SELECT id,previous_origin,new_origin,state,started_at,ended_at,previous_rp_id FROM server_moves
         ORDER BY started_at DESC, rowid DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let previous_origin: String = row.get("previous_origin");
    Ok(Some(MoveRecord {
        id: row.get("id"),
        previous_rp_id: previous_rp_id(row.get("previous_rp_id"), &previous_origin)?,
        previous_origin,
        new_origin: row.get("new_origin"),
        state: row.get("state"),
        started_at: row.get("started_at"),
        ended_at: row.get("ended_at"),
    }))
}

/// The server's first origin: the old address of its first move, or `configured` if it never
/// moved. The leg-B certificate name and the default mesh DNS suffix stay on it for ever, so
/// enrolled machines and mesh names are not disturbed by a move (hosted-instances §6.3).
pub(crate) async fn home_origin(pool: &SqlitePool, configured: &str) -> Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT previous_origin FROM server_moves ORDER BY started_at ASC, rowid ASC LIMIT 1",
    )
    .fetch_optional(pool)
    .await?
    .unwrap_or_else(|| configured.to_owned()))
}

/// Where a start answers, decided by the newest move before any verifier is built: the
/// passkey domain must be settled for the address the server will really answer on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StartupPlan {
    /// One address. `configured` says whether it is the configured origin (whose
    /// `--passkey-domain` and fixed RP ID then apply); `former` is the address a finished move
    /// left.
    Single {
        origin: String,
        configured: bool,
        former: Option<String>,
    },
    /// An open move: answer on both.
    Moving {
        previous_origin: String,
        previous_rp_id: String,
        new_origin: String,
    },
}

/// Decide where to answer from the configured origin and the newest move.
///
/// The move wins only when the configured origin is one of its two origins, so the owner can
/// update the service's `--public-origin` at leisure. A third address in the configuration is
/// a deliberate manual change: it wins, with a warning.
pub(crate) async fn startup_plan(pool: &SqlitePool, configured: &str) -> Result<StartupPlan> {
    let (_, configured, _) = super::addresses::parse_origin(configured)?;
    let single = |origin: &str, former: Option<String>| StartupPlan::Single {
        configured: origin == configured,
        origin: origin.to_owned(),
        former,
    };
    let Some(record) = latest(pool).await? else {
        return Ok(single(&configured, None));
    };
    if configured != record.previous_origin && configured != record.new_origin {
        tracing::warn!(
            "the configured public origin is neither address of the last move; using the configured one"
        );
        return Ok(single(&configured, None));
    }
    Ok(match record.state.as_str() {
        "open" => StartupPlan::Moving {
            previous_origin: record.previous_origin,
            previous_rp_id: record.previous_rp_id,
            new_origin: record.new_origin,
        },
        "ended" => single(&record.new_origin, Some(record.previous_origin)),
        _ => single(&record.previous_origin, None),
    })
}

/// The addresses at startup for a fixed RP ID (`Auth::new`): the configured RP ID on the
/// configured origin, the host on another one the move decided.
pub(crate) async fn startup_addresses(
    pool: &SqlitePool,
    rp_id: &str,
    configured: &str,
) -> Result<Addresses> {
    match startup_plan(pool, configured).await? {
        StartupPlan::Moving {
            previous_origin,
            previous_rp_id,
            new_origin,
        } => Addresses::moving(&previous_origin, &previous_rp_id, &new_origin),
        StartupPlan::Single {
            origin,
            configured,
            former,
        } => {
            let host = super::addresses::parse_origin(&origin)?.2;
            let addresses = Addresses::single(if configured { rp_id } else { &host }, &origin)?;
            Ok(match former {
                Some(former) => addresses.after_move_from(&former),
                None => addresses,
            })
        }
    }
}

/// Undo an open move at startup (`INFRATERNAL_SERVER_MOVE_BACK=1`), for when the new address is broken and
/// the owner cannot reach it to move back with a tap. Only whoever runs the service can ask
/// for it, and it is recorded in the audit log.
///
/// This builds the uncommitted transaction and the session ends it records, or returns `None`
/// when no move is open. The caller commits both with [`Auth::commit_move`], so the new address's
/// sessions are published like every other session end (#1042), even though no socket is
/// normally live this early, and the addresses switch in the same unit.
async fn cancel_open_move(
    pool: &SqlitePool,
    now: i64,
) -> Result<Option<(sqlx::Transaction<'static, sqlx::Sqlite>, SessionEnds)>> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let Some(row) = sqlx::query(
        "SELECT id,previous_origin,previous_rp_id FROM server_moves WHERE state='open'",
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(None);
    };
    let id: String = row.get("id");
    let previous: String = row.get("previous_origin");
    let old_rp = previous_rp_id(row.get("previous_rp_id"), &previous)?;
    let mut ends = SessionEnds::new();
    finish_tx(
        &mut tx,
        &mut ends,
        &id,
        Keep::Old,
        &previous,
        &old_rp,
        "service",
        now,
    )
    .await?;
    Ok(Some((tx, ends)))
}

/// The shared end of a move: mark it, then drop the passkeys and sessions of the address that
/// is given up and make the kept one current again. Old-address rows are recognized by their
/// stamp; rows of the new address are the unstamped ones. The deleted sessions are recorded
/// in `ends`, which the caller commits with [`Auth::commit_session_ends`] (#1042).
async fn finish_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    ends: &mut SessionEnds,
    id: &str,
    keep: Keep,
    previous_origin: &str,
    previous_rp: &str,
    actor: &str,
    now: i64,
) -> Result<()> {
    let state = match keep {
        Keep::New => "ended",
        Keep::Old => "cancelled",
    };
    let changed = sqlx::query(
        "UPDATE server_moves SET state=?,ended_at=MAX(?,unixepoch()),ended_by=? WHERE id=? AND state='open'",
    )
    .bind(state)
    .bind(now)
    .bind(actor)
    .bind(id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if changed != 1 {
        return Err(Error::Denied);
    }
    match keep {
        Keep::New => {
            // Old passkeys would keep working wherever the old host serves its own
            // `/.well-known/webauthn`; whoever holds that name later must not inherit them.
            sqlx::query(
                "DELETE FROM wraps WHERE kind IN ('passkey','roster_signer') AND key_id IN (SELECT id FROM passkeys WHERE rp_id=?)",
            )
            .bind(previous_rp)
            .execute(&mut **tx)
            .await?;
            sqlx::query("DELETE FROM passkeys WHERE rp_id=?")
                .bind(previous_rp)
                .execute(&mut **tx)
                .await?;
            sqlx::query("DELETE FROM sessions WHERE address=?")
                .bind(previous_origin)
                .execute(&mut **tx)
                .await?;
            // These sessions are stamped, so none backs a live socket since the start woke
            // them. They are published anyway: every session delete publishes, so no reader
            // has to prove which ones may skip it. A move end is a rare owner action, and
            // each woken socket re-reads its own authority once.
            ends.everyone();
        }
        Keep::Old => {
            sqlx::query(
                "DELETE FROM wraps WHERE kind IN ('passkey','roster_signer') AND key_id IN (SELECT id FROM passkeys WHERE rp_id IS NULL)",
            )
            .execute(&mut **tx)
            .await?;
            sqlx::query("DELETE FROM passkeys WHERE rp_id IS NULL")
                .execute(&mut **tx)
                .await?;
            sqlx::query("UPDATE passkeys SET rp_id=NULL WHERE rp_id=?")
                .bind(previous_rp)
                .execute(&mut **tx)
                .await?;
            sqlx::query("DELETE FROM sessions WHERE address IS NULL")
                .execute(&mut **tx)
                .await?;
            // Every live session of the new address ends, whoever owns it. Waking every
            // account costs one re-read per socket, instead of a list that grows with the
            // number of sessions.
            ends.everyone();
            sqlx::query("UPDATE sessions SET address=NULL WHERE address=?")
                .bind(previous_origin)
                .execute(&mut **tx)
                .await?;
            // The old passkeys are current again, and so is their RP ID (`passkey_domain`).
            sqlx::query("UPDATE server_settings SET passkey_rp_id=? WHERE id=1")
                .bind(previous_rp)
                .execute(&mut **tx)
                .await?;
        }
    }
    // The audit log names a person. A move back by the service itself (`actor` "service") is
    // logged under the owner, marked as the service's, since the owner is who it acts for.
    let (person, by) = if actor == "service" {
        let owner: String = sqlx::query_scalar(
            "SELECT id FROM users WHERE owner=1 AND removed_at IS NULL ORDER BY rowid LIMIT 1",
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::Denied)?;
        (owner, "service")
    } else {
        (actor.to_owned(), "owner")
    };
    audit(
        tx,
        &person,
        "server.move.end",
        json!({"move": id, "keep": keep.name(), "by": by}),
        now,
    )
    .await
}

/// Record one move event in the server audit log.
async fn audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    actor: &str,
    action: &str,
    detail: Value,
    now: i64,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
         VALUES (?,?,'server',0,MAX(?,unixepoch()),?)",
    )
    .bind(actor)
    .bind(action)
    .bind(now)
    .bind(detail.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The owner check every move action shares, under the writer lock.
async fn require_owner_tx(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, user: &str) -> Result<()> {
    let owner: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND owner=1 AND removed_at IS NULL)",
    )
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    if owner { Ok(()) } else { Err(Error::Denied) }
}

/// The answer to the browser's reachability check: an HMAC of its nonce under a key that only
/// this process knows. A different server behind the new name cannot produce it.
pub(crate) fn probe(nonce: &str) -> Option<String> {
    use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
    use std::{fmt::Write as _, sync::OnceLock};
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return None;
    }
    let key = PKey::hmac(KEY.get_or_init(rand::random)).ok()?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key).ok()?;
    signer.update(b"infraternal/move-probe/v1|").ok()?;
    signer.update(nonce.as_bytes()).ok()?;
    let digest = signer.sign_to_vec().ok()?;
    let mut answer = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut answer, "{byte:02x}").ok()?;
    }
    Some(answer)
}

/// The statement a CLI checks before it follows a move: an HMAC-SHA256 under its own API key
/// over `infraternal/move/v1|<old>|<new>`, hex. Only a party that holds the key can make it, and
/// the key travels only inside TLS to the address the CLI already trusts, so a redirect, a
/// captive portal or a proxy without the key cannot point the CLI elsewhere. `old` and `new`
/// are serialized origins.
#[cfg(feature = "remote")]
pub(crate) fn cli_statement(api_key: &str, old: &str, new: &str) -> Option<String> {
    use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
    use std::fmt::Write as _;
    let key = PKey::hmac(api_key.as_bytes()).ok()?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key).ok()?;
    let text = format!("infraternal/move/v1|{old}|{new}");
    signer.update(text.as_bytes()).ok()?;
    let digest = signer.sign_to_vec().ok()?;
    let mut answer = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut answer, "{byte:02x}").ok()?;
    }
    Some(answer)
}

impl Auth {
    /// Public: where this server lives now and, during or after a move, where it lived. The old
    /// address's page reads this to show its handoff screen (M4). `here` is the caller's origin
    /// relative to the move: `primary`, `previous` or `other`.
    pub(crate) async fn move_status(&self, origin: Option<&str>) -> Result<Value> {
        let addresses = self.addresses();
        let here = if addresses.is_primary(origin) {
            "primary"
        } else if addresses.is_previous(origin) {
            "previous"
        } else {
            "other"
        };
        let record = latest(&self.pool).await?;
        // After the end the old address still names the new one, so a late visitor learns it.
        let moved_from_here = record.as_ref().is_some_and(|record| {
            record.state == "ended" && origin == Some(record.previous_origin.as_str())
        });
        Ok(json!({
            "state": record.as_ref().map_or("none", |record| record.state.as_str()),
            "primary": &*addresses.primary,
            "previous": addresses.previous.as_ref().map(|previous| &*previous.origin),
            "here": if moved_from_here { "moved" } else { here },
            "moved_to": moved_from_here.then(|| record.as_ref().map(|r| r.new_origin.clone())).flatten(),
        }))
    }

    /// Start the move to `address` (D478, M5 first tap). Owner only, from the primary origin,
    /// spending a `server.move.start` tap bound to this exact address.
    pub(crate) async fn move_start(&self, token: &str, address: &str, now: i64) -> Result<Value> {
        let action = TapAction::StartMove {
            address: address.to_owned(),
        };
        action.validate()?;
        let session = self.session(token, now).await?;
        let changing = self.address_change.clone().write_owned().await;
        let addresses = self.addresses();
        if addresses.previous.is_some() || *addresses.primary == *address {
            return Err(Error::Conflict);
        }
        // Built before the commit so an address webauthn-rs refuses never starts a move.
        let next = Addresses::moving(&addresses.primary, &addresses.rp_id, address)?;
        let id = uuid::Uuid::new_v4().to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_owner_tx(&mut tx, &session.user_id).await?;
        require_tap_tx(&mut tx, &hash(token), &session.user_id, &action, now).await?;
        sqlx::query(
            "INSERT INTO server_moves(id,previous_origin,new_origin,state,started_at,started_by,previous_rp_id)
             VALUES (?,?,?,'open',MAX(?,unixepoch()),?,?)",
        )
        .bind(&id)
        .bind(&*addresses.primary)
        .bind(address)
        .bind(now)
        .bind(&session.user_id)
        .bind(&*addresses.rp_id)
        .execute(&mut *tx)
        .await
        .map_err(|error| match error {
            // The partial unique index: another move opened first.
            sqlx::Error::Database(ref db) if db.is_unique_violation() => Error::Conflict,
            other => Error::Storage(other),
        })?;
        sqlx::query("UPDATE passkeys SET rp_id=? WHERE rp_id IS NULL")
            .bind(&*addresses.rp_id)
            .execute(&mut *tx)
            .await?;
        // The pin names the RP ID of the current address's passkeys (`passkey_domain`): from
        // now on the new host's. "Move back" restores the old one (`finish_tx`).
        sqlx::query("UPDATE server_settings SET passkey_rp_id=? WHERE id=1")
            .bind(&*next.rp_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE sessions SET address=? WHERE address IS NULL")
            .bind(&*addresses.primary)
            .execute(&mut *tx)
            .await?;
        // The stamp takes every current session out of authority (`primary_address!`): a live
        // socket on any account must re-read now, not at its next store read (#1042).
        let mut ends = SessionEnds::new();
        ends.everyone();
        audit(
            &mut tx,
            &session.user_id,
            "server.move.start",
            json!({"move": id, "from": &*addresses.primary, "to": address}),
            now,
        )
        .await?;
        self.commit_move(changing, tx, ends, next).await?;
        Ok(json!({"move": id, "from": &*addresses.primary, "to": address}))
    }

    /// On the old origin, with that origin's live session: issue the one-use code that moves
    /// this browser's sign-in to the new origin (no tap). The caller checked `Origin`.
    pub(crate) async fn move_handoff_start(&self, token: &str, now: i64) -> Result<Value> {
        let addresses = self.addresses();
        let previous = addresses.previous.as_ref().ok_or(Error::Denied)?;
        let session_hash = hash(token);
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND address=? AND unlocked=1
             AND expires>MAX(?,unixepoch()))",
        )
        .bind(&session_hash)
        .bind(&*previous.origin)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        if !live {
            return Err(Error::Denied);
        }
        let code = random();
        let mut handoffs = self.move_handoffs.lock().await;
        handoffs.0.retain(|_, handoff| handoff.expires > now);
        // A second request from the same browser replaces its first code.
        handoffs
            .0
            .retain(|_, handoff| handoff.session_hash != session_hash);
        if handoffs.0.len() >= HANDOFF_LIMIT {
            return Err(Error::Throttled);
        }
        handoffs.0.insert(
            hash(&code),
            Handoff {
                session_hash,
                expires: now + HANDOFF_SECONDS,
            },
        );
        Ok(json!({"code": code, "to": &*addresses.primary}))
    }

    /// On the new origin: spend a handoff code. In one transaction the old session is deleted
    /// and a new one for the same person and device is created; the caller sets its cookie.
    pub(crate) async fn move_handoff_redeem(&self, code: &str, now: i64) -> Result<String> {
        super::crypto::valid_secret(code)?;
        let addresses = self.addresses();
        let previous = addresses.previous.as_ref().ok_or(Error::Denied)?;
        let handoff = self
            .move_handoffs
            .lock()
            .await
            .0
            .remove(&hash(code))
            .ok_or(Error::Denied)?;
        if handoff.expires <= now {
            return Err(Error::Denied);
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "DELETE FROM sessions WHERE token_hash=? AND address=? AND unlocked=1
             AND expires>MAX(?,unixepoch()) RETURNING user_id,device,fresh,passkey_id,expires",
        )
        .bind(&handoff.session_hash)
        .bind(&*previous.origin)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        let user: String = row.get("user_id");
        // The old session is stamped, so it backs no live socket; it is published anyway,
        // like every session delete (#1042).
        let mut ends = SessionEnds::new();
        ends.session(user.clone(), handoff.session_hash);
        let device: String = row.get("device");
        let fresh: i64 = row.get("fresh");
        let passkey: Option<String> = row.get("passkey_id");
        let expires: i64 = row.get("expires");
        let token = random();
        insert_session(&mut tx, &token, &user, &device, now, passkey.as_deref()).await?;
        // The handoff carries the old session over as it was: live (it was unlocked), with
        // the same deadline and the same last passkey tap. A handoff is not a tap, so it
        // must never open or extend an admin window.
        sqlx::query(concat!(
            "UPDATE sessions SET unlocked=1,fresh=?,expires=? WHERE token_hash=? AND ",
            crate::auth::primary_address!()
        ))
        .bind(fresh)
        .bind(expires)
        .bind(hash(&token))
        .execute(&mut *tx)
        .await?;
        self.commit_session_ends(tx, ends).await?;
        Ok(token)
    }

    /// The service's "move back" at start (`INFRATERNAL_SERVER_MOVE_BACK=1`): cancel the open
    /// move, if any, and answer on the old address again. Returns whether a move was cancelled.
    pub(crate) async fn cancel_open_move_at_start(&self, now: i64) -> Result<bool> {
        let changing = self.address_change.clone().write_owned().await;
        let addresses = self.addresses();
        let Some(previous) = addresses.previous.as_ref() else {
            return Ok(false);
        };
        let next = Addresses::single(&previous.rp_id, &previous.origin)?;
        let Some((tx, ends)) = cancel_open_move(&self.pool, now).await? else {
            return Ok(false);
        };
        self.commit_move(changing, tx, ends, next).await?;
        Ok(true)
    }

    /// Commit a move's transaction and switch the server to the addresses it decided, as one
    /// unit that finishes even if the request stops waiting (#1042).
    ///
    /// The commit, the session-end publish, [`Self::settle_addresses`] and the move hook all run
    /// in one [`super::committed::run`] task, and that task owns the `address_change` write
    /// guard. So if the caller is dropped part way, either nothing committed (the transaction
    /// rolls back) or everything after the commit still happens, and the guard is released only
    /// once the in-memory addresses match the store. Releasing it earlier would let a waiting
    /// passkey finish (`webauthn.rs`, which reads `address_change`) run against the RP ID the
    /// commit just replaced. Separate steps in the caller were rejected for exactly that: a
    /// cancelled request committed the move but kept the old addresses, ceremonies and handoff
    /// codes in memory.
    ///
    /// The hook is told every time. At startup (`cancel_open_move_at_start`) none is installed
    /// yet, so telling it does nothing.
    async fn commit_move(
        &self,
        changing: tokio::sync::OwnedRwLockWriteGuard<()>,
        tx: sqlx::Transaction<'static, sqlx::Sqlite>,
        ends: SessionEnds,
        next: Addresses,
    ) -> Result<()> {
        let auth = self.clone();
        super::committed::run(Box::pin(async move {
            auth.commit_session_ends(tx, ends).await?;
            auth.settle_addresses(next).await;
            drop(changing);
            auth.moved();
            Ok(())
        }))
        .await
    }

    /// Owner only: who and what still uses the old address. Also the "who loses access" list
    /// shown before the end (M1).
    pub(crate) async fn move_roster(&self, token: &str, now: i64) -> Result<Value> {
        let session = self.session(token, now).await?;
        if !session.owner {
            return Err(Error::Denied);
        }
        let Some(record) = latest(&self.pool).await? else {
            return Ok(json!({"move": null}));
        };
        let open = record.state == "open";
        let people = sqlx::query(
            "SELECT u.id,u.username,u.display_name,
                    EXISTS(SELECT 1 FROM passkeys p WHERE p.user_id=u.id AND p.rp_id IS NULL) AS moved
             FROM users u WHERE u.removed_at IS NULL ORDER BY u.username",
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|row| {
            json!({"id": row.get::<String,_>("id"), "username": row.get::<String,_>("username"),
                   "name": row.get::<String,_>("display_name"), "moved": row.get::<bool,_>("moved")})
        })
        .collect::<Vec<_>>();
        let browsers = if open {
            sqlx::query(
                "SELECT u.username,s.device FROM sessions s JOIN users u ON u.id=s.user_id
                 WHERE s.address=? AND s.unlocked=1 AND s.expires>? ORDER BY u.username,s.device",
            )
            .bind(&record.previous_origin)
            .bind(now)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(|row| {
                json!({"username": row.get::<String,_>("username"), "device": row.get::<String,_>("device"), "moved": false})
            })
            .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let machines = sqlx::query(
            "SELECT lower(hex(h.id)) AS id,h.hostname,h.mode,
                    EXISTS(SELECT 1 FROM server_move_hosts m WHERE m.move_id=? AND m.host_id=h.id) AS moved
             FROM remote_hosts h WHERE h.revoked_at IS NULL ORDER BY h.hostname",
        )
        .bind(&record.id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|row| {
            json!({"id": row.get::<String,_>("id"), "name": row.get::<Option<String>,_>("hostname"),
                   "mode": row.get::<String,_>("mode"), "moved": row.get::<bool,_>("moved")})
        })
        .collect::<Vec<_>>();
        // A read never pushes: the page polls this, and the push retries machines on its own
        // while a move is open (see `install_move_push`).
        Ok(json!({"move": record, "people": people, "browsers": browsers, "machines": machines}))
    }

    /// Owner only, at any time (M1): end the open move, keeping `keep`, with the
    /// `server.move.end` tap (M5 second tap). Returns the move's final record.
    pub(crate) async fn move_end(&self, token: &str, keep: Keep, now: i64) -> Result<Value> {
        let session = self.session(token, now).await?;
        let changing = self.address_change.clone().write_owned().await;
        let addresses = self.addresses();
        let previous = addresses.previous.as_ref().ok_or(Error::Denied)?;
        let next = match keep {
            Keep::New => Addresses::single(&addresses.rp_id, &addresses.primary)?
                .after_move_from(&previous.origin),
            Keep::Old => Addresses::single(&previous.rp_id, &previous.origin)?,
        };
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_owner_tx(&mut tx, &session.user_id).await?;
        if keep == Keep::New {
            // Keeping the new address deletes every old-address passkey. The owner who ends the
            // move must already hold one for the new address, or they would be left with none.
            let has_new: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE user_id=? AND rp_id IS NULL)",
            )
            .bind(&session.user_id)
            .fetch_one(&mut *tx)
            .await?;
            if !has_new {
                return Err(Error::Conflict);
            }
        }
        require_tap_tx(
            &mut tx,
            &hash(token),
            &session.user_id,
            &TapAction::EndMove { keep },
            now,
        )
        .await?;
        let id: String = sqlx::query_scalar("SELECT id FROM server_moves WHERE state='open'")
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Error::Denied)?;
        let mut ends = SessionEnds::new();
        finish_tx(
            &mut tx,
            &mut ends,
            &id,
            keep,
            &previous.origin,
            &previous.rp_id,
            &session.user_id,
            now,
        )
        .await?;
        self.commit_move(changing, tx, ends, next).await?;
        Ok(json!({"move": id, "keep": keep.name(), "primary": &*self.origin()}))
    }

    /// Publish the addresses a committed move decided, then drop what was made under the old
    /// ones:
    /// - registration ceremonies: their passkeys are for an RP ID that is no longer current,
    ///   and the finish would refuse them anyway;
    /// - handoff codes: each belongs to the move it was issued in, and must never move a
    ///   session in a later one.
    ///
    /// Only [`Self::commit_move`] calls this, still holding `address_change` for writing, so no
    /// finish can run between the commit and this.
    async fn settle_addresses(&self, next: Addresses) {
        self.set_addresses(next);
        self.pending.lock().await.registrations.clear();
        self.move_handoffs.lock().await.0.clear();
    }

    #[cfg(feature = "remote")]
    /// What the runtime's push to machines needs, without a clone of `Auth` itself: the push is
    /// installed in `Auth`'s own observer slot, so holding `Auth` there would never be freed.
    pub(crate) fn move_push(&self) -> MovePush {
        MovePush {
            addresses: self.addresses.clone(),
            address_change: self.address_change.clone(),
            pool: self.pool.clone(),
        }
    }

    /// Whether `user` still has to make a passkey for the new address (M2): a move is open and
    /// they have none for the current RP ID.
    pub(crate) async fn needs_move_passkey(&self, user: &str) -> Result<bool> {
        if self.addresses().previous.is_none() {
            return Ok(false);
        }
        Ok(self.current_passkey_count(user).await? == 0)
    }

    /// Whether `user`'s signed-in browser may open the app (the terminal socket). During a move
    /// that needs a passkey for the new address first (M2: "required at once", no "Later"). A
    /// sign-in carried over by a handoff, or made with an old passkey, does not count. A failed
    /// read refuses. Outside a move no database is read.
    pub(crate) async fn may_open_app(&self, user: &str) -> bool {
        matches!(self.needs_move_passkey(user).await, Ok(false))
    }

    #[cfg(feature = "remote")]
    /// Install the hook told after a move starts or ends (the runtime pushes the address to
    /// machines). Set once; later calls are ignored.
    pub(crate) fn on_move(&self, observer: super::SessionObserver) {
        let _ = self.move_observer.set(observer);
    }

    /// Tell the hook that the addresses changed.
    fn moved(&self) {
        if let Some(observer) = self.move_observer.get() {
            observer();
        }
    }
}

/// The addresses and the database, for pushing a move to machines (see `Auth::move_push`).
#[cfg(feature = "remote")]
#[derive(Clone)]
pub(crate) struct MovePush {
    addresses: super::addresses::SharedAddresses,
    /// `Auth::address_change`, so a target is never read between a move's commit and its swap.
    address_change: std::sync::Arc<tokio::sync::RwLock<()>>,
    pool: SqlitePool,
}

/// What the push sends to one machine: the origin to save and, while a move is open, the move
/// a confirmation counts for. Both come from one consistent read (`MovePush::target`).
#[cfg(feature = "remote")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PushTarget {
    /// The origin the server answers on now.
    pub(crate) origin: std::sync::Arc<str>,
    /// The id of the open move, or `None` when no move is open.
    pub(crate) open: Option<String>,
}

#[cfg(feature = "remote")]
impl MovePush {
    /// The origin to push and the open move it belongs to. Read under `address_change`, so a
    /// move that committed is always seen together with its new addresses, never half.
    pub(crate) async fn target(&self) -> Result<PushTarget> {
        let _settled = self.address_change.read().await;
        let open = sqlx::query_scalar("SELECT id FROM server_moves WHERE state='open'")
            .fetch_optional(&self.pool)
            .await?;
        let origin = self
            .addresses
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .primary
            .clone();
        Ok(PushTarget { origin, open })
    }

    /// Whether `host` already confirmed the address of move `id`, so the push can skip it.
    pub(crate) async fn is_confirmed(&self, id: &str, host: uuid::Uuid) -> Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM server_move_hosts WHERE move_id=? AND host_id=?)",
        )
        .bind(id)
        .bind(host.as_bytes().as_slice())
        .fetch_one(&self.pool)
        .await?)
    }

    /// Record that `host` confirmed the address of move `id`. Nothing when that move is no
    /// longer open: a confirmation of an address the server has since left must never count
    /// toward a later move.
    pub(crate) async fn confirmed(&self, id: &str, host: uuid::Uuid, now: i64) -> Result<()> {
        sqlx::query(
            "INSERT OR IGNORE INTO server_move_hosts(move_id,host_id,confirmed_at)
             SELECT id,?,? FROM server_moves WHERE id=? AND state='open'",
        )
        .bind(host.as_bytes().as_slice())
        .bind(now)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

/// The response header that tells an API-key client the server moved: `<new origin>; mac=<hex>`.
#[cfg(feature = "remote")]
pub(crate) const MOVED_TO_HEADER: &str = "infraternal-moved-to";

/// Middleware for the API-key routes: a request that reached the server through an address it
/// moved away from (its `Host`, or on HTTP/2 its `:authority`, names the old address of the
/// open or finished move) gets [`MOVED_TO_HEADER`] on its reply, signed with the caller's own
/// key ([`cli_statement`]). The reply itself is unchanged, so an old client simply keeps
/// working during the window. A request with no single well-formed bearer gets nothing.
#[cfg(feature = "remote")]
pub(crate) async fn moved_to_header(
    axum::extract::State(auth): axum::extract::State<Auth>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let addresses = auth.addresses();
    // HTTP/1.1 names the address in `Host`; HTTP/2 sends `:authority` instead, which arrives
    // as the URI's authority and no `Host` header.
    let statement = request
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|host| host.to_str().ok())
        .or_else(|| {
            request
                .uri()
                .authority()
                .map(axum::http::uri::Authority::as_str)
        })
        .and_then(|host| {
            addresses
                .moved_from(&format!("https://{host}"))
                .map(str::to_owned)
        })
        .zip(crate::api_actions::bearer_token(request.headers()).map(str::to_owned))
        .and_then(|(old, key)| {
            let mac = cli_statement(&key, &old, &addresses.primary)?;
            axum::http::HeaderValue::from_str(&format!("{}; mac={mac}", addresses.primary)).ok()
        });
    let mut response = next.run(request).await;
    if let Some(value) = statement {
        response.headers_mut().insert(MOVED_TO_HEADER, value);
    }
    response
}
