//! Telling nodes that a sign-in ended or lost access, so they close the direct
//! connections admitted under it (contracts/node-service.md §7, provisional: J1527).
//!
//! A sign-in is named to nodes by an id derived from its stored hash, never from
//! the token. When the coordinator issues a permission it remembers which node
//! got one under which sign-in, for as long as that sign-in lives: an admitted
//! connection outlives the permission that admitted it (expiry limits admission
//! only), so forgetting at the permission's expiry would leave it unreachable.
//!
//! Three things end a sign-in on a node, and all use the same `node.sign_in.end`
//! call: a sign-out, a sign-in whose session no longer exists (expiry, removal of
//! the person), and a login rule or person change that took away something the
//! permission was issued for (D242: removing access cuts open use at once).
//! An undelivered end stays in a retry list, tried again after 5 s, 30 s, 5 min
//! and then every 30 min, until delivered or until 24 h have passed (the node
//! forgets an end after the same time). The memory is the server process's: a
//! restart forgets it, and then only the permission's own expiry bounds new
//! connections while an open connection stays until it ends.

use infraternal_plugin_api::login_access::LoginGrant;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    future::Future,
    sync::{Mutex, PoisonError},
};
use uuid::Uuid;

/// The most sign-ins remembered at once.
const MAX_SIGN_INS: usize = 4_096;
/// The most nodes remembered for one sign-in.
const MAX_NODES: usize = 64;
/// The most undelivered ends kept.
const MAX_PENDING: usize = 65_536;
/// Seconds to wait before each further delivery attempt; the last repeats.
const RETRY_AFTER: [u64; 4] = [5, 30, 300, 1_800];
/// Seconds after which an undelivered end is dropped: the node's own memory of
/// an end lasts the same time, so a later delivery would change nothing.
const GIVE_UP_AFTER: u64 = 86_400;

/// The id nodes know a sign-in by: the first 16 bytes of a domain-separated
/// SHA-256 of its stored hash, so a node learns nothing it could present as the
/// sign-in itself.
pub(crate) fn sign_in_id(session_hash: &str) -> Uuid {
    let mut digest = Sha256::new();
    digest.update(b"infraternal.sign-in.v1\0");
    digest.update(session_hash.as_bytes());
    let mut id = [0; 16];
    id.copy_from_slice(&digest.finalize()[..16]);
    Uuid::from_bytes(id)
}

/// Whether everything `old` allows, `new` allows too. Conservative for a changed
/// own-username: that counts as something lost.
fn within(old: &LoginGrant, new: &LoginGrant) -> bool {
    new.any_account
        || (!old.any_account
            && old.accounts.is_subset(&new.accounts)
            && (old.own_username.is_none() || old.own_username == new.own_username))
}

/// What the server remembers of one sign-in.
struct SignIn {
    /// The person who signed in.
    person: String,
    /// The stored session hash, to ask whether the session still exists.
    session_hash: String,
    /// The nodes that hold a permission of it, with the grant it was issued for.
    nodes: HashMap<Uuid, LoginGrant>,
}

/// One undelivered end.
struct Pending {
    /// Attempts made so far.
    attempts: usize,
    /// Unix second of the next attempt.
    next_at: u64,
    /// Unix second after which the end is dropped.
    give_up_at: u64,
}

/// A remembered (sign-in, node) pair, as the periodic check sees it.
pub(crate) struct Held {
    /// The sign-in's node-facing id.
    pub(crate) sign_in: Uuid,
    /// The person.
    pub(crate) person: String,
    /// The stored session hash.
    pub(crate) session_hash: String,
    /// The node.
    pub(crate) node: Uuid,
    /// The grant the permission was issued for.
    pub(crate) grant: LoginGrant,
}

/// The sign-ins and the ends still to deliver.
#[derive(Default)]
struct State {
    live: HashMap<Uuid, SignIn>,
    pending: HashMap<(Uuid, Uuid), Pending>,
}

/// The nodes that hold a permission of each sign-in, and the ends to deliver.
#[derive(Default)]
pub(crate) struct NodePermits(Mutex<State>);

impl NodePermits {
    /// The state, usable even after a panic elsewhere (the data stays consistent).
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remember that `node` got a permission under `sign_in` for `grant`. It is
    /// kept until the sign-in ends; nothing forgets it at the permission's expiry.
    pub(crate) fn record(
        &self,
        sign_in: Uuid,
        person: &str,
        session_hash: &str,
        node: Uuid,
        grant: &LoginGrant,
    ) {
        let mut state = self.state();
        if state.live.len() >= MAX_SIGN_INS && !state.live.contains_key(&sign_in) {
            return;
        }
        let entry = state.live.entry(sign_in).or_insert_with(|| SignIn {
            person: person.to_owned(),
            session_hash: session_hash.to_owned(),
            nodes: HashMap::new(),
        });
        if entry.nodes.len() < MAX_NODES || entry.nodes.contains_key(&node) {
            // A later permission replaces the grant: the node now holds that one.
            entry.nodes.insert(node, grant.clone());
        }
    }

    /// End `sign_in` on every node that holds it: they move to the delivery list.
    pub(crate) fn end(&self, sign_in: Uuid, now: u64) {
        let mut state = self.state();
        if let Some(entry) = state.live.remove(&sign_in) {
            for node in entry.nodes.into_keys() {
                Self::queue(&mut state, sign_in, node, now);
            }
        }
    }

    /// End `sign_in` on `node` only (the others keep theirs).
    pub(crate) fn end_node(&self, sign_in: Uuid, node: Uuid, now: u64) {
        let mut state = self.state();
        let Some(entry) = state.live.get_mut(&sign_in) else {
            return;
        };
        if entry.nodes.remove(&node).is_some() {
            if entry.nodes.is_empty() {
                state.live.remove(&sign_in);
            }
            Self::queue(&mut state, sign_in, node, now);
        }
    }

    /// Put an end on the delivery list unless it is already there.
    fn queue(state: &mut State, sign_in: Uuid, node: Uuid, now: u64) {
        if state.pending.len() < MAX_PENDING {
            state.pending.entry((sign_in, node)).or_insert(Pending {
                attempts: 0,
                next_at: now,
                give_up_at: now.saturating_add(GIVE_UP_AFTER),
            });
        }
    }

    /// Every remembered pair, for the periodic check.
    pub(crate) fn held(&self) -> Vec<Held> {
        self.state()
            .live
            .iter()
            .flat_map(|(sign_in, entry)| {
                entry.nodes.iter().map(|(node, grant)| Held {
                    sign_in: *sign_in,
                    person: entry.person.clone(),
                    session_hash: entry.session_hash.clone(),
                    node: *node,
                    grant: grant.clone(),
                })
            })
            .collect()
    }

    /// The ends to try now; ones past their give-up time are dropped.
    pub(crate) fn due(&self, now: u64) -> Vec<(Uuid, Uuid)> {
        let mut state = self.state();
        state.pending.retain(|_, end| end.give_up_at > now);
        state
            .pending
            .iter()
            .filter(|(_, end)| end.next_at <= now)
            .map(|(pair, _)| *pair)
            .collect()
    }

    /// The node took the end: forget it.
    pub(crate) fn delivered(&self, sign_in: Uuid, node: Uuid) {
        self.state().pending.remove(&(sign_in, node));
    }

    /// The node could not be told: try again later.
    pub(crate) fn failed(&self, sign_in: Uuid, node: Uuid, now: u64) {
        if let Some(end) = self.state().pending.get_mut(&(sign_in, node)) {
            let wait = RETRY_AFTER[end.attempts.min(RETRY_AFTER.len() - 1)];
            end.attempts += 1;
            end.next_at = now.saturating_add(wait);
        }
    }
}

/// One periodic pass: end what lost its session or its access, then try every
/// end that is due. `alive` says whether a stored session hash still names a
/// signed-in session of the person, `grant` reads the person's grant on a node
/// now (`None` when it cannot be read: nothing is cut on a read error), and
/// `send` delivers one end and says whether the node took it.
pub(crate) async fn tick<A, AF, G, GF, S, SF>(
    permits: &NodePermits,
    now: u64,
    alive: A,
    grant: G,
    send: S,
) where
    A: Fn(String, String) -> AF,
    AF: Future<Output = Option<bool>>,
    G: Fn(String, Uuid) -> GF,
    GF: Future<Output = Option<LoginGrant>>,
    S: Fn(Uuid, Uuid) -> SF,
    SF: Future<Output = bool>,
{
    let mut grants: HashMap<(String, Uuid), Option<LoginGrant>> = HashMap::new();
    let mut sessions: HashMap<String, bool> = HashMap::new();
    for held in permits.held() {
        let session_alive = match sessions.get(&held.session_hash) {
            Some(known) => *known,
            None => {
                // A read error counts as alive: nothing is cut on a failed read.
                let known = alive(held.person.clone(), held.session_hash.clone())
                    .await
                    .unwrap_or(true);
                sessions.insert(held.session_hash.clone(), known);
                known
            }
        };
        if !session_alive {
            permits.end(held.sign_in, now);
            continue;
        }
        let key = (held.person.clone(), held.node);
        let current = match grants.get(&key) {
            Some(known) => known.clone(),
            None => {
                let read = grant(held.person.clone(), held.node).await;
                grants.insert(key, read.clone());
                read
            }
        };
        if current.is_some_and(|now_grant| !within(&held.grant, &now_grant)) {
            permits.end_node(held.sign_in, held.node, now);
        }
    }
    for (sign_in, node) in permits.due(now) {
        if send(sign_in, node).await {
            permits.delivered(sign_in, node);
        } else {
            permits.failed(sign_in, node, now);
        }
    }
}

/// Seconds since the Unix epoch.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// How often the server checks sign-ins and delivers ends.
const TICK_SECONDS: u64 = 5;
/// How long one delivery may take before it counts as failed.
const SEND_TIMEOUT_SECONDS: u64 = 5;

/// Start the periodic pass on the server's own pool and node registry. It stops
/// with the runtime.
pub(crate) fn spawn_watch(hosts: crate::remote_runtime::RemoteHosts, pool: sqlx::SqlitePool) {
    tokio::spawn(async move {
        let permits = hosts.grant_keys().permits().clone();
        let mut every = tokio::time::interval(std::time::Duration::from_secs(TICK_SECONDS));
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            if permits.held().is_empty() && permits.due(unix_now()).is_empty() {
                continue;
            }
            tick(
                &permits,
                unix_now(),
                |person, hash| {
                    let pool = pool.clone();
                    async move {
                        sqlx::query_scalar::<_, bool>(
                            "SELECT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id \
                             WHERE s.token_hash=? AND s.user_id=? AND s.unlocked=1 \
                             AND s.expires>unixepoch() AND u.removed_at IS NULL)",
                        )
                        .bind(hash)
                        .bind(person)
                        .fetch_one(&pool)
                        .await
                        .ok()
                    }
                },
                |person, node| {
                    let pool = pool.clone();
                    async move {
                        crate::login_access::grant(&pool, &person, Some(node))
                            .await
                            .ok()
                    }
                },
                |sign_in, node| {
                    let hosts = hosts.clone();
                    async move {
                        let Some(actor) = hosts.actor(node).await else {
                            return false;
                        };
                        let input = serde_json::to_vec(&serde_json::json!({"sign_in": sign_in}))
                            .unwrap_or_default();
                        tokio::time::timeout(
                            std::time::Duration::from_secs(SEND_TIMEOUT_SECONDS),
                            actor.call("node.sign_in.end".to_owned(), input),
                        )
                        .await
                        .is_ok_and(|reply| reply.is_ok())
                    }
                },
            )
            .await;
        }
    });
}

/// Tests of the id, the memory and the periodic pass.
#[cfg(test)]
#[path = "node_sign_in_tests.rs"]
mod tests;
