//! Telling nodes that a person signed out, so they close the direct connections
//! admitted under that sign-in (contracts/node-service.md, provisional: J1527).
//!
//! A sign-in is named to nodes by an id derived from its stored hash, never from
//! the token. When the coordinator issues a permission it remembers which node
//! got one under which sign-in; when the sign-in ends it sends `node.sign_in.end`
//! to those nodes once. The memory is the server process's: a restart forgets it,
//! and an unreachable node is not retried, so for them the permission's own
//! expiry (at most 15 minutes) is the bound for new connections and an open
//! connection stays until it ends.

use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
};
use uuid::Uuid;

/// The most sign-ins remembered at once, and the most nodes for each.
const MAX_SIGN_INS: usize = 65_536;
/// The most nodes remembered for one sign-in.
const MAX_NODES: usize = 256;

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

/// The nodes that hold a permission of each sign-in, and until when.
#[derive(Default)]
pub(crate) struct NodePermits(Mutex<HashMap<Uuid, HashMap<Uuid, u64>>>);

impl NodePermits {
    /// Remember that `host` got a permission under `sign_in` that ends at
    /// `expires_at`, forgetting whatever ended before `now`.
    pub(crate) fn record(&self, sign_in: Uuid, host: Uuid, expires_at: u64, now: u64) {
        let mut permits = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        permits.retain(|_, hosts| {
            hosts.retain(|_, until| *until > now);
            !hosts.is_empty()
        });
        if permits.len() >= MAX_SIGN_INS && !permits.contains_key(&sign_in) {
            return;
        }
        let hosts = permits.entry(sign_in).or_default();
        if hosts.len() < MAX_NODES || hosts.contains_key(&host) {
            let until = hosts.entry(host).or_default();
            *until = (*until).max(expires_at);
        }
    }

    /// The nodes to tell that `sign_in` ended, forgotten once returned.
    pub(crate) fn take(&self, sign_in: Uuid) -> Vec<Uuid> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&sign_in)
            .map(|hosts| hosts.into_keys().collect())
            .unwrap_or_default()
    }
}

/// Tests of the id and the memory.
#[cfg(test)]
#[path = "node_sign_in_tests.rs"]
mod tests;
