//! The handshake proof of a move to a direct address, shared by both engine workers (#580).
//!
//! A pair stays on a direct path only after the peer answers a handshake there. The engine
//! reports only that *some* handshake with the peer completed, and it still accepts the answer
//! to an earlier initiation, so a late relay reply could pass for the direct answer. [`prove`]
//! ties the report to this move in three steps:
//!
//! 1. It sends two fresh initiations. The engine remembers the last two it sent, so from the
//!    second one on it refuses the reply to any initiation from before the move. The wait starts
//!    under the same engine lock as the second initiation, so an earlier completion is not seen.
//! 2. While it runs, [`HeldReplies`] keeps handshake replies that come from the pair's relay
//!    shim away from the engine. An initiation that left through the relay, because relayed data
//!    moved the engine's endpoint at the wrong moment, therefore cannot complete the proof.
//! 3. After a completion, the engine's confirmed endpoint must be the expected address.
//!
//! The alternative is a completion report from the engine that names the initiation and the
//! source. It needs an engine change; this does not.

use crate::direct_probe::canonical;
#[cfg(feature = "relay")]
use crate::{pair_path::DIRECT_PROOF_WAIT, policy::model::PublicKey};
#[cfg(feature = "relay")]
use gotatun::{
    device::{Device, DeviceTransports},
    x25519,
};
#[cfg(feature = "relay")]
use std::time::Duration;
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

/// How long one attempt waits for its answer. Short enough that if relayed data wins the
/// narrow window before `rehandshake` and steers an initiation to the held shim, the proof
/// retries within 2 s instead of stalling for 6 s; up to six attempts fit in
/// [`DIRECT_PROOF_WAIT`].
#[cfg(feature = "relay")]
const ATTEMPT: Duration = Duration::from_secs(2);
/// The first pause after an answer that did not come from the expected address. It doubles with
/// each one, so relayed data that still arrives cannot start a handshake storm.
#[cfg(feature = "relay")]
const MISMATCH_PAUSE: Duration = Duration::from_millis(250);

/// The sources whose handshake replies stay away from the engine while a direct proof runs.
///
/// The receive task asks only about handshake replies, and takes no lock while no proof runs.
#[derive(Debug, Default)]
pub struct HeldReplies {
    /// How many proofs hold a source now, so the receive task can skip the lock.
    holding: AtomicUsize,
    /// The canonical shim address of each running proof.
    sources: Mutex<Vec<SocketAddr>>,
}

impl HeldReplies {
    /// Hold handshake replies from `source` until the returned guard is dropped.
    pub fn hold(self: &Arc<Self>, source: SocketAddr) -> HeldSource {
        let source = canonical(source);
        self.sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(source);
        self.holding.fetch_add(1, Ordering::Release);
        HeldSource {
            held: Arc::clone(self),
            source,
        }
    }

    /// Whether a handshake reply from `source` must not reach the engine now.
    #[must_use]
    pub fn holds(&self, source: SocketAddr) -> bool {
        self.holding.load(Ordering::Acquire) != 0
            && self
                .sources
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&canonical(source))
    }
}

/// Keeps one source in [`HeldReplies`] for as long as it lives.
#[must_use]
pub struct HeldSource {
    held: Arc<HeldReplies>,
    source: SocketAddr,
}

impl Drop for HeldSource {
    /// Let the source's replies reach the engine again.
    fn drop(&mut self) {
        let mut sources = self
            .held
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = sources.iter().position(|source| *source == self.source) {
            sources.swap_remove(index);
            self.held.holding.fetch_sub(1, Ordering::Release);
        }
    }
}

/// A worker's running proof for one peer key.
///
/// Dropping it ends the proof. A worker drops it before it writes the peer's endpoint again, so
/// a proof cannot move the engine after a later relay or direct decision: the task is cancelled
/// at its next suspension point, and any endpoint write it already started holds the engine's
/// device lock and so comes before the worker's own.
#[cfg(feature = "relay")]
pub struct RunningProof {
    /// Ends the proof task.
    task: tokio::task::AbortHandle,
    /// The relay shim the pair left, kept for a second move that starts before this one ends.
    relay: Option<SocketAddr>,
    /// Whether this checks a path the pair already uses, rather than a new move.
    recheck: bool,
}

#[cfg(feature = "relay")]
impl RunningProof {
    /// Mark this as a check of the path in use, which a newer check may replace.
    pub fn set_recheck(&mut self) {
        self.recheck = true;
    }

    /// Whether this checks the path in use. Otherwise it proves a new move.
    #[must_use]
    pub fn is_recheck(&self) -> bool {
        self.recheck
    }

    /// The relay shim the pair left when this proof started.
    #[must_use]
    pub fn relay(&self) -> Option<SocketAddr> {
        self.relay
    }

    /// End the proof and wait until its task has stopped running.
    ///
    /// Dropping a proof only asks its task to stop, which it does at its next await point. A
    /// caller that is about to write the peer's endpoint itself waits here first: until the
    /// task has stopped, a pending `point_at` of the proof could still land after the caller's
    /// write and point the peer back at the address the proof was checking (#705, J1921).
    pub async fn stop(self) {
        self.task.abort();
        while !self.task.is_finished() {
            // The task ends within one scheduler pass of its abort, so this yields only for as
            // long as another worker thread finishes the poll that was already running.
            tokio::task::yield_now().await;
        }
    }

    /// Whether the proof has ended, so the worker can forget it.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.task.is_finished()
    }
}

#[cfg(feature = "relay")]
impl Drop for RunningProof {
    /// End the proof task.
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Start the proof that `key` answers at `endpoint`, as one of the worker's `tasks`. `answered`
/// gets the result within [`DIRECT_PROOF_WAIT`]; closing its receiver ends the proof. The caller
/// has already pointed the engine at `endpoint`; `relay` is the shim the pair left, if any.
#[cfg(feature = "relay")]
pub fn start<T: DeviceTransports>(
    tasks: &mut tokio::task::JoinSet<()>,
    device: Arc<Device<T>>,
    held: &Arc<HeldReplies>,
    (key, endpoint): (PublicKey, SocketAddr),
    relay: Option<SocketAddr>,
    mut answered: tokio::sync::oneshot::Sender<bool>,
) -> RunningProof {
    let source = relay.map(|relay| held.hold(relay));
    let task = tasks.spawn(async move {
        let _source = source;
        let proven = tokio::select! {
            () = answered.closed() => return,
            proven = tokio::time::timeout(DIRECT_PROOF_WAIT, prove(&device, key, endpoint)) => {
                proven.unwrap_or(false)
            }
        };
        let _ = answered.send(proven);
    });
    RunningProof {
        task,
        relay,
        recheck: false,
    }
}

/// Point `key` at `endpoint` in `device`; returns `false` if the peer was removed.
#[cfg(feature = "relay")]
async fn point_at<T: DeviceTransports>(
    device: &Device<T>,
    key: &x25519::PublicKey,
    endpoint: SocketAddr,
) -> bool {
    let pointed = device
        .write(async |device| {
            device
                .modify_peer(key, |peer| peer.set_endpoint(Some(endpoint)))
                .await
        })
        .await;
    matches!(pointed, Ok(true))
}

/// Ask `key` at `endpoint` until it answers there; `false` if the engine no longer has the peer.
#[cfg(feature = "relay")]
async fn prove<T: DeviceTransports>(
    device: &Device<T>,
    key: PublicKey,
    endpoint: SocketAddr,
) -> bool {
    let key = x25519::PublicKey::from(key.0);
    // Point at `endpoint` before the unwaited initiation too so it goes to the direct path
    // rather than a held relay shim, and evicts any pre-move initiation from the engine's
    // two-slot handshake history (#580, J1716).
    if !point_at(device, &key, endpoint).await || device.rehandshake_all(&[key]).await.is_err() {
        return false;
    }
    let mut pause = MISMATCH_PAUSE;
    loop {
        // Relayed data may have moved the engine's endpoint back to the shim since
        // `move_direct` or the previous attempt; re-point right before the waited initiation.
        // Sending one initiation per attempt keeps the previous attempt's initiation in the
        // engine's two-slot history so a late first reply (e.g. a 1-2 s radio wake) still
        // completes the proof (#580, J1716).
        if !point_at(device, &key, endpoint).await {
            return false;
        }
        match tokio::time::timeout(ATTEMPT, device.rehandshake(&key)).await {
            Ok(Ok(())) => {
                let confirmed = device
                    .read(async |read| read.peers().await)
                    .await
                    .into_iter()
                    .find(|peer| peer.peer.public_key == key)
                    .and_then(|peer| peer.stats.confirmed_endpoint);
                if confirmed.map(canonical) == Some(canonical(endpoint)) {
                    return true;
                }
                // sleep: let relayed data that is still in flight drain before asking again.
                tokio::time::sleep(pause).await;
                pause = pause.saturating_mul(2);
            }
            Ok(Err(_)) => return false,
            Err(_) => {}
        }
    }
}

/// Unit tests for [`HeldReplies`]; the workers' tests cover the proof on a real engine.
#[cfg(test)]
mod tests {
    use super::*;

    /// A source is held once per guard, in its canonical form, and released with the last one.
    #[test]
    fn a_source_is_held_until_its_last_proof_ends() {
        let held = Arc::new(HeldReplies::default());
        let shim = SocketAddr::from(([127, 0, 0, 1], 4100));
        let mapped = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 4100));
        let other = SocketAddr::from(([127, 0, 0, 1], 4101));
        assert!(!held.holds(shim));
        let first = held.hold(shim);
        let second = held.hold(mapped);
        assert!(held.holds(shim) && held.holds(mapped));
        assert!(!held.holds(other));
        drop(first);
        assert!(held.holds(shim));
        drop(second);
        assert!(!held.holds(shim));
    }
}
