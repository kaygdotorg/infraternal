//! Hosts follow the keeper's chain after every commit, not only when they link (#801 L1
//! slice d).
//!
//! A host never asks for the roster: the server offers it `roster.sync`. Before slice d it
//! did so only when a host linked, when the server's own host restarted, and when genesis
//! installed the keeper. So a host joined by link stayed refused by every peer gate that had
//! verified the roster before its `AddMachine`, the server's own host included, until that
//! host linked again. These tests stand in for a host on a local socket and check what it is
//! offered, and when.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use infraternal_roster::keeper::{Keeper, TrustedClock};
use infraternal_roster::{
    AccountId, CompositeKey, DeploymentId, GenesisBuilder, HeadTuple, InstallMode, InstallationId,
    LocalAdminKey, MachineKind, MachineRecord, Operation, Role, RoleKey, propose, prove_possession,
};
use serde_json::Value;

use super::join_keys::{JoinKeys, KeeperSlot, RosterFeed};
use crate::embedded::EmbeddedAgent;
use crate::remote_runtime::roster_call_tests::agent_peer_with_replies;

/// How long a test waits for an offer it expects. Generous: nothing here sleeps.
const WAIT: Duration = Duration::from_secs(5);

/// A clock with no trusted wall time: ordering reads only monotonic time.
struct NoWall;

impl TrustedClock for NoWall {
    fn now(&self) -> Option<u64> {
        None
    }
}

/// A one-admin deployment with its keeper in a private folder.
struct Deployment {
    /// The admin who signs every change.
    admin: LocalAdminKey,
    /// The deployment ID.
    id: DeploymentId,
    /// Holds the keeper folder until the test ends.
    _storage: infraternal_test_support::SocketTempDir,
}

impl Deployment {
    /// A new deployment and its keeper, not yet in any slot.
    fn new(seed: u8) -> (Self, Keeper) {
        let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
        let role = RoleKey::generate().unwrap();
        let id = DeploymentId([seed; 32]);
        let builder = GenesisBuilder::new(id)
            .admin(admin.record())
            .delegation(role.delegation(Role::Keeper, 0));
        let pin = builder.pin().unwrap();
        let genesis = builder.sign(&[&admin], &role).unwrap().to_bytes();
        let storage = infraternal_test_support::SocketTempDir::new("roster-follow").unwrap();
        let keeper = Keeper::create(storage.path().join("keeper"), &genesis, &pin, role).unwrap();
        let deployment = Self {
            admin,
            id,
            _storage: storage,
        };
        (deployment, keeper)
    }

    /// Commit one host joining with `wireguard_key`, as a join-link approval does, through
    /// the same lock every commit path takes.
    fn join_host(&self, keys: &JoinKeys, id: u8, wireguard_key: [u8; 32]) {
        self.join(keys, InstallationId([id; 16]), wireguard_key);
    }

    /// [`Self::join_host`] for any installation ID.
    fn join(&self, keys: &JoinKeys, installation_id: InstallationId, wireguard_key: [u8; 32]) {
        let secret = infraternal_sig::SecretKey::generate().unwrap();
        let op = Operation::AddMachine(MachineRecord {
            installation_id,
            owner: self.admin.record().account_id,
            identity_key: CompositeKey::from_public(secret.public_key()),
            wireguard_key: Some(wireguard_key),
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: Vec::new(),
        });
        let proof = prove_possession(&self.id, &op, &secret).unwrap();
        keys.with_keeper(|keeper| {
            let proposal = propose(&keeper.view(), op, &self.admin, Some(proof)).unwrap();
            keeper.order(&proposal.to_bytes(), &NoWall).unwrap();
        });
    }

    /// Commit the removal of host `id`, signed by the admin, through the same lock.
    fn remove_host(&self, keys: &JoinKeys, id: u8) {
        self.remove(keys, InstallationId([id; 16]));
    }

    /// [`Self::remove_host`] for any installation ID.
    fn remove(&self, keys: &JoinKeys, installation_id: InstallationId) {
        let op = Operation::RemoveMachine(installation_id);
        keys.with_keeper(|keeper| {
            let proposal = propose(&keeper.view(), op, &self.admin, None).unwrap();
            keeper.order(&proposal.to_bytes(), &NoWall).unwrap();
        });
    }
}

/// A stand-in host on a local socket. It records the generation of every `roster.sync` head
/// it is offered and every other action by name, and answers `reply(action)`.
struct StandIn {
    /// The server's end.
    agent: EmbeddedAgent,
    /// What the host was offered, in order: `sync:<generation>` or the action name.
    seen: tokio::sync::mpsc::UnboundedReceiver<String>,
    /// The host task.
    task: tokio::task::JoinHandle<()>,
}

impl StandIn {
    /// A host that answers `reply(action)`.
    fn new(reply: fn(&str) -> &'static [u8]) -> Self {
        Self::answering(move |action, _| reply(action))
    }

    /// A host that answers `answer(action, input)`.
    fn answering(mut answer: impl FnMut(&str, &[u8]) -> &'static [u8] + Send + 'static) -> Self {
        let (socket, peer) = tokio::net::UnixStream::pair().unwrap();
        let (calls, _) = tokio::sync::mpsc::unbounded_channel();
        let (offers, seen) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(agent_peer_with_replies(
            peer,
            calls,
            move |action, input| {
                let offer = if action == "roster.sync" {
                    let input: Value = serde_json::from_slice(input).unwrap();
                    let head = STANDARD.decode(input["head"].as_str().unwrap()).unwrap();
                    format!("sync:{}", HeadTuple::from_bytes(&head).unwrap().generation)
                } else {
                    action.to_owned()
                };
                let _ = offers.send(offer);
                answer(action, input)
            },
        ));
        Self {
            agent: EmbeddedAgent::from_test_socket(socket),
            seen,
            task,
        }
    }

    /// The next thing this host was offered, or a failure naming `what` after [`WAIT`].
    async fn next(&mut self, what: &str) -> String {
        tokio::time::timeout(WAIT, self.seen.recv())
            .await
            .unwrap_or_else(|_| panic!("the host was never offered {what}"))
            .unwrap()
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A host whose roster is current: `{}` has no `after`, so one offer per head.
fn current(_: &str) -> &'static [u8] {
    b"{}"
}

/// The feed wakes on a commit and only on a commit: taking the lock to read moves nothing.
/// A keeper that never announced its commits would leave every follower asleep.
#[tokio::test]
async fn the_feed_wakes_on_a_commit_and_not_on_a_read() {
    let (deployment, keeper) = Deployment::new(41);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    let mut changes = feed.changes();
    let keys = slot.get().unwrap();

    let head = keys.with_keeper(|keeper| keeper.head());
    assert_eq!(head.generation, 0);
    assert!(!changes.has_changed().unwrap(), "a read woke the followers");

    deployment.join_host(keys, 7, [0x22; 32]);
    assert!(changes.has_changed().unwrap(), "a commit did not wake them");
    changes.borrow_and_update();
    assert_eq!(feed.head().await.unwrap().generation, 1);
}

/// The server's own host is offered the new head right after a join commits, without
/// restarting or relinking. Before slice d its follower woke only on keeper install and
/// agent restart, so it kept refusing the new host.
#[tokio::test]
async fn the_server_host_is_offered_each_commit() {
    let (deployment, keeper) = Deployment::new(42);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    let mut host = StandIn::new(current);
    let follower = tokio::spawn(crate::remote_runtime::sync_embedded_roster(
        &host.agent,
        feed,
        None,
    ));
    assert_eq!(host.next("the head at start").await, "sync:0");

    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    assert_eq!(host.next("the head after a join").await, "sync:1");
    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    assert_eq!(host.next("the head after a second join").await, "sync:2");
    follower.abort();
}

/// A connected host is offered the new head after every commit and when it links again, and
/// its follower ends once the server forgets the host. Before slice d a linked host saw the
/// chain only when it linked. The host is a roster member from the start: a host the roster
/// does not list is offered nothing.
#[tokio::test]
async fn a_connected_host_is_offered_each_commit_and_each_relink() {
    let (deployment, keeper) = Deployment::new(43);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    let mut host = StandIn::new(current);
    let (entry, relinked) = tokio::sync::watch::channel(uuid::Uuid::nil());
    let follower = tokio::spawn(crate::remote_runtime::follow_host_roster(
        host.agent.downgrade(),
        feed.clone(),
        InstallationId([7; 16]),
        relinked,
    ));
    assert_eq!(host.next("the head when it links").await, "sync:1");

    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    assert_eq!(host.next("the head after a join").await, "sync:2");
    entry.send_replace(uuid::Uuid::new_v4());
    assert_eq!(host.next("the head after it linked again").await, "sync:2");

    drop(entry);
    tokio::time::timeout(WAIT, follower)
        .await
        .expect("the follower outlived its host")
        .unwrap();
}

/// One answer from [`timed_host`]: the reply, or `None` for no answer.
type Answer = std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<u8>>> + Send>>;

/// A stand-in host as a plain function of its input, for tests on the paused clock: it waits
/// `delay` before each answer and then answers `{"after": n}` when `answer(call number)` is
/// `Some(n)` (it is behind), else `{}` (it is current). It counts the calls and sends the
/// offered head's generation on `offers`.
fn timed_host(
    delay: Duration,
    answer: fn(u64) -> Option<u64>,
    calls: Arc<Mutex<u64>>,
    offers: tokio::sync::mpsc::UnboundedSender<u64>,
) -> impl FnMut(Vec<u8>) -> Answer {
    move |input| {
        let input: Value = serde_json::from_slice(&input).unwrap();
        let head = STANDARD.decode(input["head"].as_str().unwrap()).unwrap();
        let _ = offers.send(HeadTuple::from_bytes(&head).unwrap().generation);
        let call = {
            let mut calls = calls.lock().unwrap();
            *calls += 1;
            *calls
        };
        Box::pin(async move {
            // sleep: the stand-in host's answer time, on the paused test clock (no real wait).
            tokio::time::sleep(delay).await;
            let reply = match answer(call) {
                Some(after) => serde_json::json!({ "after": after }),
                None => serde_json::json!({}),
            };
            Some(serde_json::to_vec(&reply).unwrap())
        })
    }
}

/// The generation of the next head offered on `seen`, or a failure after [`WAIT`]. On the
/// paused clock an offer that never comes fails the test instead of hanging it.
async fn offered(seen: &mut tokio::sync::mpsc::UnboundedReceiver<u64>) -> u64 {
    tokio::time::timeout(WAIT, seen.recv())
        .await
        .expect("the host was never offered a head")
        .unwrap()
}

/// A host that answers every call just before the per-call timeout and never moves forward
/// gets two calls, not 513, and delays no other host: a second host is offered each commit at
/// once while the first one stalls.
#[tokio::test(start_paused = true)]
async fn a_stalling_host_delays_only_itself() {
    let (deployment, keeper) = Deployment::new(44);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    // Both hosts are members before their followers start: a host the roster does not list is
    // offered nothing, and waiting for its offer would never end.
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    let just_under = Duration::from_millis(9_900);

    let stalled_calls = Arc::new(Mutex::new(0));
    let (stalled_offers, mut stalled_seen) = tokio::sync::mpsc::unbounded_channel();
    let (_stalled_entry, relinked) = tokio::sync::watch::channel(uuid::Uuid::nil());
    let stalled = tokio::spawn({
        let feed = feed.clone();
        let calls = Arc::clone(&stalled_calls);
        async move {
            crate::remote_runtime::follow_roster(
                &feed,
                InstallationId([7; 16]),
                relinked,
                timed_host(just_under, |_| Some(0), calls, stalled_offers),
            )
            .await;
        }
    });

    let (good_offers, mut good_seen) = tokio::sync::mpsc::unbounded_channel();
    let (_good_entry, relinked) = tokio::sync::watch::channel(uuid::Uuid::nil());
    let good = tokio::spawn({
        let feed = feed.clone();
        async move {
            crate::remote_runtime::follow_roster(
                &feed,
                InstallationId([8; 16]),
                relinked,
                timed_host(
                    Duration::ZERO,
                    |_| None,
                    Arc::new(Mutex::new(0)),
                    good_offers,
                ),
            )
            .await;
        }
    });
    assert_eq!(offered(&mut stalled_seen).await, 2);
    assert_eq!(offered(&mut good_seen).await, 2);

    // The stalling host is still inside its first call; the other host is offered the next
    // commit right away.
    let started = tokio::time::Instant::now();
    deployment.join_host(slot.get().unwrap(), 9, [0x44; 32]);
    assert_eq!(offered(&mut good_seen).await, 3);
    assert!(
        started.elapsed() < just_under,
        "a stalling host delayed another"
    );

    // Each catch-up asks for the change after generation 0 twice and then ends: one for the
    // first head, one for the head after the commit above, then the host is left alone. Without
    // the progress check it would still be asking, one call every 9.9 s.
    // sleep: on the paused clock, until both catch-ups would have ended (no real wait).
    tokio::time::sleep(just_under * 11 / 2).await;
    assert_eq!(
        *stalled_calls.lock().unwrap(),
        4,
        "a host that never moved forward kept its catch-up"
    );
    stalled.abort();
    good.abort();
}

/// A host that does move forward, one change per call just before each call's timeout,
/// still has its whole catch-up cut at `ROSTER_CATCH_UP` (a minute), not 513 calls.
#[tokio::test(start_paused = true)]
async fn a_slow_host_catch_up_is_bounded_in_time() {
    let (deployment, keeper) = Deployment::new(45);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    for id in 0..20 {
        deployment.join_host(slot.get().unwrap(), 10 + id, [20 + id; 32]);
    }
    let calls = Arc::new(Mutex::new(0));
    let (offers, _seen) = tokio::sync::mpsc::unbounded_channel();
    let started = tokio::time::Instant::now();
    let made = crate::remote_runtime::sync_roster_steps(
        &feed,
        timed_host(
            Duration::from_millis(9_900),
            |call| Some(call - 1),
            Arc::clone(&calls),
            offers,
        ),
    )
    .await;
    assert!(made <= 7, "{made} calls ran past the catch-up bound");
    assert!(started.elapsed() <= Duration::from_secs(61));
}

/// A host the roster does not list is offered nothing, not even the head, however often the
/// keeper commits: the transport may still admit it on a legacy authority, but the signed
/// chain names every machine and key. Once it is listed, it is offered
/// the head at once.
///
/// On the paused clock, each `settle` returns only once the follower has finished its round,
/// its keeper read included (a blocking task holds the clock), and waits again. So the rounds
/// at generations 0 and 1 run while the host is outside the roster: a follower that offered
/// the chain to anyone would offer generation 0 first.
#[tokio::test(start_paused = true)]
async fn a_host_missing_from_the_roster_is_offered_nothing() {
    let (deployment, keeper) = Deployment::new(46);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    let (offers, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let (entry, relinked) = tokio::sync::watch::channel(uuid::Uuid::nil());
    let follower = tokio::spawn({
        let feed = feed.clone();
        async move {
            crate::remote_runtime::follow_roster(
                &feed,
                InstallationId([9; 16]),
                relinked,
                timed_host(Duration::ZERO, |_| None, Arc::new(Mutex::new(0)), offers),
            )
            .await;
        }
    });
    settle().await;
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    settle().await;
    entry.send_replace(uuid::Uuid::new_v4());
    settle().await;
    assert!(
        seen.try_recv().is_err(),
        "a host outside the roster was offered the chain"
    );

    deployment.join_host(slot.get().unwrap(), 9, [0x99; 32]);
    assert_eq!(offered(&mut seen).await, 2);
    follower.abort();
}

/// Let every task finish what it can, on the paused clock: the sleep ends only when no task
/// can run and no blocking task is in flight.
async fn settle() {
    // sleep: on the paused clock, the point where every follower has gone idle (no real wait).
    tokio::time::sleep(Duration::from_secs(1)).await;
}

/// The mesh catch-up before a configuration and a rotation offer nothing to a host the roster
/// does not list, and the configuration still goes on; a listed host is caught up first.
#[cfg(feature = "mesh")]
#[tokio::test]
async fn the_mesh_catch_up_offers_nothing_to_a_host_missing_from_the_roster() {
    let (deployment, keeper) = Deployment::new(47);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);

    let mut outsider = StandIn::new(current);
    let channel =
        crate::roster_rotation::Channel::new(feed.clone(), uuid::Uuid::from_bytes([9; 16]));
    assert_eq!(
        channel.before_call(&outsider.agent, "mesh.configure").await,
        Ok(())
    );
    assert_eq!(
        channel
            .before_call(&outsider.agent, "mesh.rotation.commit")
            .await,
        Ok(())
    );
    tokio::task::yield_now().await;
    assert!(
        outsider.seen.try_recv().is_err(),
        "a host outside the roster was offered the chain"
    );

    let mut member = StandIn::new(current);
    let channel = crate::roster_rotation::Channel::new(feed, uuid::Uuid::from_bytes([7; 16]));
    let _ = channel.before_call(&member.agent, "mesh.configure").await;
    assert_eq!(
        member.next("the head before its configuration").await,
        "sync:1"
    );
}

/// A removed host takes no mesh configuration and orders no rotation while its transport
/// authority lasts, and the refusal offers it nothing of the chain: before, the catch-up
/// skipped it like a legacy host and the configuration went on.
#[cfg(feature = "mesh")]
#[tokio::test]
async fn a_removed_host_takes_no_mesh_configuration() {
    let (deployment, keeper) = Deployment::new(52);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    deployment.remove_host(slot.get().unwrap(), 7);

    let mut removed = StandIn::new(current);
    let channel = crate::roster_rotation::Channel::new(feed, uuid::Uuid::from_bytes([7; 16]));
    assert_eq!(
        channel.before_call(&removed.agent, "mesh.configure").await,
        Err("Node was removed from the roster.")
    );
    assert_eq!(
        channel
            .before_call(&removed.agent, "mesh.rotation.commit")
            .await,
        Err("Node was removed from the roster.")
    );
    tokio::task::yield_now().await;
    assert!(
        removed.seen.try_recv().is_err(),
        "the mesh catch-up offered a removed host the chain"
    );
}

/// A keeper that cannot be read refuses mesh work for a removed host instead of reading as "no
/// keeper": before, a poisoned keeper lock or a failed blocking read came back as no keeper,
/// the fence let the call through as for a legacy deployment, and a removed host took its mesh
/// configuration. The feed offers that host nothing either.
#[cfg(feature = "mesh")]
#[tokio::test]
async fn an_unreadable_keeper_gives_a_removed_host_no_mesh_configuration() {
    let (deployment, keeper) = Deployment::new(56);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    deployment.remove_host(slot.get().unwrap(), 7);
    slot.get().unwrap().poison();

    let removed_id = uuid::Uuid::from_bytes([7; 16]);
    assert_eq!(
        feed.standing(InstallationId(removed_id.into_bytes())).await,
        Some(super::join_keys::Standing::Unreadable)
    );
    let mut removed = StandIn::new(current);
    let channel = crate::roster_rotation::Channel::new(feed.clone(), removed_id);
    assert_eq!(
        channel.before_call(&removed.agent, "mesh.configure").await,
        Err("The roster could not be read.")
    );
    assert_eq!(
        channel
            .before_call(&removed.agent, "mesh.rotation.commit")
            .await,
        Err("The roster could not be read.")
    );
    assert_eq!(
        feed.head_for_host(InstallationId(removed_id.into_bytes()))
            .await,
        None
    );
    tokio::task::yield_now().await;
    assert!(
        removed.seen.try_recv().is_err(),
        "a removed host was offered the chain from an unreadable keeper"
    );
}

/// A host whose roster is current with whatever head it is offered: it acknowledges that head.
/// Each answer is leaked, a few bytes per call, because the test socket answers with static
/// bytes.
#[cfg(feature = "mesh")]
fn acknowledging(action: &str, input: &[u8]) -> &'static [u8] {
    if action != "roster.sync" {
        return b"{}";
    }
    let input: Value = serde_json::from_slice(input).unwrap();
    let reply = serde_json::json!({ "head": input["head"] }).to_string();
    Box::leak(reply.into_bytes().into_boxed_slice())
}

/// A join moves the mesh fence, not only a rotation: after a host joins, the next
/// configuration to an already configured peer first catches that peer up to the new head.
/// Before, the fence was the newest rotation, so the peer received a view naming the new host
/// before its roster listed it; its gate dropped the host and nothing added it back.
#[cfg(feature = "mesh")]
#[tokio::test]
async fn a_join_moves_the_mesh_fence() {
    let (deployment, keeper) = Deployment::new(48);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    let mut peer = StandIn::answering(acknowledging);
    let channel = crate::roster_rotation::Channel::new(feed, uuid::Uuid::from_bytes([7; 16]));

    assert_eq!(
        channel.before_call(&peer.agent, "mesh.configure").await,
        Ok(())
    );
    assert_eq!(peer.next("the head before its first view").await, "sync:1");
    assert_eq!(
        channel.before_call(&peer.agent, "mesh.configure").await,
        Ok(())
    );
    tokio::task::yield_now().await;
    assert!(
        peer.seen.try_recv().is_err(),
        "an unchanged head was offered again"
    );

    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    assert_eq!(
        channel.before_call(&peer.agent, "mesh.configure").await,
        Ok(())
    );
    assert_eq!(
        peer.next("the head after a join, before the next view")
            .await,
        "sync:2"
    );
}

/// One `roster.sync` call as a removed host saw it: the generation of the head it was offered,
/// and of the change the call carried, if any.
type Offered = (u64, Option<u64>);

/// A host that starts at generation `from` and then claims each change it is sent, so it keeps
/// asking for the next change, past any head it is offered. It records what each call carried
/// on `offers`. Only the server's cap ends its catch-up.
fn greedy_host(
    from: u64,
    offers: tokio::sync::mpsc::UnboundedSender<Offered>,
) -> impl FnMut(Vec<u8>) -> Answer {
    move |input| {
        let input: Value = serde_json::from_slice(&input).unwrap();
        let head = STANDARD.decode(input["head"].as_str().unwrap()).unwrap();
        let head = HeadTuple::from_bytes(&head).unwrap().generation;
        let change = input["change"].as_str().map(|change| {
            let bytes = STANDARD.decode(change).unwrap();
            infraternal_roster::Delta::from_bytes(&bytes)
                .unwrap()
                .header
                .generation
        });
        let _ = offers.send((head, change));
        let after = change.unwrap_or(from);
        Box::pin(async move {
            Some(serde_json::to_vec(&serde_json::json!({ "after": after })).unwrap())
        })
    }
}

/// Every call the host saw, in order, until it has seen nothing new for a moment.
async fn drained(seen: &mut tokio::sync::mpsc::UnboundedReceiver<Offered>) -> Vec<Offered> {
    let mut calls = Vec::new();
    while let Ok(Some(call)) = tokio::time::timeout(Duration::from_millis(200), seen.recv()).await {
        calls.push(call);
    }
    calls
}

/// A linked host that is removed is offered the commit that removes it, so it can verify its
/// own signed removal and uninstall itself (D522, #965), and then nothing past it: a join
/// after the removal is never offered, however far the host asks.
#[tokio::test]
async fn a_removed_host_is_offered_its_own_removal_and_nothing_after() {
    let (deployment, keeper) = Deployment::new(49);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 9, [0x99; 32]);
    let (offers, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let (_entry, relinked) = tokio::sync::watch::channel(uuid::Uuid::nil());
    let follower = tokio::spawn({
        let feed = feed.clone();
        async move {
            crate::remote_runtime::follow_roster(
                &feed,
                InstallationId([9; 16]),
                relinked,
                greedy_host(0, offers),
            )
            .await;
        }
    });
    // A member: offered the head (generation 1) and its one change.
    assert_eq!(drained(&mut seen).await, vec![(1, None), (1, Some(1))]);

    deployment.remove_host(slot.get().unwrap(), 9);
    assert_eq!(
        drained(&mut seen).await,
        vec![(2, None), (2, Some(1)), (2, Some(2))],
        "the removed host was not offered exactly the chain up to its own removal"
    );

    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    let later = drained(&mut seen).await;
    assert!(
        later
            .iter()
            .all(|&(head, change)| head == 2 && change <= Some(2)),
        "a removed host was offered a commit after its removal: {later:?}"
    );
    follower.abort();
}

/// A host removed before the server ever offered it anything (it was offline, and comes back
/// on its cleanup link) is offered the chain up to its own removal and not the commits after
/// it, through the same rule as a linked host.
#[tokio::test]
async fn a_host_removed_earlier_is_offered_only_up_to_its_removal() {
    let (deployment, keeper) = Deployment::new(50);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 9, [0x99; 32]);
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    deployment.remove_host(slot.get().unwrap(), 9);
    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    deployment.remove_host(slot.get().unwrap(), 7);

    let (offers, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let calls = crate::remote_runtime::sync_host_roster(
        &feed,
        InstallationId([9; 16]),
        None,
        greedy_host(0, offers),
    )
    .await
    .calls;
    assert_eq!(calls, 4);
    assert_eq!(
        drained(&mut seen).await,
        vec![(3, None), (3, Some(1)), (3, Some(2)), (3, Some(3))],
        "a host removed earlier was not offered exactly the chain up to its own removal"
    );

    // A host the roster never listed is still offered nothing.
    let (offers, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let calls = crate::remote_runtime::sync_host_roster(
        &feed,
        InstallationId([5; 16]),
        None,
        greedy_host(0, offers),
    )
    .await
    .calls;
    assert_eq!(calls, 0);
    assert!(
        seen.try_recv().is_err(),
        "a host never listed was offered the chain"
    );
}

/// #965 B4: a host that went offline at generation 1 misses several commits, is removed while
/// away, and comes back after one more commit. It is caught up from where it stopped through
/// every commit up to and including its own removal, and is offered nothing after it.
#[tokio::test]
async fn an_offline_host_removed_while_away_gets_every_commit_up_to_its_removal() {
    let (deployment, keeper) = Deployment::new(51);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 9, [0x99; 32]);
    // The host is offline from here on: generations 2 to 4 are joins it never saw.
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    deployment.join_host(slot.get().unwrap(), 6, [0x44; 32]);
    deployment.remove_host(slot.get().unwrap(), 9);
    deployment.join_host(slot.get().unwrap(), 5, [0x55; 32]);

    let (offers, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let calls = crate::remote_runtime::sync_host_roster(
        &feed,
        InstallationId([9; 16]),
        None,
        greedy_host(1, offers),
    )
    .await
    .calls;
    assert_eq!(calls, 5);
    assert_eq!(
        drained(&mut seen).await,
        vec![
            (5, None),
            (5, Some(2)),
            (5, Some(3)),
            (5, Some(4)),
            (5, Some(5))
        ],
        "the host back from offline was not offered every commit up to its own removal"
    );
}

/// A removed host's removal is looked up once, not on every commit: a later commit, a second
/// lookup and the host's next round all read the kept head instead of walking the keeper's
/// changes again under its lock.
#[tokio::test]
async fn a_removal_is_looked_up_once() {
    let (deployment, keeper) = Deployment::new(53);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 9, [0x99; 32]);
    deployment.remove_host(slot.get().unwrap(), 9);
    let removed = InstallationId([9; 16]);
    let first = feed.head_for_host(removed).await.unwrap();
    assert_eq!(first.generation, 2);
    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    assert_eq!(feed.head_for_host(removed).await, Some(first));
    assert_eq!(feed.head_for_host(removed).await, Some(first));
    assert_eq!(slot.removal_walks(), 1, "the removal was looked up again");
}

/// The kept removal heads are bounded: past the bound the head found longest ago is dropped,
/// and a lookup of that host walks the keeper's changes again and still finds its own removal.
/// Before, every removed host was kept for the life of the server.
#[tokio::test]
async fn kept_removal_heads_are_bounded_and_a_dropped_one_is_found_again() {
    let (deployment, keeper) = Deployment::new(57);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    slot.limit_removal_heads(2);
    for host in [7, 8, 9] {
        deployment.join_host(slot.get().unwrap(), host, [host; 32]);
    }
    for host in [7, 8, 9] {
        deployment.remove_host(slot.get().unwrap(), host);
    }
    let mut heads = Vec::new();
    for host in [7, 8, 9] {
        heads.push(
            feed.head_for_host(InstallationId([host; 16]))
                .await
                .unwrap(),
        );
    }
    // Joins are generations 1 to 3, and each removal the next one.
    let generations: Vec<u64> = heads.iter().map(|head| head.generation).collect();
    assert_eq!(generations, [4, 5, 6]);
    assert_eq!(slot.removal_walks(), 3);
    assert_eq!(
        slot.removal_heads_kept(),
        2,
        "more heads kept than the bound"
    );

    // 7 was dropped: it is walked again and still gets its own removal, never the head.
    assert_eq!(
        feed.head_for_host(InstallationId([7; 16])).await,
        Some(heads[0])
    );
    assert_eq!(slot.removal_walks(), 4);
    assert_eq!(
        slot.removal_heads_kept(),
        2,
        "more heads kept than the bound"
    );
    // 9 is still kept.
    assert_eq!(
        feed.head_for_host(InstallationId([9; 16])).await,
        Some(heads[2])
    );
    assert_eq!(slot.removal_walks(), 4, "a kept head was walked again");
}

/// A roster keeper for tests outside `auth`, and what keeps its folder alive.
pub(crate) struct RemovedRoster {
    /// The feed over the keeper.
    pub(crate) feed: RosterFeed,
    /// Holds the keeper folder until the test ends.
    _deployment: Deployment,
}

/// A keeper whose roster lists `host` among other hosts and then removes it, with one more
/// join after the removal: generation 2 adds `host`, 4 removes it, 5 is past its removal.
/// `host` joins at generation 2, so a host that went offline right after joining is at 2.
pub(crate) fn roster_that_removed(host: uuid::Uuid) -> RemovedRoster {
    let (deployment, keeper) = Deployment::new(54);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let keys = slot.get().unwrap();
    let host = InstallationId(host.into_bytes());
    deployment.join_host(keys, 7, [0x22; 32]);
    deployment.join(keys, host, [0x99; 32]);
    deployment.join_host(keys, 8, [0x33; 32]);
    deployment.remove(keys, host);
    deployment.join_host(keys, 6, [0x44; 32]);
    RemovedRoster {
        feed: RosterFeed::over(slot),
        _deployment: deployment,
    }
}

/// A host that keeps taking changes, one just before each call's timeout, is cut at the
/// minute bound and then goes on at once: it reaches the head with no further commit or relink,
/// so a revocation committed last is not left waiting for some later commit.
#[tokio::test(start_paused = true)]
async fn a_slow_host_still_moving_is_caught_up_without_another_commit() {
    let (deployment, keeper) = Deployment::new(55);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 9, [0x99; 32]);
    for id in 0..20 {
        deployment.join_host(slot.get().unwrap(), 10 + id, [20 + id; 32]);
    }
    let calls = Arc::new(Mutex::new(0));
    let (offers, _seen) = tokio::sync::mpsc::unbounded_channel();
    let (_entry, relinked) = tokio::sync::watch::channel(uuid::Uuid::nil());
    let follower = tokio::spawn({
        let feed = feed.clone();
        let calls = Arc::clone(&calls);
        async move {
            crate::remote_runtime::follow_roster(
                &feed,
                InstallationId([9; 16]),
                relinked,
                timed_host(
                    Duration::from_millis(9_900),
                    |call| Some(call - 1),
                    calls,
                    offers,
                ),
            )
            .await;
        }
    });
    // The host needs 22 calls of 9.9 s, cut into exchanges of six calls at a minute: going on
    // at once, its last answer comes at 217.8 s. A 10 s wait after each cut would push that past
    // 240 s.
    // sleep: on the paused clock, until just after a catch-up that goes on at once (no real wait).
    tokio::time::sleep(Duration::from_secs(230)).await;
    // The head is generation 21; the host asks for the change after 0, 1, ... and the
    // exchange ends when it claims 21. Cut at a minute, it would stop near 7 calls.
    assert_eq!(
        *calls.lock().unwrap(),
        22,
        "a host still moving was left behind until the next commit"
    );
    follower.abort();
}

/// A stand-in host that, like the infraternal agent, works on one roster call at a time: it
/// takes a fixed time to verify each change, goes on with it when the server stops waiting, and
/// refuses every call that arrives meanwhile ([`busy_host`]).
#[derive(Debug, Default)]
struct BusyHost {
    /// The generation the host holds, not counting the change it is working on.
    at: u64,
    /// The change it is verifying and when it is done with it.
    working: Option<(u64, tokio::time::Instant)>,
    /// Calls it refused because it was working.
    refused: u64,
    /// Answers the server stopped waiting for.
    dropped: u64,
    /// The changes it started to verify, by generation, in order.
    taken: Vec<u64>,
    /// Every `roster.sync` call it was sent.
    calls: u64,
    /// When each call arrived, on the paused clock.
    call_times: Vec<tokio::time::Instant>,
    /// When the follower started ([`follow_a_busy_host`]).
    began: Option<tokio::time::Instant>,
    /// A change whose first call is turned away at once, as the server's full queue to the
    /// host or a busy refusal does, before the host sees it.
    turn_away: Option<u64>,
    /// A change whose first call is lost: the host never answers it and never takes the change,
    /// so only the server's call bound ends it.
    lose: Option<u64>,
}

impl BusyHost {
    /// A host at generation `at`, shared with the [`busy_host`] call that stands in for it.
    fn at(at: u64) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            at,
            ..Self::default()
        }))
    }

    /// Take in the change it was working on, if it is done with it by `now`.
    fn finish_due(&mut self, now: tokio::time::Instant) {
        if let Some((generation, done)) = self.working
            && now >= done
        {
            self.at = generation;
            self.working = None;
        }
    }
}

/// Counts an answer the server stopped waiting for in [`BusyHost::dropped`] when dropped
/// before it was given.
struct Pending(Option<Arc<Mutex<BusyHost>>>);

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(host) = self.0.take() {
            host.lock().unwrap().dropped += 1;
        }
    }
}

/// What a [`BusyHost`] at `at` answers when the head it was offered is generation `head`:
/// nothing more to ask for once it holds the head, else the change after `at`.
fn busy_reply(at: u64, head: u64) -> Vec<u8> {
    let reply = if at >= head {
        serde_json::json!({})
    } else {
        serde_json::json!({ "after": at })
    };
    serde_json::to_vec(&reply).unwrap()
}

/// The `roster.sync` call of `host`, offered heads at generation `head`: each change takes it
/// `slow` to verify, on the paused clock.
fn busy_host(
    slow: Duration,
    head: u64,
    host: Arc<Mutex<BusyHost>>,
) -> impl FnMut(Vec<u8>) -> Answer {
    move |input| {
        let input: Value = serde_json::from_slice(&input).unwrap();
        let change = input["change"].as_str().map(|change| {
            let bytes = STANDARD.decode(change).unwrap();
            infraternal_roster::Delta::from_bytes(&bytes)
                .unwrap()
                .header
                .generation
        });
        let now = tokio::time::Instant::now();
        let mut state = host.lock().unwrap();
        state.calls += 1;
        state.call_times.push(now);
        state.finish_due(now);
        if state.working.is_some() {
            state.refused += 1;
            return Box::pin(std::future::ready(None));
        }
        if change.is_some() && change == state.turn_away {
            state.turn_away = None;
            state.refused += 1;
            return Box::pin(std::future::ready(None));
        }
        if change.is_some() && change == state.lose {
            state.lose = None;
            let host = Arc::clone(&host);
            return Box::pin(async move {
                let _pending = Pending(Some(host));
                std::future::pending::<Option<Vec<u8>>>().await
            });
        }
        match change {
            Some(generation) if generation == state.at + 1 => {
                let done = now + slow;
                state.working = Some((generation, done));
                state.taken.push(generation);
                let host = Arc::clone(&host);
                Box::pin(async move {
                    let mut pending = Pending(Some(Arc::clone(&host)));
                    // Verifying the change takes the host `slow`.
                    // sleep: the host's verify time, on the paused test clock (no real wait).
                    tokio::time::sleep_until(done).await;
                    pending.0 = None;
                    let mut state = host.lock().unwrap();
                    state.finish_due(tokio::time::Instant::now());
                    Some(busy_reply(state.at, head))
                })
            }
            _ => Box::pin(std::future::ready(Some(busy_reply(state.at, head)))),
        }
    }
}

/// What else goes wrong in [`follow_a_busy_host`], besides the host's verify time.
#[derive(Debug, Default, Clone, Copy)]
struct Trouble {
    /// Another caller first runs one exchange with the host (as the mesh catch-up before a
    /// configuration does) and stops waiting for its call while the host is still verifying,
    /// so the follower starts against a host that is busy with a call that is not its own.
    preflight: bool,
    /// The first call carrying this change is turned away ([`BusyHost::turn_away`]).
    turn_away: Option<u64>,
    /// The first call carrying this change is lost ([`BusyHost::lose`]).
    lose: Option<u64>,
    /// From this long after the follower starts, every keeper read of a change takes two
    /// minutes, longer than a whole catch-up exchange.
    slow_reads_from: Option<Duration>,
}

/// A keeper whose head is generation 8, with host 9 joined at generation 1, six more hosts
/// joined after it and the first of them removed last (the revocation), and a follower for
/// host 9 whose `roster.sync` is a [`BusyHost`] at generation 1 that takes `verify_time` per
/// change, in a deployment whose ID is `id_byte` repeated.
/// Returns the host's state after ten minutes on the paused clock, with no commit or relink
/// after the follower starts. `trouble` adds what else goes wrong ([`Trouble`]).
async fn follow_a_busy_host(id_byte: u8, verify_time: Duration, trouble: Trouble) -> BusyHost {
    let (deployment, keeper) = Deployment::new(id_byte);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 9, [0x99; 32]);
    for id in 0..6 {
        deployment.join_host(slot.get().unwrap(), 10 + id, [20 + id; 32]);
    }
    deployment.remove_host(slot.get().unwrap(), 10);
    let host = BusyHost::at(1);
    host.lock().unwrap().turn_away = trouble.turn_away;
    host.lock().unwrap().lose = trouble.lose;
    if trouble.preflight {
        let head = feed.head().await.unwrap();
        let exchange = crate::remote_runtime::sync_roster_position(
            &feed,
            head,
            None,
            busy_host(verify_time, 8, Arc::clone(&host)),
        )
        .await;
        assert!(
            exchange.cancelled,
            "the preflight's call did not outlast its bound"
        );
    }
    let (_entry, relinked) = tokio::sync::watch::channel(uuid::Uuid::nil());
    host.lock().unwrap().began = Some(tokio::time::Instant::now());
    let follower = tokio::spawn({
        let host = Arc::clone(&host);
        async move {
            crate::remote_runtime::follow_roster(
                &feed,
                InstallationId([9; 16]),
                relinked,
                busy_host(verify_time, 8, host),
            )
            .await;
        }
    });
    let mut left = Duration::from_secs(600);
    if let Some(from) = trouble.slow_reads_from {
        // sleep: on the paused clock, until the keeper turns slow (no real wait).
        tokio::time::sleep(from).await;
        slot.slow_change_reads(Duration::from_secs(120));
        left -= from;
    }
    // Ten minutes is long past what the host needs to reach the head.
    // sleep: on the paused clock, until the catch-up is over (no real wait).
    tokio::time::sleep(left).await;
    follower.abort();
    let mut state = host.lock().unwrap();
    state.finish_due(tokio::time::Instant::now());
    std::mem::take(&mut *state)
}

/// A call starts only while a whole per-call timeout still fits before the minute bound, so
/// the bound never drops a call the host is still working on. A host taking 9.9 s per change
/// and seven changes behind passes the minute mid-catch-up: before, the call started at 59.4 s
/// was dropped at 60 s, the host was still busy with it, and the next call was refused.
#[tokio::test(start_paused = true)]
async fn a_call_starts_only_when_it_fits_before_the_catch_up_bound() {
    let host = follow_a_busy_host(58, Duration::from_millis(9_900), Trouble::default()).await;
    assert_eq!(host.at, 8, "the host was left behind");
    assert_eq!(
        host.dropped, 0,
        "the catch-up bound dropped a call the host was still working on"
    );
    assert_eq!(host.refused, 0, "a call reached a host still busy");
}

/// A host slower than the per-call timeout is still busy when the server stops waiting, and
/// refuses the next call. It still reaches the head, the revocation committed last included,
/// with no new commit: the follower waits for it and tries again instead of taking the busy
/// refusal for a stall and waiting for a commit that may never come.
#[tokio::test(start_paused = true)]
async fn a_host_busy_after_its_call_is_dropped_still_gets_the_revocation() {
    let host = follow_a_busy_host(59, Duration::from_secs(25), Trouble::default()).await;
    assert_eq!(host.at, 8, "a busy host was left without the head");
    assert!(host.dropped > 0, "no call outlasted the per-call timeout");
    assert!(host.refused > 0, "the host was never asked while busy");
}

/// A host cut at the minute bound that then asks for the same growing prefix again is not
/// followed into another exchange: each continuation must ask past every change asked for
/// before. Before, each exchange started over, so a host climbing the same six changes every
/// minute looked like one still moving and was called forever.
#[tokio::test(start_paused = true)]
async fn a_host_asking_for_the_same_prefix_again_is_not_followed_forever() {
    let (deployment, keeper) = Deployment::new(60);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 9, [0x99; 32]);
    for id in 0..20 {
        deployment.join_host(slot.get().unwrap(), 10 + id, [20 + id; 32]);
    }
    let calls = Arc::new(Mutex::new(0));
    let (offers, _seen) = tokio::sync::mpsc::unbounded_channel();
    let (_entry, relinked) = tokio::sync::watch::channel(uuid::Uuid::nil());
    let follower = tokio::spawn({
        let feed = feed.clone();
        let calls = Arc::clone(&calls);
        async move {
            crate::remote_runtime::follow_roster(
                &feed,
                InstallationId([9; 16]),
                relinked,
                // Six calls fit in a minute at 9.9 s each: the host climbs from 1 to 6, then
                // starts again from 1.
                timed_host(
                    Duration::from_millis(9_900),
                    |call| Some((call - 1) % 6 + 1),
                    calls,
                    offers,
                ),
            )
            .await;
        }
    });
    // Ten minutes of a follower that would otherwise call forever.
    // sleep: on the paused clock, until the catch-up is over (no real wait).
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(
        *calls.lock().unwrap(),
        7,
        "a host repeating its prefix kept its catch-up going"
    );
    follower.abort();
}

/// A follower whose host the server forgets mid-catch-up stops there: it neither goes on
/// after an exchange cut while the host was moving nor waits out a busy host. Before, a cut
/// exchange went on at once without looking at the entry.
#[tokio::test(start_paused = true)]
async fn a_forgotten_host_is_not_caught_up_any_further() {
    let (deployment, keeper) = Deployment::new(61);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    deployment.join_host(slot.get().unwrap(), 9, [0x99; 32]);
    for id in 0..20 {
        deployment.join_host(slot.get().unwrap(), 10 + id, [20 + id; 32]);
    }
    let calls = Arc::new(Mutex::new(0));
    let (offers, _seen) = tokio::sync::mpsc::unbounded_channel();
    let (entry, relinked) = tokio::sync::watch::channel(uuid::Uuid::nil());
    let follower = tokio::spawn({
        let feed = feed.clone();
        let calls = Arc::clone(&calls);
        async move {
            crate::remote_runtime::follow_roster(
                &feed,
                InstallationId([9; 16]),
                relinked,
                timed_host(
                    Duration::from_millis(9_900),
                    |call| Some(call - 1),
                    calls,
                    offers,
                ),
            )
            .await;
        }
    });
    // sleep: on the paused clock, into the first exchange, before it is cut (no real wait).
    tokio::time::sleep(Duration::from_secs(30)).await;
    drop(entry);
    // Long past the 22 calls a followed host would get.
    // sleep: on the paused clock, until the catch-up is over (no real wait).
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(
        *calls.lock().unwrap(),
        6,
        "a forgotten host was caught up further"
    );
    assert!(follower.is_finished(), "the follower outlived its host");
}

/// A change the host asks for just as the minute bound cuts the exchange, fetched but not yet
/// sent, is sent by the continuation. At 9.9 s per change the host asks for change 8 at
/// 59.4 s, and a call no longer fits. Before, that ask already raised the continuation's floor,
/// so when the host asked for change 8 again it read as no progress and the revocation
/// committed last was never sent.
#[tokio::test(start_paused = true)]
async fn a_change_asked_for_as_the_bound_cuts_is_sent_by_the_continuation() {
    let host = follow_a_busy_host(62, Duration::from_millis(9_900), Trouble::default()).await;
    assert_eq!(
        host.taken,
        [2, 3, 4, 5, 6, 7, 8],
        "each change once, up to the revocation"
    );
    assert_eq!(host.at, 8, "the revocation was never sent");
}

/// A host left busy by another caller's dropped call is still caught up: the follower takes
/// the host's turn right after a mesh catch-up gave up on its call, and the host refuses the
/// follower's first call because it is still verifying. Before, a first refusal with no
/// dropped call of the follower's own read as a stall, and the host waited for a commit that
/// may never come, with the revocation unread.
#[tokio::test(start_paused = true)]
async fn a_host_busy_with_another_callers_call_still_gets_the_revocation() {
    let trouble = Trouble {
        preflight: true,
        ..Trouble::default()
    };
    let host = follow_a_busy_host(63, Duration::from_secs(25), trouble).await;
    assert_eq!(
        host.at, 8,
        "a host busy with another caller's call was left behind"
    );
    assert!(host.refused > 0, "the follower never met the busy host");
}

/// A change whose call the host refuses is sent again when the host asks for it again. The
/// revocation's first call is turned away (the host was busy, or the server's queue to it was
/// full). Before, the floor rose as the call went out, so the host's repeated ask for the
/// change after 7 read as no progress and the revocation committed last was never delivered.
#[tokio::test(start_paused = true)]
async fn a_change_whose_call_was_refused_is_sent_again() {
    let trouble = Trouble {
        turn_away: Some(8),
        ..Trouble::default()
    };
    let host = follow_a_busy_host(64, Duration::from_secs(1), trouble).await;
    assert_eq!(
        host.refused, 1,
        "the revocation's call was never turned away"
    );
    assert_eq!(host.at, 8, "a refused revocation was never sent again");
}

/// A keeper too slow for the catch-up bound does not keep a follower calling every minute.
/// The first exchange delivers changes 2 to 7 and is cut; then every keeper read takes two
/// minutes. Each later exchange asks the host once, sees it ask for the change after 7 (past
/// the floor at 6), and is cut on the read with nothing delivered. Before, that ask alone made
/// the exchange count as moving, and the follower went on at once, forever. Now a cut that
/// delivered nothing waits like a busy host, three times at most: four more calls, then the
/// next commit.
#[tokio::test(start_paused = true)]
async fn a_keeper_too_slow_for_the_bound_stops_the_catch_up() {
    let trouble = Trouble {
        slow_reads_from: Some(Duration::from_secs(55)),
        ..Trouble::default()
    };
    let host = follow_a_busy_host(65, Duration::from_millis(9_900), trouble).await;
    assert_eq!(host.at, 7, "the keeper was not slow in time");
    assert_eq!(
        host.calls, 11,
        "exchanges cut with nothing delivered went on"
    );
}

/// A change whose call the server stopped waiting for, and that the host never took, is sent
/// again when the host asks for it again. The revocation's first call is lost on the way: the
/// host neither answers it nor applies it, so it still holds generation 7 and asks for the
/// change after 7 once more. A floor raised for the dropped call would read that repeat as no
/// progress, and the revocation committed last would never be delivered. The other stand-ins
/// always apply a change in the end, so they could not tell.
#[tokio::test(start_paused = true)]
async fn a_change_whose_call_was_lost_is_sent_again() {
    let trouble = Trouble {
        lose: Some(8),
        ..Trouble::default()
    };
    let host = follow_a_busy_host(66, Duration::from_secs(1), trouble).await;
    assert_eq!(host.dropped, 1, "the revocation's call was never lost");
    assert_eq!(host.taken, [2, 3, 4, 5, 6, 7, 8], "each change taken once");
    assert_eq!(host.at, 8, "a lost revocation was never sent again");
}

/// When a cut exchange is followed, on the paused clock: at once after a cut that delivered a
/// change, one call bound (10 s) later after a cut that delivered nothing. The first exchange
/// delivers changes 2 to 7 (a call at 0 s with nothing to verify, then one every 9.9 s) and is
/// cut at the minute on the slow read of change 8; the next exchange must call at 60 s, not
/// later. Each later exchange is cut on the read at its own minute with nothing delivered and
/// waits 10 s: calls at 130, 200 and 270 s, then no more. A count of calls or a total time
/// cannot tell one wrong 10 s wait from none.
#[tokio::test(start_paused = true)]
async fn a_cut_goes_on_at_once_only_after_a_delivery() {
    let trouble = Trouble {
        slow_reads_from: Some(Duration::from_secs(55)),
        ..Trouble::default()
    };
    let host = follow_a_busy_host(67, Duration::from_millis(9_900), trouble).await;
    let began = host.began.unwrap();
    let times: Vec<Duration> = host.call_times.iter().map(|time| *time - began).collect();
    let expected: Vec<Duration> = [
        0, 0, 9_900, 19_800, 29_700, 39_600, 49_500, 60_000, 130_000, 200_000, 270_000,
    ]
    .into_iter()
    .map(Duration::from_millis)
    .collect();
    assert_eq!(
        times, expected,
        "a continuation after a delivery waited, or one after none did not"
    );
}
