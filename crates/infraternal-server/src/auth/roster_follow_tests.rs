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
        let secret = infraternal_sig::SecretKey::generate().unwrap();
        let op = Operation::AddMachine(MachineRecord {
            installation_id: InstallationId([id; 16]),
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
                reply(action)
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
    ));
    assert_eq!(host.next("the head at start").await, "sync:0");

    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    assert_eq!(host.next("the head after a join").await, "sync:1");
    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    assert_eq!(host.next("the head after a second join").await, "sync:2");
    follower.abort();
}

/// Every connected host is offered the new head after a commit, once per round, and the
/// worker ends once the registry is gone. Before slice d a linked host saw the chain only
/// when it linked.
#[tokio::test]
async fn connected_hosts_are_offered_each_commit() {
    let (deployment, keeper) = Deployment::new(43);
    let slot = KeeperSlot::holding(JoinKeys::new(keeper));
    let feed = RosterFeed::over(Arc::clone(&slot));
    let mut first = StandIn::new(current);
    let mut second = StandIn::new(current);
    let registry = Arc::new(Mutex::new(Some(vec![
        first.agent.clone(),
        second.agent.clone(),
    ])));
    let listed = Arc::clone(&registry);
    let worker = tokio::spawn(crate::remote_runtime::push_roster_on_commit(
        feed.clone(),
        feed.changes(),
        move || {
            let hosts = listed.lock().unwrap().clone();
            async move { hosts }
        },
    ));
    tokio::task::yield_now().await;
    assert!(first.seen.try_recv().is_err(), "offered before any commit");

    deployment.join_host(slot.get().unwrap(), 7, [0x22; 32]);
    assert_eq!(first.next("the head after a join").await, "sync:1");
    assert_eq!(second.next("the head after a join").await, "sync:1");

    registry.lock().unwrap().take();
    deployment.join_host(slot.get().unwrap(), 8, [0x33; 32]);
    tokio::time::timeout(WAIT, worker)
        .await
        .expect("the worker outlived its registry")
        .unwrap();
}
