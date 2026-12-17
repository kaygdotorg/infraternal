//! Exercise the Linux rotation journal and switch gate with a real keeper.

use std::{os::unix::fs::DirBuilderExt as _, path::PathBuf};

use infraternal_plugin_mesh::peer_gate::PeerGate;
use infraternal_roster::{
    AccountId, Approver, GenesisPin, HostPin, InstallMode, InstallationId, LocalAdminKey,
    MachineKind, MachineRecord, Operation, RoleKey,
    keeper::{Keeper, KeeperError, TrustedClock},
    prove_possession,
    roles::ROTATION_MIN_INTERVAL_SECS,
    test_support::empty_genesis,
};

use super::*;

/// A constant clock so keeper interval and retry assertions run without waiting.
struct Clock(u64);

impl TrustedClock for Clock {
    /// Return the fixture's trusted Unix time.
    fn now(&self) -> Option<u64> {
        Some(self.0)
    }
}

/// The scheduled time of the first rotation.
const NOW: u64 = 1_000_000;

/// The key the host and its peering observer start on.
const OLD: [u8; 32] = [0x11; 32];

/// Each fixture takes its turn on the singleton retry state of an installed host.
static TESTS: Mutex<()> = Mutex::new(());

/// One installed host and a keeper. An observer pin can be reopened independently.
struct Fixture {
    /// Removed when the test ends.
    root: PathBuf,
    /// This host's on-disk identity.
    home: IdentityHome,
    /// The keeper that orders actual op 16.
    keeper: Keeper,
    /// The genesis anchor, needed to reopen the pin after simulated restart.
    genesis_pin: GenesisPin,
    /// The verified roster pin that the switching host uses.
    pin: HostPin,
}

impl Fixture {
    /// Admit this test host into a deployment with a real keeper: an empty genesis, then the
    /// keeper orders one admin-signed `AddMachine` change for the host (#1134 S0-a), and the
    /// host admits that roster with the change as its suffix.
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("host-rotation-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let home = IdentityHome {
            data: root.clone(),
            installation: Uuid::new_v4(),
        };
        let secret = node_identity::identity(Some(&home)).unwrap();
        let admin = LocalAdminKey::generate(AccountId([7; 16])).unwrap();
        let role = RoleKey::generate().unwrap();
        let record = MachineRecord {
            installation_id: InstallationId(home.installation.into_bytes()),
            owner: AccountId([7; 16]),
            identity_key: CompositeKey::from_public(secret.public_key()),
            wireguard_key: Some(OLD),
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: Vec::new(),
        };
        let deployment = DeploymentId::random().unwrap();
        let (genesis, genesis_pin) = empty_genesis(deployment, &admin, &role).unwrap();
        let mut keeper = Keeper::create(root.join("keeper"), &genesis, &genesis_pin, role).unwrap();
        let add = Operation::AddMachine(record.clone());
        let proof = prove_possession(&deployment, &add, &secret).unwrap();
        let proposal = infraternal_roster::propose(&keeper.view(), add, &admin, Some(proof))
            .unwrap()
            .to_bytes();
        let added = keeper.order(&proposal, &Clock(NOW)).unwrap();
        let pin = HostPin::admit(
            root.join("pin"),
            record.installation_id,
            &record.identity_key,
            &genesis_pin,
            0,
            &genesis,
            &[&added.change],
        )
        .unwrap();
        Self {
            root,
            home,
            keeper,
            genesis_pin,
            pin,
        }
    }

    /// Persist a candidate for the current verified key as Mesh Prepare would.
    fn prepare(&self) -> Pending {
        let operation = Uuid::new_v4();
        let mut candidate = [0; 32];
        candidate[..16].copy_from_slice(operation.as_bytes());
        let view = self.pin.view();
        let previous_at = Pending::read(&self.home)
            .unwrap()
            .filter(|entry| entry.accepted(&view))
            .map_or(0, |entry| entry.sent_at);
        let pending = Pending {
            deployment: view.head.deployment,
            operation,
            sequence: view.generation() + 1,
            previous: view.own_record().unwrap().wireguard_key.unwrap(),
            candidate,
            sent_at: 0,
            previous_at,
            key: SecretKey::generate().unwrap(),
        };
        pending.save(&self.home).unwrap();
        pending
    }

    /// Ask the production proposal builder using the keeper's real interval.
    fn propose(&self, now: u64, instant: Instant) -> Option<Delta> {
        let view = self.pin.view();
        let window = Window {
            now,
            next_at: self.keeper.rotation_not_before(&view.installation),
        };
        propose(&self.home, &view, &window, now, instant).unwrap()
    }

    /// Reopen the last accepted pin as a new process would.
    fn reload(&mut self) {
        self.pin = HostPin::load(
            self.root.join("pin"),
            self.pin.view().installation,
            &self.genesis_pin,
        )
        .unwrap();
    }
}

impl Drop for Fixture {
    /// Clean up the synthetic host's private files.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The same roster lookup used by an anchored mesh peer, frozen at a position.
fn peer_at(view: std::sync::Arc<PinnedView>) -> PeerGate {
    PeerGate::new(move |key| view.peer_by_wireguard(key).is_some())
}

/// A host never enables a staged key until it sees the verified op 16.
/// A peer lagging by one position catches up to admit the new key.
#[test]
fn host_rotation_switches_only_after_the_host_and_peer_verify_op_16() {
    let _test = TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut fx = Fixture::new();
    let pending = fx.prepare();
    let old_view = fx.pin.view();
    let lagging = peer_at(old_view.clone());
    let key = infraternal_plugin_mesh::policy::model::PublicKey(pending.candidate);
    assert!(
        !lagging.admits(&key),
        "an unannounced rotation must be refused"
    );
    assert!(ready(&fx.home, &old_view, pending.candidate).is_err());

    let proposal = fx.propose(NOW, Instant::now()).unwrap();
    assert_eq!(
        proposal.approver,
        Some(Approver::Host(old_view.installation))
    );
    assert!(proposal.subject_sig.is_some());
    let receipt = fx.keeper.order(&proposal.to_bytes(), &Clock(NOW)).unwrap();
    assert!(ready(&fx.home, &fx.pin.view(), pending.candidate).is_err());
    assert!(!lagging.admits(&key));

    assert!(fx.pin.apply(&[&receipt.change]).unwrap());
    assert_eq!(fx.pin.head().generation, old_view.generation() + 1);
    assert!(ready(&fx.home, &fx.pin.view(), pending.candidate).is_ok());
    let synced = peer_at(fx.pin.view());
    assert!(synced.admits(&key));
    assert!(!synced.admits(&infraternal_plugin_mesh::policy::model::PublicKey(OLD)));
}

/// The host skips a second proposal within the interval. A caller bypassing
/// that local check still cannot have the keeper order the second change.
#[test]
fn host_rotation_daily_limit_holds_at_host_and_keeper() {
    let _test = TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut fx = Fixture::new();
    let initial = fx.prepare();
    let instant = Instant::now();
    let proposal = fx.propose(NOW, instant).unwrap();
    let accepted = fx.keeper.order(&proposal.to_bytes(), &Clock(NOW)).unwrap();
    assert!(fx.pin.apply(&[&accepted.change]).unwrap());
    assert!(ready(&fx.home, &fx.pin.view(), initial.candidate).is_ok());

    let next = fx.prepare();
    let early = NOW + ROTATION_MIN_INTERVAL_SECS - 1;
    assert!(
        fx.propose(early, instant + Duration::from_secs(400))
            .is_none()
    );

    let view = fx.pin.view();
    assert!(
        propose(
            &fx.home,
            &view,
            &Window {
                now: early,
                next_at: 0
            },
            early,
            instant + Duration::from_secs(400),
        )
        .unwrap()
        .is_none()
    );
    let current = node_identity::identity(Some(&fx.home)).unwrap();
    let forced = propose_rotation(
        &view.state,
        HostKeyRotation {
            installation_id: view.installation,
            identity_key: CompositeKey::from_public(next.key.public_key()),
            wireguard_key: Some(next.candidate),
            accepted_at: early,
        },
        &current,
        &next.key,
    )
    .unwrap();
    assert!(matches!(
        fx.keeper.order(&forced.to_bytes(), &Clock(early)),
        Err(KeeperError::RotationTooSoon { next_at }) if next_at == early + 1
    ));
    assert!(
        fx.propose(early + 1, instant + Duration::from_secs(401))
            .is_some()
    );
}

/// A dropped keeper round trip leaves both journal and old peering intact.
/// A restarted host retries the same public pair and can complete the switch.
#[test]
fn host_rotation_offline_queue_survives_restart_and_lost_acceptance() {
    let _test = TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut fx = Fixture::new();
    let pending = fx.prepare();
    let instant = Instant::now();
    let first = fx.propose(NOW, instant).unwrap();
    assert!(
        fx.propose(NOW + 4, instant + Duration::from_secs(4))
            .is_none()
    );

    fx.reload();
    let view = fx.pin.view();
    assert!(ready(&fx.home, &view, OLD).is_ok());
    assert!(ready(&fx.home, &view, pending.candidate).is_err());
    let queued = Pending::read(&fx.home).unwrap().unwrap();
    assert_eq!(queued.candidate, pending.candidate);
    assert_eq!(
        CompositeKey::from_public(queued.key.public_key()),
        CompositeKey::from_public(pending.key.public_key())
    );

    let retry = fx
        .propose(NOW + 5, instant + Duration::from_secs(5))
        .unwrap();
    let (Operation::RotateHostKey(first), Operation::RotateHostKey(again)) = (&first.op, &retry.op)
    else {
        panic!("rotation proposals expected");
    };
    assert_eq!(first.identity_key, again.identity_key);
    assert_eq!(first.wireguard_key, again.wireguard_key);
    let receipt = fx.keeper.order(&retry.to_bytes(), &Clock(NOW + 5)).unwrap();
    fx.reload();
    assert!(ready(&fx.home, &fx.pin.view(), pending.candidate).is_err());

    assert!(fx.pin.apply(&[&receipt.change]).unwrap());
    fx.reload();
    assert!(ready(&fx.home, &fx.pin.view(), pending.candidate).is_ok());
    assert_eq!(Pending::read(&fx.home).unwrap().unwrap().sent_at, NOW + 5);
}
