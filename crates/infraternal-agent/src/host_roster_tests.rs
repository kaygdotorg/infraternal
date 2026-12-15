//! The host's own roster: admission from an anchor, reconnect sync with equal and newer heads,
//! restart from disk, and refusal of what a server could substitute (#801 U5 S3).

use super::*;
use infraternal_roster::object::contexts;
use infraternal_roster::{
    AccountId, Delta, DeploymentId, GenesisBuilder, GenesisPin, InstallMode, LocalAdminKey,
    MachineKind, MachineRecord, Operation, RoleKey, RosterState, Verifier, propose,
    prove_possession,
};
use std::os::unix::fs::PermissionsExt as _;
use uuid::Uuid;

/// A private scratch folder, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    /// Make a new private (0700) scratch folder under the system temp folder.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("hr-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A one-admin deployment, the keeper, and this host's admission change.
struct TestRoster {
    admin: LocalAdminKey,
    keeper: RoleKey,
    deployment: DeploymentId,
    genesis: Vec<u8>,
    pin: GenesisPin,
    verifier: Verifier,
    changes: Vec<Vec<u8>>,
}

impl TestRoster {
    /// A deployment that admitted the host of `home`, with its real node identity key.
    fn admitting(home: &IdentityHome) -> Self {
        let deployment = DeploymentId::random().unwrap();
        let admin = LocalAdminKey::generate(AccountId([7; 16])).unwrap();
        let keeper = RoleKey::generate().unwrap();
        let builder = GenesisBuilder::new(deployment)
            .admin(admin.record())
            .delegation(keeper.delegation(infraternal_roster::Role::Keeper, 1));
        let pin = builder.pin().unwrap();
        let genesis = builder.sign(&[&admin], &keeper).unwrap().to_bytes();
        let verifier = Verifier::from_genesis(&genesis, &pin).unwrap();
        let mut this = Self {
            admin,
            keeper,
            deployment,
            genesis,
            pin,
            verifier,
            changes: Vec::new(),
        };
        let secret = crate::node_identity::identity(Some(home)).unwrap();
        let record = MachineRecord {
            installation_id: InstallationId(home.installation.into_bytes()),
            owner: AccountId([7; 16]),
            identity_key: CompositeKey::from_public(secret.public_key()),
            wireguard_key: Some([0x11; 32]),
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: Some([100, 80, 0, 2]),
            mesh_v6: None,
            tags: Vec::new(),
        };
        let op = Operation::AddMachine(record);
        let proof = prove_possession(&this.deployment, &op, &secret).unwrap();
        this.push(op, Some(proof));
        this
    }

    /// Propose, order and apply one change on the server's side.
    fn push(&mut self, op: Operation, proof: Option<infraternal_roster::object::RawSignature>) {
        let state: Arc<RosterState> = self.verifier.view();
        let mut delta: Delta = propose(&state, op, &self.admin, proof).unwrap();
        let digest = delta.digest();
        delta.keeper_sig = Some(self.keeper.sign(contexts::ORDER, &digest.0).unwrap());
        let bytes = delta.to_bytes();
        self.verifier.offer(&bytes).unwrap();
        self.changes.push(bytes);
    }

    /// The anchor a person's device would hand this host.
    fn anchor(&self, floor: u64) -> Anchor {
        Anchor {
            genesis: self.pin,
            floor,
        }
    }

    /// The `roster.sync` input for the server's head and an optional change.
    fn sync_input(&self, change: Option<&[u8]>) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "head": BASE64.encode(self.verifier.head().to_bytes()),
            "change": change.map(|bytes| BASE64.encode(bytes)),
        }))
        .unwrap()
    }
}

/// A fresh holder, as a new process would have before admission.
fn holder() -> Held {
    let (view, _) = channel::channel(Published::Unanchored);
    Held {
        pin: Mutex::new(None),
        view,
    }
}

/// An identity home in `data` with a fresh installation ID.
fn home(data: &Scratch) -> IdentityHome {
    IdentityHome {
        data: data.0.clone(),
        installation: Uuid::new_v4(),
    }
}

/// A host with no anchor admits no peer key (#801 L1 slice d): as a new process, after a
/// restart with nothing on disk, and after the server's re-genesis drops the roster it held.
/// A verified roster admits exactly the keys it lists. Until slice d an unanchored host admitted
/// every key, which only ever helps a peer the roster never listed.
#[test]
fn an_unanchored_host_admits_no_peer_key() {
    let browser_peer_key = [0x5a; 32];
    let fresh = holder();
    assert!(matches!(*fresh.view.borrow(), Published::Unanchored));
    assert!(!admits_peer_in(&fresh, &browser_peer_key));
    assert!(!admits_peer_in(&fresh, &[0x11; 32]));

    let data = Scratch::new();
    let home = home(&data);
    let restarted = held_from_disk(Some(&home));
    assert!(matches!(*restarted.view.borrow(), Published::Unanchored));
    assert!(!admits_peer_in(&restarted, &browser_peer_key));
    assert!(!admits_peer_in(&held_from_disk(None), &browser_peer_key));

    let roster = TestRoster::admitting(&home);
    let held = admitted_host(&home, &roster);
    assert!(admits_peer_in(&held, &[0x11; 32]));
    assert!(!admits_peer_in(&held, &browser_peer_key));
    genesis_reset_in(&held, &home, b"{}").unwrap();
    assert!(matches!(*held.view.borrow(), Published::Unanchored));
    assert!(!admits_peer_in(&held, &[0x11; 32]));
    assert!(!admits_peer_in(&held_from_disk(Some(&home)), &[0x11; 32]));
}

/// A host joined by link admits the other hosts the accepted roster lists, and no one before
/// its pin or outside the roster (#801 L1 slice d).
#[test]
fn a_link_joined_host_admits_exactly_the_listed_peers() {
    let data = Scratch::new();
    let home = home(&data);
    let mut deployment = TestRoster::admitting(&home);
    let secret = infraternal_sig::SecretKey::generate().unwrap();
    let op = Operation::AddMachine(MachineRecord {
        installation_id: InstallationId([9; 16]),
        owner: AccountId([7; 16]),
        identity_key: CompositeKey::from_public(secret.public_key()),
        wireguard_key: Some([0x22; 32]),
        kind: MachineKind::Host,
        mode: InstallMode::System,
        execution_uid: None,
        mesh_v4: Some([100, 80, 0, 3]),
        mesh_v6: None,
        tags: Vec::new(),
    });
    let proof = prove_possession(&deployment.deployment, &op, &secret).unwrap();
    deployment.push(op, Some(proof));
    let held = holder();
    assert!(
        !admits_peer_in(&held, &[0x22; 32]),
        "admitted before the pin"
    );
    pin_link_join_in(&held, &home, &accepted_from(&home, &deployment)).unwrap();
    assert!(admits_peer_in(&held, &[0x22; 32]));
    assert!(admits_peer_in(&held, &[0x11; 32]));
    assert!(!admits_peer_in(&held, &[0x5a; 32]));
}

/// A damaged anchor or an anchor floor above the stored generation closes peering at restart.
#[test]
fn a_refused_roster_never_turns_into_unanchored_peer_admission() {
    let data = Scratch::new();
    let home = home(&data);
    let roster = TestRoster::admitting(&home);
    let held = admitted_host(&home, &roster);
    assert!(admits_peer_in(&held, &[0x11; 32]));
    let (anchor, _) = paths(&home).unwrap();

    write_anchor(&anchor, &roster.anchor(2)).unwrap();
    let rolled_back = held_from_disk(Some(&home));
    assert!(!admits_peer_in(&rolled_back, &[0x11; 32]));
    assert!(!admits_peer_in(&rolled_back, &[0x22; 32]));

    std::fs::write(anchor, b"damaged").unwrap();
    let damaged = held_from_disk(Some(&home));
    assert!(!admits_peer_in(&damaged, &[0x11; 32]));
    assert!(damaged.view.borrow().verified().is_none());
}

/// Rotation reads the selected roster set after a re-join and refuses a missing set anchor.
#[cfg(all(feature = "mesh", target_os = "linux"))]
#[test]
fn rotation_uses_the_rejoined_roster_and_refuses_its_missing_anchor() {
    let data = Scratch::new();
    let home = home(&data);
    let old = TestRoster::admitting(&home);
    let new = TestRoster::admitting(&home);
    let held = admitted_host(&home, &old);
    rejoin::enter_in(&held, &home).unwrap();
    assert!(rotation_view_in(&held, Some(&home)).is_err());
    rejoin::finish_in(
        &held,
        &home,
        &new.anchor(1),
        admit_into(&home, &new),
        rejoin::Stage::Done,
    )
    .unwrap();
    let (_, view) = rotation_view_in(&held, Some(&home)).unwrap().unwrap();
    assert_eq!(view.head.deployment, new.deployment);

    std::fs::remove_file(paths(&home).unwrap().0).unwrap();
    let restarted = held_from_disk(Some(&home));
    assert!(rotation_view_in(&restarted, Some(&home)).is_err());
    assert!(!admits_peer_in(&restarted, &[0x11; 32]));
}

/// Parse a JSON answer from the host roster.
fn answer(bytes: &[u8]) -> serde_json::Value {
    serde_json::from_slice(bytes).unwrap()
}

/// Admission stores a private anchor and publishes the view; a restart reads the same pin back.
#[test]
fn admission_keeps_a_private_anchor_and_survives_a_restart() {
    let data = Scratch::new();
    let home = home(&data);
    let server = TestRoster::admitting(&home);
    let held = holder();
    let changes: Vec<&[u8]> = server.changes.iter().map(Vec::as_slice).collect();
    let view = admit_in(&held, &home, &server.anchor(1), &server.genesis, &changes).unwrap();
    assert_eq!(view.generation(), 1);
    assert!(view.own_record().is_some());
    assert_eq!(held.view.borrow().verified().unwrap().generation(), 1);
    let retry = admit_in(&held, &home, &server.anchor(0), &server.genesis, &[]).unwrap();
    assert_eq!(
        retry.head, view.head,
        "a genesis retry must not rewind the pin"
    );
    let other = TestRoster::admitting(&home);
    assert_eq!(
        admit_in(&held, &home, &other.anchor(0), &other.genesis, &[])
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    let anchor = data.0.join(IDENTITY_DIRECTORY).join(ANCHOR_FILE);
    let mode = std::fs::metadata(&anchor).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let reloaded = load(&home).unwrap().unwrap();
    assert_eq!(reloaded.head(), server.verifier.head());
    // An anchor file others can read is refused, never trusted.
    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load(&home).is_err());
}

/// A host the roster does not list with its own key is not admitted, and nothing is stored.
#[test]
fn a_roster_without_this_host_is_not_admitted() {
    let data = Scratch::new();
    let home = home(&data);
    let server = TestRoster::admitting(&home);
    let stranger = IdentityHome {
        data: data.0.clone(),
        installation: Uuid::new_v4(),
    };
    let held = holder();
    let changes: Vec<&[u8]> = server.changes.iter().map(Vec::as_slice).collect();
    assert!(
        admit_in(
            &held,
            &stranger,
            &server.anchor(0),
            &server.genesis,
            &changes
        )
        .is_err()
    );
    assert!(held.view.borrow().verified().is_none());
    assert!(load(&stranger).unwrap().is_none());
}

/// Equal heads: the answer comes straight back and the change field is not even decoded, so
/// there is no signature check. Behind: the change is verified, stored and published. A change
/// that does not verify moves nothing.
#[test]
fn reconnect_sync_does_nothing_on_equal_heads_and_verifies_newer_ones() {
    let data = Scratch::new();
    let home = home(&data);
    let mut server = TestRoster::admitting(&home);
    let held = holder();
    let changes: Vec<&[u8]> = server.changes.iter().map(Vec::as_slice).collect();
    admit_in(&held, &home, &server.anchor(1), &server.genesis, &changes).unwrap();
    let mut follower = held.view.subscribe();
    follower.mark_unchanged();

    let equal = sync_in(&held, &server.sync_input(Some(b"not a change"))).unwrap();
    let equal = answer(&equal);
    assert_eq!(
        equal["head"],
        BASE64.encode(server.verifier.head().to_bytes())
    );
    assert!(equal["after"].is_null());
    assert!(!follower.has_changed().unwrap());

    // The server moves to generation 2 (a person removed some other host's key... here: an
    // ordinary admin change, a second host joining).
    let secret = infraternal_sig::SecretKey::generate().unwrap();
    let op = Operation::AddMachine(MachineRecord {
        installation_id: InstallationId([9; 16]),
        owner: AccountId([7; 16]),
        identity_key: CompositeKey::from_public(secret.public_key()),
        wireguard_key: Some([0x22; 32]),
        kind: MachineKind::Host,
        mode: InstallMode::System,
        execution_uid: None,
        mesh_v4: Some([100, 80, 0, 3]),
        mesh_v6: None,
        tags: Vec::new(),
    });
    let proof = prove_possession(&server.deployment, &op, &secret).unwrap();
    server.push(op, Some(proof));
    let newest = server.changes.last().unwrap().clone();

    // Until the change reaches it, an anchored host's peer gate refuses the new host: this is
    // why the server offers every commit, not only the head at link time (#801 L1 slice d).
    assert!(!admits_peer_in(&held, &[0x22; 32]));

    // Told about it with no change attached: the host asks for the changes after 1.
    let ask = answer(&sync_in(&held, &server.sync_input(None)).unwrap());
    assert_eq!(ask["after"], 1);

    // A forged copy is refused; the host stays where it was.
    let mut forged = Delta::from_bytes(&newest).unwrap();
    forged.approver_sig = forged.keeper_sig.clone();
    assert!(sync_in(&held, &server.sync_input(Some(&forged.to_bytes()))).is_err());
    assert_eq!(held.view.borrow().verified().unwrap().generation(), 1);

    let moved = answer(&sync_in(&held, &server.sync_input(Some(&newest))).unwrap());
    assert!(moved["after"].is_null());
    assert!(follower.has_changed().unwrap());
    let view = held.view.borrow().verified().cloned().unwrap();
    assert_eq!(view.generation(), 2);
    assert!(view.peer_by_wireguard(&[0x22; 32]).is_some());
    assert!(admits_peer_in(&held, &[0x22; 32]));
    // Stored before it was published.
    assert_eq!(load(&home).unwrap().unwrap().head(), server.verifier.head());
}

/// A host with no anchor answers with no head, whatever the server sends.
#[test]
fn a_host_without_an_anchor_has_no_roster_to_sync() {
    let data = Scratch::new();
    let home = home(&data);
    let server = TestRoster::admitting(&home);
    let held = holder();
    let answer = answer(&sync_in(&held, &server.sync_input(None)).unwrap());
    assert!(answer["head"].is_null());
    assert!(sync_in(&held, b"{}").is_err());
}

/// The `roster.genesis_proof` input for `deployment` and owner 7.
fn genesis_input(deployment: &DeploymentId) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "deployment": BASE64.encode(deployment.0),
        "owner": BASE64.encode([7; 16]),
        "mesh_v4": "100.80.0.2",
        "mesh_v6": null,
    }))
    .unwrap()
}

/// The genesis answer is this host's own record, with its own keys and no tags, and a proof
/// the genesis planner accepts for exactly that deployment.
#[test]
fn genesis_proof_signs_this_hosts_own_record() {
    use infraternal_roster::codec::Reader;
    use infraternal_roster::cutover::{InventoryEntry, plan_genesis};
    use infraternal_roster::object::RawSignature;

    let data = Scratch::new();
    let home = home(&data);
    let deployment = DeploymentId::random().unwrap();
    let held = holder();
    let reply = answer(
        &genesis_proof_in(&held, &home, Some([0x33; 32]), &genesis_input(&deployment)).unwrap(),
    );
    let record_bytes = BASE64.decode(reply["record"].as_str().unwrap()).unwrap();
    let mut reader = Reader::new(&record_bytes);
    let record = MachineRecord::read(&mut reader).unwrap();
    reader.finish().unwrap();
    let secret = crate::node_identity::identity(Some(&home)).unwrap();
    assert_eq!(
        record.installation_id,
        InstallationId(home.installation.into_bytes())
    );
    assert_eq!(
        record.identity_key,
        CompositeKey::from_public(secret.public_key())
    );
    assert_eq!(record.wireguard_key, Some([0x33; 32]));
    assert_eq!(record.owner, AccountId([7; 16]));
    assert_eq!(record.mesh_v4, Some([100, 80, 0, 2]));
    assert_eq!(record.kind, MachineKind::Host);
    assert_eq!(record.tags, []);

    let proof: Box<[u8; infraternal_roster::record::SIGNATURE_BYTES]> = BASE64
        .decode(reply["proof"].as_str().unwrap())
        .unwrap()
        .into_boxed_slice()
        .try_into()
        .unwrap();
    let entry = |deployment| {
        plan_genesis(
            deployment,
            vec![InventoryEntry {
                record: record.clone(),
                proof: Some(RawSignature(proof.clone())),
                legacy_fingerprint: None,
            }],
        )
        .admitted
        .len()
    };
    assert_eq!(entry(deployment), 1);
    // The same proof does not admit the host into another deployment.
    assert_eq!(entry(DeploymentId::random().unwrap()), 0);
}

/// A malformed request is refused, and a host that already keeps a roster does not sign a
/// record for a new genesis (re-pair is a separate step).
#[test]
fn genesis_proof_refuses_bad_input_and_an_admitted_host() {
    let data = Scratch::new();
    let home = home(&data);
    let server = TestRoster::admitting(&home);
    let held = holder();
    let input = genesis_input(&server.deployment);
    assert!(
        genesis_proof_in(
            &held,
            &home,
            None,
            b"{\"deployment\":\"AA==\",\"owner\":\"AA==\"}"
        )
        .is_err()
    );
    let mut extra: serde_json::Value = serde_json::from_slice(&input).unwrap();
    extra["tags"] = serde_json::json!(["secrets"]);
    assert!(genesis_proof_in(&held, &home, None, &serde_json::to_vec(&extra).unwrap()).is_err());
    assert!(genesis_proof_in(&held, &home, None, &input).is_ok());

    let changes: Vec<&[u8]> = server.changes.iter().map(Vec::as_slice).collect();
    admit_in(&held, &home, &server.anchor(1), &server.genesis, &changes).unwrap();
    let refused = genesis_proof_in(&held, &home, None, &input).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::AlreadyExists);
}

/// Decode the record of a `roster.genesis_proof` answer.
fn genesis_record(bytes: &[u8]) -> MachineRecord {
    let reply = answer(bytes);
    let record = BASE64.decode(reply["record"].as_str().unwrap()).unwrap();
    let mut reader = infraternal_roster::codec::Reader::new(&record);
    let record = MachineRecord::read(&mut reader).unwrap();
    reader.finish().unwrap();
    record
}

/// The server's own host (D436, K1): its infraternal agent keeps its identity in
/// `<server data>/host` and its mesh key in `<server data>/mesh`. Its genesis record is a
/// `Host` that names that mesh key, and after a restart (a new holder, the key read back from
/// disk) it names the same installation ID, identity key and mesh key.
#[cfg(all(feature = "mesh", target_os = "linux"))]
#[test]
fn the_server_hosts_genesis_record_is_a_host_and_survives_a_restart() {
    let server = Scratch::new();
    let home = IdentityHome {
        data: server.0.join("host"),
        installation: Uuid::new_v4(),
    };
    private_directory(&home.data).unwrap();
    let mesh = server.0.join("mesh");
    private_directory(&mesh).unwrap();
    let (store, _) = infraternal_plugin_mesh::node_state::Store::open(&mesh).unwrap();
    store.write_private_key(&[0x42; 32]).unwrap();
    let mesh_key = store.public_key().unwrap().unwrap().0;
    drop(store);
    let deployment = DeploymentId::random().unwrap();
    let start = || {
        let wireguard = wireguard_key_in(&mesh).unwrap();
        genesis_record(
            &genesis_proof_in(&holder(), &home, wireguard, &genesis_input(&deployment)).unwrap(),
        )
    };

    let first = start();
    assert_eq!(first.kind, MachineKind::Host);
    assert_eq!(
        first.installation_id,
        InstallationId(home.installation.into_bytes())
    );
    assert_eq!(first.wireguard_key, Some(mesh_key));
    let identity = home.data.join(IDENTITY_DIRECTORY);
    assert_eq!(
        std::fs::metadata(&identity).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // Restart: drop the cached key by loading another host's, then read ours from disk.
    let other = Scratch::new();
    crate::node_identity::identity(Some(&self::home(&other))).unwrap();
    let again = start();
    assert_eq!(again.installation_id, first.installation_id);
    assert_eq!(again.identity_key, first.identity_key);
    assert_eq!(again.wireguard_key, first.wireguard_key);
}

/// A host without a mesh folder, or with an empty one, names no `WireGuard` key.
#[cfg(feature = "mesh")]
#[test]
fn no_mesh_folder_or_key_means_no_wireguard_key() {
    let data = Scratch::new();
    assert_eq!(wireguard_key_in(&data.0.join("absent")).unwrap(), None);
    let mesh = data.0.join("mesh");
    private_directory(&mesh).unwrap();
    assert_eq!(wireguard_key_in(&mesh).unwrap(), None);
}

/// A host signs a genesis record for one deployment only (join-link r2, finding M1): the first
/// request records its deployment durably; a retry for the same deployment is answered (with
/// new owner or mesh values if they changed), and any other deployment is refused, also after
/// a restart. The record's install mode and UID follow the contract: system means mode 1 and
/// no UID, user means mode 2 and a UID that is never 0.
#[test]
fn genesis_proof_signs_for_one_deployment_only() {
    let data = Scratch::new();
    let home = home(&data);
    let first = DeploymentId::random().unwrap();
    let other = DeploymentId::random().unwrap();
    let ask = |held: &Held, deployment: &DeploymentId, mesh: &str| {
        let input = serde_json::json!({
            "deployment": BASE64.encode(deployment.0),
            "owner": BASE64.encode([7; 16]),
            "mesh_v4": mesh,
        });
        genesis_proof_in(held, &home, None, &serde_json::to_vec(&input).unwrap())
    };

    let held = holder();
    let record = genesis_record(&ask(&held, &first, "100.80.0.2").unwrap());
    let user = nix::unistd::geteuid();
    if user.is_root() {
        assert_eq!(
            (record.mode, record.execution_uid),
            (InstallMode::System, None)
        );
    } else {
        assert_eq!(
            (record.mode, record.execution_uid),
            (InstallMode::User, Some(user.as_raw()))
        );
        assert_ne!(record.execution_uid, Some(0));
    }
    assert_eq!(record.mode as u8, if user.is_root() { 1 } else { 2 });

    let other_answer = ask(&held, &other, "100.80.0.2").unwrap_err();
    assert_eq!(other_answer.kind(), io::ErrorKind::PermissionDenied);
    let retry = genesis_record(&ask(&held, &first, "100.80.0.9").unwrap());
    assert_eq!(retry.mesh_v4, Some([100, 80, 0, 9]));

    // A restart reads the recorded deployment back from disk.
    let restarted = holder();
    assert_eq!(
        ask(&restarted, &other, "100.80.0.2").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(ask(&restarted, &first, "100.80.0.2").is_ok());
    let pending = home
        .data
        .join(IDENTITY_DIRECTORY)
        .join(GENESIS_DEPLOYMENT_FILE);
    assert_eq!(std::fs::read(&pending).unwrap(), first.0);
    assert_eq!(
        std::fs::metadata(&pending).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

/// The server's deliberate re-genesis (R1 (a), #801 U5) clears its own host's genesis lock:
/// over the server's socketpair (no execution UID) `roster.genesis_reset` drops the recorded
/// deployment, the anchor, the stored roster and the published view, so the host signs for the
/// new deployment; a restart then finds no roster and the new deployment.
#[test]
fn the_servers_reset_lets_its_own_host_sign_for_a_new_deployment() {
    let data = Scratch::new();
    let home = home(&data);
    let old = TestRoster::admitting(&home);
    let held = holder();
    assert!(genesis_proof_in(&held, &home, None, &genesis_input(&old.deployment)).is_ok());
    let changes: Vec<&[u8]> = old.changes.iter().map(Vec::as_slice).collect();
    admit_in(&held, &home, &old.anchor(1), &old.genesis, &changes).unwrap();
    let new = DeploymentId::random().unwrap();
    assert!(genesis_proof_in(&held, &home, None, &genesis_input(&new)).is_err());

    assert_eq!(
        answer(&genesis_reset_in(&held, &home, b"{}").unwrap()),
        serde_json::json!({})
    );
    assert!(held.view.borrow().verified().is_none());
    assert!(held.pin.lock().unwrap().is_none());
    assert!(genesis_proof_in(&held, &home, None, &genesis_input(&new)).is_ok());

    // After a restart the host has no roster for the old deployment and is held to the new one.
    assert!(load(&home).unwrap().is_none());
    let restarted = holder();
    assert!(genesis_proof_in(&restarted, &home, None, &genesis_input(&new)).is_ok());
    assert!(genesis_proof_in(&restarted, &home, None, &genesis_input(&old.deployment)).is_err());
}

/// The same reset from a remote client (a link with an execution UID) is refused and changes
/// nothing: remote hosts stay held to their first deployment and keep their roster; they come
/// back by link re-pair. A malformed reset is refused too.
#[test]
fn a_remote_client_cannot_reset_a_hosts_genesis_lock() {
    let data = Scratch::new();
    let home = home(&data);
    let old = TestRoster::admitting(&home);
    let held = holder();
    assert!(genesis_proof_in(&held, &home, None, &genesis_input(&old.deployment)).is_ok());
    let changes: Vec<&[u8]> = old.changes.iter().map(Vec::as_slice).collect();
    admit_in(&held, &home, &old.anchor(1), &old.genesis, &changes).unwrap();
    let uid = nix::unistd::geteuid().as_raw();

    let refused = genesis_reset(b"{}", Some(uid)).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    assert!(genesis_reset_in(&held, &home, b"{\"all\":true}").is_err());
    assert!(held.view.borrow().verified().is_some());
    assert!(load(&home).unwrap().is_some());

    // Still admitted, so still no genesis record; and once the pin is gone (a restart with a
    // damaged store, say) the lock still holds the first deployment.
    let new = DeploymentId::random().unwrap();
    assert!(genesis_proof_in(&held, &home, None, &genesis_input(&new)).is_err());
    let unpinned = holder();
    assert_eq!(
        genesis_proof_in(&unpinned, &home, None, &genesis_input(&new))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

/// A pin builder for [`rejoin::finish_in`]: admits the host of `home` into `deployment` from
/// its genesis, in the store folder it is given.
fn admit_into<'a>(
    home: &'a IdentityHome,
    deployment: &'a TestRoster,
) -> impl FnOnce(PathBuf) -> Result<HostPin, HostPinError> + 'a {
    move |store| {
        let secret = crate::node_identity::identity(Some(home)).unwrap();
        let changes: Vec<&[u8]> = deployment.changes.iter().map(Vec::as_slice).collect();
        HostPin::admit(
            store,
            InstallationId(home.installation.into_bytes()),
            &CompositeKey::from_public(secret.public_key()),
            &deployment.pin,
            1,
            &deployment.genesis,
            &changes,
        )
    }
}

/// An admitted host of `old`, as a fresh process holds it.
fn admitted_host(home: &IdentityHome, old: &TestRoster) -> Held {
    let held = holder();
    assert!(genesis_proof_in(&held, home, None, &genesis_input(&old.deployment)).is_ok());
    let changes: Vec<&[u8]> = old.changes.iter().map(Vec::as_slice).collect();
    admit_in(&held, home, &old.anchor(1), &old.genesis, &changes).unwrap();
    held
}

/// The deployment of the roster a holder keeps, or `None`.
fn deployment_of(held: &Held) -> Option<[u8; 32]> {
    held.view
        .borrow()
        .verified()
        .map(|view| view.head.deployment.0)
}

/// Entering `up --rejoin` is written to disk before the pin is dropped, and holds across a
/// restart: no pin, no verified roster, no peer admitted (not even one the old roster lists),
/// no genesis record, no genesis reset, no direct admission, and no roster sync writes a
/// change, so `up`'s own pin is the only writer while it re-joins (#801 L1). The old files
/// stay.
#[test]
fn rejoining_admits_no_peer_and_refuses_genesis_calls() {
    let data = Scratch::new();
    let home = home(&data);
    let mut old = TestRoster::admitting(&home);
    let held = admitted_host(&home, &old);
    assert!(admits_peer_in(&held, &[0x11; 32]));
    assert!(!admits_peer_in(&held, &[0x22; 32]));

    rejoin::enter_in(&held, &home).unwrap();
    rejoin::enter_in(&held, &home).unwrap();
    let state = home
        .data
        .join(IDENTITY_DIRECTORY)
        .join(rejoin::REJOINING_FILE);
    assert_eq!(
        std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // The server moves on after the host entered the state: a newer change it would sync.
    let secret = infraternal_sig::SecretKey::generate().unwrap();
    let op = Operation::AddMachine(MachineRecord {
        installation_id: InstallationId([9; 16]),
        owner: AccountId([7; 16]),
        identity_key: CompositeKey::from_public(secret.public_key()),
        wireguard_key: Some([0x22; 32]),
        kind: MachineKind::Host,
        mode: InstallMode::System,
        execution_uid: None,
        mesh_v4: Some([100, 80, 0, 3]),
        mesh_v6: None,
        tags: Vec::new(),
    });
    let proof = prove_possession(&old.deployment, &op, &secret).unwrap();
    old.push(op, Some(proof));
    let newest = old.changes.last().unwrap().clone();
    for held in [&held, &held_from_disk(Some(&home))] {
        assert!(is_rejoining(held));
        let synced = answer(&sync_in(held, &old.sync_input(Some(&newest))).unwrap());
        assert!(
            synced["head"].is_null(),
            "a re-joining host reported a head"
        );
        assert!(held.pin.lock().unwrap().is_none());
        assert!(held.view.borrow().verified().is_none());
        assert!(!admits_peer_in(held, &[0x11; 32]));
        let other = DeploymentId::random().unwrap();
        assert_eq!(
            genesis_proof_in(held, &home, None, &genesis_input(&other))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            genesis_reset_in(held, &home, b"{}").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let changes: Vec<&[u8]> = old.changes.iter().map(Vec::as_slice).collect();
        assert!(admit_in(held, &home, &old.anchor(1), &old.genesis, &changes).is_err());
    }
    // The old roster is still on disk at its own head, only not trusted: the sync wrote nothing.
    assert_eq!(load(&home).unwrap().unwrap().head().generation, 1);
}

/// A re-join interrupted at any point leaves the old set or the new set in force, never a mix,
/// and the host still re-joining; the finished re-join holds the new set, has left the state
/// and removed the old anchor, store and genesis lock.
#[test]
fn a_rejoin_crash_leaves_one_set_in_force_and_the_state_set() {
    for stop in [
        rejoin::Stage::NewSetWritten,
        rejoin::Stage::PointerSwitched,
        rejoin::Stage::OldSetRemoved,
    ] {
        let data = Scratch::new();
        let home = home(&data);
        let old = TestRoster::admitting(&home);
        let new = TestRoster::admitting(&home);
        let held = admitted_host(&home, &old);
        rejoin::enter_in(&held, &home).unwrap();
        let view =
            rejoin::finish_in(&held, &home, &new.anchor(1), admit_into(&home, &new), stop).unwrap();
        assert!(view.is_none(), "{stop:?} published a roster");

        let restarted = held_from_disk(Some(&home));
        assert!(is_rejoining(&restarted), "{stop:?}");
        let in_force = load(&home).unwrap().unwrap().head().deployment.0;
        let expected = if stop == rejoin::Stage::NewSetWritten {
            old.deployment.0
        } else {
            new.deployment.0
        };
        assert_eq!(in_force, expected, "{stop:?}");
        // Aborting there returns to the set in force.
        let back = rejoin::abort_in(&restarted, &home).unwrap().unwrap();
        assert_eq!(back.head.deployment.0, expected, "{stop:?}");
        assert!(!is_rejoining(&restarted));
    }

    let data = Scratch::new();
    let home = home(&data);
    let old = TestRoster::admitting(&home);
    let new = TestRoster::admitting(&home);
    let held = admitted_host(&home, &old);
    let identity = home.data.join(IDENTITY_DIRECTORY);
    rejoin::enter_in(&held, &home).unwrap();
    let view = rejoin::finish_in(
        &held,
        &home,
        &new.anchor(1),
        admit_into(&home, &new),
        rejoin::Stage::Done,
    )
    .unwrap()
    .unwrap();
    assert_eq!(view.head.deployment.0, new.deployment.0);
    assert_eq!(deployment_of(&held), Some(new.deployment.0));
    assert!(!is_rejoining(&held));
    assert!(admits_peer_in(&held, &[0x11; 32]));
    for gone in [
        rejoin::REJOINING_FILE,
        ANCHOR_FILE,
        STORE_DIRECTORY,
        GENESIS_DEPLOYMENT_FILE,
    ] {
        assert!(!identity.join(gone).exists(), "{gone} left behind");
    }
    let sets: Vec<_> = std::fs::read_dir(identity.join(rejoin::SETS_DIRECTORY))
        .unwrap()
        .collect();
    assert_eq!(sets.len(), 1);
    let restarted = held_from_disk(Some(&home));
    assert_eq!(deployment_of(&restarted), Some(new.deployment.0));

    // A second re-join swaps set to set and removes the one it replaced.
    let third = TestRoster::admitting(&home);
    rejoin::enter_in(&restarted, &home).unwrap();
    rejoin::finish_in(
        &restarted,
        &home,
        &third.anchor(1),
        admit_into(&home, &third),
        rejoin::Stage::Done,
    )
    .unwrap();
    assert_eq!(deployment_of(&restarted), Some(third.deployment.0));
    assert_eq!(
        std::fs::read_dir(identity.join(rejoin::SETS_DIRECTORY))
            .unwrap()
            .count(),
        1
    );
}

/// Finishing is refused unless the host is re-joining, and a refused roster leaves the old
/// set in force and the state set.
#[test]
fn a_rejoin_finishes_only_from_the_state_and_only_with_a_good_roster() {
    let data = Scratch::new();
    let home = home(&data);
    let old = TestRoster::admitting(&home);
    let new = TestRoster::admitting(&home);
    let held = admitted_host(&home, &old);
    assert!(
        rejoin::finish_in(
            &held,
            &home,
            &new.anchor(1),
            admit_into(&home, &new),
            rejoin::Stage::Done
        )
        .is_err()
    );
    assert_eq!(deployment_of(&held), Some(old.deployment.0));

    rejoin::enter_in(&held, &home).unwrap();
    let refused = rejoin::finish_in(
        &held,
        &home,
        &new.anchor(1),
        |_| Err(HostPinError::NotAMember),
        rejoin::Stage::Done,
    );
    assert!(refused.is_err());
    assert!(is_rejoining(&held));
    let restarted = held_from_disk(Some(&home));
    assert!(is_rejoining(&restarted));
    assert_eq!(
        load(&home).unwrap().unwrap().head().deployment.0,
        old.deployment.0
    );
}

/// `--abort` on a host that had no anchor returns it to no anchor, with its genesis lock
/// unchanged.
#[test]
fn aborting_a_rejoin_without_an_anchor_keeps_the_lock() {
    let data = Scratch::new();
    let home = home(&data);
    let held = holder();
    let first = DeploymentId::random().unwrap();
    assert!(genesis_proof_in(&held, &home, None, &genesis_input(&first)).is_ok());
    rejoin::enter_in(&held, &home).unwrap();
    assert!(rejoin::abort_in(&held, &home).unwrap().is_none());
    assert!(!is_rejoining(&held));
    let lock = home
        .data
        .join(IDENTITY_DIRECTORY)
        .join(GENESIS_DEPLOYMENT_FILE);
    assert_eq!(std::fs::read(lock).unwrap(), first.0);
    assert!(!is_rejoining(&held_from_disk(Some(&home))));
}

/// Kayg's §9 answer (b): a remote host never enters a genesis and never takes a roster the
/// server hands it outside the join link or a setup key. Every remote link (a channel with an
/// execution UID) is refused `roster.genesis_proof`, `roster.genesis_reset` and genesis
/// admission before anything is read or written.
#[test]
fn remote_links_get_no_genesis_proof_reset_or_admission() {
    let uid = Some(nix::unistd::geteuid().as_raw());
    let deployment = DeploymentId::random().unwrap();
    let denied = |result: io::Result<Vec<u8>>| result.unwrap_err().kind();
    assert_eq!(
        denied(genesis_proof(&genesis_input(&deployment), uid)),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        denied(genesis_reset(b"{}", uid)),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        denied(genesis_admit(b"{}", uid)),
        io::ErrorKind::PermissionDenied
    );
    let anchor = Anchor {
        genesis: TestRoster::admitting(&home(&Scratch::new())).pin,
        floor: 1,
    };
    assert_eq!(
        admit(&anchor, b"", &[], uid).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

/// `up --rejoin` tells the running agent over its local socket: `roster.rejoin.enter` drops
/// the pin and admits no peer, `roster.rejoin.abort` reloads the set in force. Anything but
/// exactly `{}`, or another step, is refused and changes nothing.
#[test]
fn the_local_rejoin_calls_enter_and_abort() {
    let data = Scratch::new();
    let home = home(&data);
    let old = TestRoster::admitting(&home);
    let held = admitted_host(&home, &old);
    for (step, input) in [
        ("enter", b"{\"x\":1}".as_slice()),
        ("finish", b"{}".as_slice()),
        ("", b"{}".as_slice()),
    ] {
        assert!(
            local_rejoin_in(&held, &home, step, input).is_err(),
            "{step}"
        );
        assert!(!is_rejoining(&held));
    }
    assert_eq!(
        local_rejoin_in(&held, &home, "enter", b"{}").unwrap(),
        b"{}".to_vec()
    );
    assert!(is_rejoining(&held));
    assert!(!admits_peer_in(&held, &[0x11; 32]));
    assert_eq!(
        local_rejoin_in(&held, &home, "abort", b"{}").unwrap(),
        b"{}".to_vec()
    );
    assert!(!is_rejoining(&held));
    assert_eq!(deployment_of(&held), Some(old.deployment.0));
}

/// The offer the host of `home` sends: its own installation, identity key and the `WireGuard`
/// key [`TestRoster::admitting`] records for it.
fn own_offer(home: &IdentityHome) -> infraternal_roster::join_link::HostOffer {
    let secret = crate::node_identity::identity(Some(home)).unwrap();
    infraternal_roster::join_link::HostOffer::new(
        InstallationId(home.installation.into_bytes()),
        CompositeKey::from_public(secret.public_key()),
        Some([0x11; 32]),
        InstallMode::System,
        None,
        "host-1".to_owned(),
    )
    .unwrap()
}

/// What an anchor-only approval from `deployment`'s head gives the host of `home`.
fn accepted_from(home: &IdentityHome, deployment: &TestRoster) -> link::Accepted {
    let (checkpoint, pin) = deployment.verifier.checkpoint();
    link::check_anchor_only(&own_offer(home), pin, deployment.pin.digest, &checkpoint).unwrap()
}

/// A host with no anchor pins an accepted link join: anchor from the tag, floor at the
/// accepted head, and the same roster after a restart. A second join is refused.
#[test]
fn a_link_join_pins_a_fresh_host_and_survives_a_restart() {
    let data = Scratch::new();
    let home = home(&data);
    let deployment = TestRoster::admitting(&home);
    let held = holder();
    let view = pin_link_join_in(&held, &home, &accepted_from(&home, &deployment)).unwrap();
    assert_eq!(view.head, deployment.verifier.head());
    assert_eq!(deployment_of(&held), Some(deployment.deployment.0));
    let anchor = read_anchor(&paths(&home).unwrap().0).unwrap().unwrap();
    assert_eq!(anchor.genesis, deployment.pin);
    assert_eq!(anchor.floor, deployment.verifier.head().generation);
    let restarted = held_from_disk(Some(&home));
    assert_eq!(
        restarted.view.borrow().verified().map(|view| view.head),
        Some(deployment.verifier.head())
    );
    assert_eq!(
        pin_link_join_in(&restarted, &home, &accepted_from(&home, &deployment))
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
}

/// A roster that does not list this host's own identity key is never pinned, and nothing is
/// written: `up` could hand the agent another host's acceptance.
#[test]
fn a_link_join_for_another_hosts_key_is_refused() {
    let data = Scratch::new();
    let home = home(&data);
    let other_data = Scratch::new();
    let other_home = self::home(&other_data);
    let deployment = TestRoster::admitting(&other_home);
    let held = holder();
    let accepted = accepted_from(&other_home, &deployment);
    assert!(pin_link_join_in(&held, &home, &accepted).is_err());
    assert!(held.view.borrow().verified().is_none());
    assert!(read_anchor(&paths(&home).unwrap().0).unwrap().is_none());
}

/// A re-joining host gets the accepted roster through the atomic swap and leaves the state.
#[test]
fn a_link_rejoin_swaps_to_the_accepted_roster() {
    let data = Scratch::new();
    let home = home(&data);
    let old = TestRoster::admitting(&home);
    let new = TestRoster::admitting(&home);
    let held = admitted_host(&home, &old);
    rejoin::enter_in(&held, &home).unwrap();
    let view = pin_link_join_in(&held, &home, &accepted_from(&home, &new)).unwrap();
    assert_eq!(view.head.deployment.0, new.deployment.0);
    assert!(!is_rejoining(&held));
    assert!(admits_peer_in(&held, &[0x11; 32]));
    let restarted = held_from_disk(Some(&home));
    assert_eq!(deployment_of(&restarted), Some(new.deployment.0));
    assert!(
        rejoin::current_set(&home.data.join(IDENTITY_DIRECTORY))
            .unwrap()
            .is_some()
    );
}

/// `up`'s offer carries this host's installation, identity key, `WireGuard` key and the install
/// mode of the user it runs as.
#[test]
fn the_link_offer_is_this_hosts_own() {
    let data = Scratch::new();
    let home = home(&data);
    let offer = super::own_offer(&home, "host-1".to_owned()).unwrap();
    let secret = crate::node_identity::identity(Some(&home)).unwrap();
    assert_eq!(
        offer.installation_id,
        InstallationId(home.installation.into_bytes())
    );
    assert_eq!(
        offer.identity_key,
        CompositeKey::from_public(secret.public_key())
    );
    // No mesh folder in a scratch home: no WireGuard key, and reading the offer makes none.
    assert_eq!(offer.wireguard_key, None);
    let mesh = home.data.join(IDENTITY_DIRECTORY).join(MESH_DIRECTORY);
    assert!(std::fs::symlink_metadata(&mesh).is_err());
    assert_eq!((offer.mode, offer.execution_uid), install_mode());
    assert_eq!(offer.name, "host-1");
}

/// The file the pending join's `WireGuard` key is saved in: the Linux mesh store's key file,
/// or the Mac node's own key file, which moves into its state folder at install (#876).
#[cfg(all(feature = "mesh", target_os = "linux"))]
const JOIN_KEY_FILE: &str = "mesh-private-key";
/// See the Linux [`JOIN_KEY_FILE`].
#[cfg(all(feature = "mesh", target_os = "macos"))]
const JOIN_KEY_FILE: &str = infraternal_plugin_mesh::macos_key::KEY_FILE;

/// A fresh device's pending join makes its `WireGuard` key before the offer, so the record it
/// offers names the key its mesh node will use; a re-run (after a rolled-back install) offers
/// the same key and makes no second one (#801 L1, on a Mac too, #876).
#[cfg(feature = "mesh")]
#[test]
fn a_fresh_join_offers_the_key_it_made_and_keeps_it() {
    let data = Scratch::new();
    let home = home(&data);
    let made = super::ensure_join_wireguard_key(&home).unwrap();
    let offer = super::own_offer(&home, "host-1".to_owned()).unwrap();
    assert_eq!(offer.wireguard_key, Some(made));
    let mesh = home.data.join(IDENTITY_DIRECTORY).join(MESH_DIRECTORY);
    let saved = std::fs::read(mesh.join(JOIN_KEY_FILE)).unwrap();
    assert_eq!(super::ensure_join_wireguard_key(&home).unwrap(), made);
    assert_eq!(
        std::fs::read(mesh.join(JOIN_KEY_FILE)).unwrap(),
        saved,
        "a re-run makes no second key"
    );
}

/// An installed device's offer names the key its mesh node already holds, and reading it
/// writes nothing. Linux-only: it makes the key through the Linux mesh store
/// (`node::ensure_local_key`), which a Mac's node does not use (#876).
#[cfg(all(feature = "mesh", target_os = "linux"))]
#[test]
fn an_installed_device_offers_its_mesh_key_unchanged() {
    let data = Scratch::new();
    let home = home(&data);
    let mesh = home.data.join(IDENTITY_DIRECTORY).join(MESH_DIRECTORY);
    private_directory(&home.data.join(IDENTITY_DIRECTORY)).unwrap();
    private_directory(&mesh).unwrap();
    let (store, _) = infraternal_plugin_mesh::node_state::Store::open(&mesh).unwrap();
    let (_, running) = infraternal_plugin_mesh::node::ensure_local_key(&store).unwrap();
    drop(store);
    let saved = std::fs::read(mesh.join("mesh-private-key")).unwrap();
    let offer = super::own_offer(&home, "host-1".to_owned()).unwrap();
    assert_eq!(offer.wireguard_key, Some(running.0));
    assert_eq!(std::fs::read(mesh.join("mesh-private-key")).unwrap(), saved);
}

/// `up`'s signer is this host's identity key: a roster accepts its possession proof for this
/// host's record.
#[test]
fn the_link_signer_proves_this_hosts_key() {
    let data = Scratch::new();
    let home = home(&data);
    let other_data = Scratch::new();
    let mut roster = TestRoster::admitting(&self::home(&other_data));
    let record = super::own_offer(&home, "host-1".to_owned())
        .unwrap()
        .record(AccountId([7; 16]), Some([100, 80, 0, 3]), None, Vec::new());
    let op = Operation::AddMachine(record);
    let proof = link_signer(&home).unwrap()(&roster.deployment, &op).unwrap();
    let before = roster.verifier.head().generation;
    roster.push(op, Some(proof));
    assert_eq!(roster.verifier.head().generation, before + 1);
}

/// `up` pins on disk; the running infraternal agent sees it only after `reload`, both for a
/// fresh host and at the end of a re-join.
#[test]
fn up_pins_on_disk_and_the_agent_reloads() {
    let data = Scratch::new();
    let home = home(&data);
    let deployment = TestRoster::admitting(&home);
    let agent = holder();
    pin_link_join(&home, &accepted_from(&home, &deployment)).unwrap();
    assert!(agent.view.borrow().verified().is_none());
    assert_eq!(
        local_rejoin_in(&agent, &home, "reload", b"{}").unwrap(),
        b"{}".to_vec()
    );
    assert_eq!(deployment_of(&agent), Some(deployment.deployment.0));

    let data = Scratch::new();
    let home = self::home(&data);
    let old = TestRoster::admitting(&home);
    let new = TestRoster::admitting(&home);
    let agent = admitted_host(&home, &old);
    local_rejoin_in(&agent, &home, "enter", b"{}").unwrap();
    pin_link_join(&home, &accepted_from(&home, &new)).unwrap();
    assert!(is_rejoining(&agent));
    assert!(!admits_peer_in(&agent, &[0x11; 32]));
    local_rejoin_in(&agent, &home, "reload", b"{}").unwrap();
    assert!(!is_rejoining(&agent));
    assert_eq!(deployment_of(&agent), Some(new.deployment.0));
    assert!(admits_peer_in(&agent, &[0x11; 32]));
}

/// `reload` trusts nothing `up` says: it re-verifies the stored chain and needs this host's own
/// identity key in it. A roster on disk for another host's key is refused, and the agent keeps
/// what it had.
#[test]
fn reload_refuses_a_roster_without_this_hosts_key() {
    let data = Scratch::new();
    let home = home(&data);
    let other_data = Scratch::new();
    let other_home = self::home(&other_data);
    let foreign = TestRoster::admitting(&other_home);
    // Written straight to disk, as a caller that skipped every check could.
    let accepted = accepted_from(&other_home, &foreign);
    let (anchor_path, store) = paths(&home).unwrap();
    infraternal_roster::PinStore::open(&store)
        .unwrap()
        .initialize(&accepted.roster)
        .unwrap();
    write_anchor(
        &anchor_path,
        &Anchor {
            genesis: accepted.anchor,
            floor: accepted.floor,
        },
    )
    .unwrap();
    let agent = holder();
    assert!(local_rejoin_in(&agent, &home, "reload", b"{}").is_err());
    assert!(agent.view.borrow().verified().is_none());
    assert!(agent.pin.lock().unwrap().is_none());
}

/// A crash after `up` pinned on disk and before the agent reloaded leaves a state that a
/// second `reload` (a re-run of `up`), `up --rejoin --abort`, or an agent restart recovers,
/// for a fresh join and for the end of a re-join.
#[test]
fn a_crash_between_pin_and_reload_is_recovered() {
    for rejoining in [false, true] {
        for recover in ["reload", "abort", "restart"] {
            let data = Scratch::new();
            let home = home(&data);
            let old = TestRoster::admitting(&home);
            let new = TestRoster::admitting(&home);
            let agent = if rejoining {
                let agent = admitted_host(&home, &old);
                local_rejoin_in(&agent, &home, "enter", b"{}").unwrap();
                agent
            } else {
                holder()
            };
            pin_link_join(&home, &accepted_from(&home, &new)).unwrap();
            // The crash: the agent never heard about it.
            let agent = match recover {
                "restart" => held_from_disk(Some(&home)),
                step => {
                    local_rejoin_in(&agent, &home, step, b"{}").unwrap();
                    agent
                }
            };
            let case = format!("rejoining={rejoining} recover={recover}");
            assert!(!is_rejoining(&agent), "{case}");
            assert_eq!(deployment_of(&agent), Some(new.deployment.0), "{case}");
            assert!(admits_peer_in(&agent, &[0x11; 32]), "{case}");
        }
    }
}

/// Rotation preflight extends the existing sync envelope. An unanchored host
/// acknowledges the request without offering a proposal.
#[cfg(all(feature = "mesh", target_os = "linux"))]
#[test]
fn host_rotation_preflight_uses_the_roster_sync_envelope() {
    let data = Scratch::new();
    let home = home(&data);
    let server = TestRoster::admitting(&home);
    let mut input = answer(&server.sync_input(None));
    input["rotation"] = serde_json::json!({"now": 100, "next_at": 0});
    let reply = sync_in(&holder(), &serde_json::to_vec(&input).unwrap()).unwrap();
    let response = answer(&reply);
    assert!(response["head"].is_null());
    assert!(response.get("proposal").is_none());
}

/// Taking back a link pin never removes anything across a device (#801 L1): when the stored
/// roster, or a folder inside it, is on another device (something mounted there; the test
/// marks it so through `seem_mounted`), the undo is refused with the folder named, and the
/// anchor, the stored roster folder and what the mounted folder holds all stay. With nothing
/// mounted the same undo goes through.
#[test]
fn the_link_undo_never_removes_a_mounted_folder_in_the_stored_roster() {
    let data = Scratch::new();
    let home = home(&data);
    let old = TestRoster::admitting(&home);
    drop(admitted_host(&home, &old));
    let (_, store) = paths(&home).unwrap();
    let inside = store.join("mounted");
    std::fs::create_dir(&inside).unwrap();
    std::fs::write(inside.join("notes"), b"theirs").unwrap();
    for folder in [&store, &inside] {
        seem_mounted(folder);
        let refused = unpin_link_join(&home).unwrap_err();
        seem_unmounted();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            refused.to_string(),
            format!(
                "{} is on another device (something is mounted there), so up removed nothing of the stored roster; report this before you run infraternal up again",
                folder.display()
            )
        );
        assert!(holds_anchor(&home).unwrap(), "{}", folder.display());
        assert!(store.is_dir(), "{}", folder.display());
        assert_eq!(std::fs::read(inside.join("notes")).unwrap(), b"theirs");
    }
    unpin_link_join(&home).unwrap();
    assert!(!holds_anchor(&home).unwrap());
    assert!(std::fs::symlink_metadata(&store).is_err());
}

/// A folder in the stored roster that goes missing while the undo walks it (#801 L1; the
/// test seam removes it just before the walk looks) fails the undo: only nothing at the
/// stored roster's own name counts as nothing to remove, so the anchor and the rest of the
/// stored roster stay. Run again, the undo finishes.
#[test]
fn a_folder_gone_during_the_link_undo_walk_keeps_the_anchor() {
    let data = Scratch::new();
    let home = home(&data);
    let old = TestRoster::admitting(&home);
    drop(admitted_host(&home, &old));
    let (_, store) = paths(&home).unwrap();
    let inside = store.join("inside");
    std::fs::create_dir(&inside).unwrap();
    vanish_during_walk(&inside);
    let failed = unpin_link_join(&home).unwrap_err();
    assert_eq!(failed.kind(), io::ErrorKind::NotFound);
    assert!(
        std::fs::symlink_metadata(&inside).is_err(),
        "the seam removed it"
    );
    assert!(holds_anchor(&home).unwrap());
    assert!(store.is_dir());
    unpin_link_join(&home).unwrap();
    assert!(!holds_anchor(&home).unwrap());
    assert!(std::fs::symlink_metadata(&store).is_err());
}

/// Taking back a link pin reaches the anchor and the stored roster only through the
/// identity's own folders (#801 L1). A valid pointer names a set, but the way to it goes
/// through a link (`roster-sets` itself, or the set folder) to a folder outside the identity
/// that holds a roster and an anchor, or through a set folder on another device: the undo is
/// refused with that folder named, and everything outside, the identity's own anchor and its
/// stored roster all stay.
#[test]
fn the_link_undo_never_follows_a_link_to_a_set_outside_the_identity() {
    use std::os::unix::fs::symlink;
    const SET: &str = "0123456789abcdef0123456789abcdef";
    for way in ["sets link", "set link", "set mounted"] {
        let data = Scratch::new();
        let home = home(&data);
        let old = TestRoster::admitting(&home);
        drop(admitted_host(&home, &old));
        let identity = home.data.join(crate::node_identity::IDENTITY_DIRECTORY);
        let outside = data.0.join("outside");
        let theirs = outside.join(SET);
        std::fs::create_dir_all(theirs.join(STORE_DIRECTORY)).unwrap();
        std::fs::write(theirs.join(ANCHOR_FILE), b"their anchor").unwrap();
        std::fs::write(theirs.join(STORE_DIRECTORY).join("notes"), b"theirs").unwrap();
        let sets = identity.join(rejoin::SETS_DIRECTORY);
        let named = match way {
            "sets link" => {
                symlink(outside.as_path(), &sets).unwrap();
                sets.clone()
            }
            "set link" => {
                std::fs::create_dir(&sets).unwrap();
                symlink(&theirs, sets.join(SET)).unwrap();
                sets.join(SET)
            }
            _ => {
                std::fs::create_dir_all(sets.join(SET).join(STORE_DIRECTORY)).unwrap();
                std::fs::write(sets.join(SET).join(ANCHOR_FILE), b"set anchor").unwrap();
                seem_mounted(&sets.join(SET));
                sets.join(SET)
            }
        };
        symlink(SET, identity.join(rejoin::CURRENT_LINK)).unwrap();
        let refused = unpin_link_join(&home).unwrap_err();
        seem_unmounted();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{way}");
        let why = if way == "set mounted" {
            "is on another device (something is mounted there)"
        } else {
            "is not a folder of this device's identity (a link or a file is there)"
        };
        assert_eq!(
            refused.to_string(),
            format!(
                "{} {why}, so up removed nothing of the stored roster; report this before you run infraternal up again",
                named.display()
            ),
            "{way}"
        );
        assert_eq!(
            std::fs::read(theirs.join(ANCHOR_FILE)).unwrap(),
            b"their anchor",
            "{way}"
        );
        assert_eq!(
            std::fs::read(theirs.join(STORE_DIRECTORY).join("notes")).unwrap(),
            b"theirs",
            "{way}"
        );
        assert!(identity.join(ANCHOR_FILE).is_file(), "{way}");
        assert!(identity.join(STORE_DIRECTORY).is_dir(), "{way}");
        if way == "set mounted" {
            assert!(sets.join(SET).join(ANCHOR_FILE).is_file());
            assert!(sets.join(SET).join(STORE_DIRECTORY).is_dir());
        }
    }
}

/// `up` link mode's disk reads and its one undo (#801 L1): the key file names its
/// installation, an anchor shows on disk (and so does the re-joining state), and taking back a
/// pin removes the roster and the anchor but keeps the key. A re-joining host is never unpinned
/// this way.
#[test]
fn link_mode_reads_the_installation_and_takes_back_only_its_own_pin() {
    let data = Scratch::new();
    let home = home(&data);
    assert_eq!(
        crate::node_identity::stored_installation(&home.data).unwrap(),
        None
    );
    assert!(!holds_anchor(&home).unwrap());
    let old = TestRoster::admitting(&home);
    assert_eq!(
        crate::node_identity::stored_installation(&home.data).unwrap(),
        Some(home.installation)
    );
    let held = admitted_host(&home, &old);
    drop(held);
    assert!(holds_anchor(&home).unwrap());

    unpin_link_join(&home).unwrap();
    assert!(!holds_anchor(&home).unwrap());
    assert!(load(&home).unwrap().is_none());
    assert_eq!(
        crate::node_identity::stored_installation(&home.data).unwrap(),
        Some(home.installation),
        "the key went with the pin"
    );
    // Idempotent: a second undo after a crash finds nothing to remove.
    unpin_link_join(&home).unwrap();

    let rejoining = Scratch::new();
    let rejoining = self::home(&rejoining);
    let old = TestRoster::admitting(&rejoining);
    let held = admitted_host(&rejoining, &old);
    rejoin::enter_in(&held, &rejoining).unwrap();
    assert!(holds_anchor(&rejoining).unwrap());
    assert_eq!(
        unpin_link_join(&rejoining).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(load(&rejoining).unwrap().is_some());
}
