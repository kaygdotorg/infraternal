//! Roster pin tests (#580 JPIN, D449): the tab trusts a node key only when the roster it
//! verified from its anchor lists it, refuses forged and rolled-back rosters, and fails closed
//! with no roster to verify.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_browser_peer::pq::{
    self, Binding, PqError,
    providers::{CompositeNodeProver, MlKem1024Initiator, MlKem1024Responder, PinnedNodeVerifier},
};
use infraternal_browser_peer::roster::{Anchor, PinError, SavedCopy, SeenHead, TabRoster};
use infraternal_roster::object::contexts;
use infraternal_roster::{
    AccountId, CompositeKey, Delta, DeploymentId, GenesisBuilder, GenesisPin, InstallMode,
    InstallationId, LocalAdminKey, MachineKind, MachineRecord, Operation, Role, RoleKey,
    RosterError, RosterState, Verifier, propose, prove_possession,
};

/// A signed deployment the tests grow one change at a time, as admins and the keeper would.
struct Deployment {
    /// Deployment ID.
    id: DeploymentId,
    /// The only admin.
    admin: LocalAdminKey,
    /// The keeper role key.
    keeper: RoleKey,
    /// Signed genesis bytes.
    genesis: Vec<u8>,
    /// Genesis pin.
    pin: GenesisPin,
    /// Every ordered change so far, in order.
    changes: Vec<Vec<u8>>,
    /// The verified state at the head, for proposing the next change.
    verifier: Verifier,
}

impl Deployment {
    /// A fresh deployment with one admin, one keeper and no machines.
    fn new() -> Self {
        let id = DeploymentId::random().unwrap();
        let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
        let keeper = RoleKey::generate().unwrap();
        let builder = GenesisBuilder::new(id)
            .admin(admin.record())
            .delegation(keeper.delegation(Role::Keeper, 1));
        let pin = builder.pin().unwrap();
        let genesis = builder.sign(&[&admin], &keeper).unwrap().to_bytes();
        let verifier = Verifier::from_genesis(&genesis, &pin).unwrap();
        Self {
            id,
            admin,
            keeper,
            genesis,
            pin,
            changes: Vec::new(),
            verifier,
        }
    }

    /// The anchor a browser of this account starts from, with `floor`.
    fn anchor(&self, floor: u64) -> Anchor {
        Anchor {
            genesis: self.pin,
            floor,
        }
    }

    /// Admit a host with a fresh identity key; returns its host ID and secret key.
    fn add_host(&mut self) -> ([u8; 16], infraternal_sig::SecretKey) {
        let secret = infraternal_sig::SecretKey::generate().unwrap();
        let record = MachineRecord {
            installation_id: InstallationId::random().unwrap(),
            owner: self.admin.record().account_id,
            identity_key: CompositeKey::from_public(secret.public_key()),
            wireguard_key: None,
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: Vec::new(),
        };
        let id = record.installation_id.0;
        let op = Operation::AddMachine(record);
        let proof = prove_possession(&self.id, &op, &secret).unwrap();
        self.commit(propose(&self.verifier.view(), op, &self.admin, Some(proof)).unwrap());
        (id, secret)
    }

    /// Remove a host.
    fn remove_host(&mut self, id: [u8; 16]) {
        let op = Operation::RemoveMachine(InstallationId(id));
        self.commit(propose(&self.verifier.view(), op, &self.admin, None).unwrap());
    }

    /// Countersign as the keeper, apply and keep the change.
    fn commit(&mut self, delta: Delta) {
        let bytes = order(delta, &self.keeper);
        self.verifier.offer(&bytes).unwrap();
        self.changes.push(bytes);
    }

    /// The changes after `generation`, as the server's roster route returns them.
    fn after(&self, generation: u64) -> Vec<&[u8]> {
        self.changes
            .iter()
            .skip(usize::try_from(generation).unwrap())
            .map(Vec::as_slice)
            .collect()
    }

    /// The state at the head.
    fn view(&self) -> std::sync::Arc<RosterState> {
        self.verifier.view()
    }
}

/// Countersign `delta` with the keeper's ordering signature.
fn order(mut delta: Delta, keeper: &RoleKey) -> Vec<u8> {
    let digest = delta.digest();
    delta.keeper_sig = Some(keeper.sign(contexts::ORDER, &digest.0).unwrap());
    delta.to_bytes()
}

/// Run the post-quantum exchange against a node that proves with `node_key`, while the browser
/// pins `pinned` for `host`. Returns the browser's verdict.
fn handshake(
    host: [u8; 16],
    pinned: &[u8],
    node_key: &infraternal_sig::SecretKey,
) -> Result<(), PqError> {
    let binding = Binding {
        browser_wg: [1; 32],
        node_wg: [2; 32],
        target_host_id: host,
        pair_token: [4; 16],
    };
    let pin = PinnedNodeVerifier::new(host, pinned).unwrap();
    let kem = MlKem1024Initiator::generate().unwrap();
    let hello = pq::initiator_hello(&kem).unwrap();
    let prover = CompositeNodeProver { key: node_key };
    let (reply, _) = pq::responder_reply(&binding, &hello, &MlKem1024Responder, &prover).unwrap();
    pq::initiator_finish(&binding, &kem, &reply, &pin).map(|_| ())
}

/// A fresh browser with only the anchor verifies genesis and the changes, and the host's
/// rostered key completes the handshake.
#[test]
fn a_rostered_host_key_opens_the_handshake() {
    let mut deployment = Deployment::new();
    let (host, secret) = deployment.add_host();
    let roster = TabRoster::open(
        &deployment.anchor(0),
        None,
        Some(&deployment.genesis),
        &deployment.after(0),
    )
    .unwrap();
    assert_eq!(roster.generation(), 1);
    let key = roster.node_identity(host).expect("rostered host");
    assert_eq!(key, secret.public_key().to_bytes().to_vec());
    handshake(host, &key, &secret).unwrap();
}

/// Forged key: a server that swaps in its own node key (to sit in the middle) cannot produce a
/// proof under the rostered key, and a host the roster does not list has no key at all.
#[test]
fn a_substituted_node_key_is_refused() {
    let mut deployment = Deployment::new();
    let (host, _) = deployment.add_host();
    let roster = TabRoster::open(
        &deployment.anchor(0),
        None,
        Some(&deployment.genesis),
        &deployment.after(0),
    )
    .unwrap();
    let rostered = roster.node_identity(host).unwrap();
    let impostor = infraternal_sig::SecretKey::generate().unwrap();
    assert_eq!(
        handshake(host, &rostered, &impostor),
        Err(PqError::NodeProof)
    );
    assert_eq!(roster.node_identity([9; 16]), None);
}

/// Forged roster: a change the server edited (here, the admitted machine's bytes changed after
/// the admin signed) is refused as tampering, and so is a genesis for another deployment.
#[test]
fn a_roster_the_admins_did_not_sign_is_refused() {
    let mut deployment = Deployment::new();
    deployment.add_host();
    let mut forged = deployment.changes[0].clone();
    // Past the 109-byte header, inside the machine record the admin signed.
    forged[129] ^= 1;
    assert!(matches!(
        TabRoster::open(
            &deployment.anchor(0),
            None,
            Some(&deployment.genesis),
            &[&forged]
        ),
        Err(PinError::Tampered(_))
    ));

    let other = Deployment::new();
    assert!(matches!(
        TabRoster::open(&deployment.anchor(0), None, Some(&other.genesis), &[]),
        Err(PinError::Tampered(_))
    ));
}

/// Rollback: after this account saw generation 2 (a host removed), a server that serves the
/// roster only up to generation 1 (host still present) is refused, both through the sealed
/// anchor's floor on a fresh browser and through the browser's saved copy.
#[test]
fn an_older_roster_is_refused() {
    let mut deployment = Deployment::new();
    let (host, _) = deployment.add_host();
    deployment.remove_host(host);

    let current = TabRoster::open(
        &deployment.anchor(0),
        None,
        Some(&deployment.genesis),
        &deployment.after(0),
    )
    .unwrap();
    assert_eq!(current.generation(), 2);
    assert_eq!(current.node_identity(host), None);
    let sealed = current.anchor();
    assert_eq!(sealed.floor, 2);

    // A fresh browser unseals the anchor; the server withholds the removal.
    let withheld = &deployment.after(0)[..1];
    assert_eq!(
        TabRoster::open(&sealed, None, Some(&deployment.genesis), withheld).err(),
        Some(PinError::Rollback { floor: 2, got: 1 })
    );

    // A browser with its saved copy at 2 keeps it; the server cannot move it back.
    let (checkpoint, pin) = current.saved();
    let reopened = TabRoster::open(
        &deployment.anchor(0),
        Some(SavedCopy {
            anchor: sealed,
            checkpoint: &checkpoint,
            pin: &pin,
        }),
        Some(&deployment.genesis),
        &[],
    )
    .unwrap();
    assert_eq!(reopened.generation(), 2);
    assert_eq!(reopened.node_identity(host), None);
}

/// A change that does not extend the saved head (another branch at the same generation) is
/// refused as tampering.
#[test]
fn a_branch_that_does_not_extend_the_saved_head_is_refused() {
    let mut deployment = Deployment::new();
    deployment.add_host();
    let opened = TabRoster::open(
        &deployment.anchor(0),
        None,
        Some(&deployment.genesis),
        &deployment.after(0),
    )
    .unwrap();
    let saved = opened.saved();

    // Another branch from genesis: same generation 1, then 2. The tab saw a different 1.
    let mut branch = Deployment {
        changes: Vec::new(),
        verifier: Verifier::from_genesis(&deployment.genesis, &deployment.pin).unwrap(),
        ..deployment
    };
    branch.add_host();
    let admitted = only_host(&branch);
    branch.remove_host(admitted);
    let result = TabRoster::open(
        &branch.anchor(0),
        Some(SavedCopy {
            anchor: opened.anchor(),
            checkpoint: &saved.0,
            pin: &saved.1,
        }),
        None,
        &branch.after(1),
    );
    assert!(
        matches!(result, Err(PinError::Tampered(_))),
        "{:?}",
        result.err()
    );
}

/// A browser whose saved copy was written under older roster rules replays from genesis, and the
/// replay must reach the head that copy named (#951). The tab saw a host added and then removed.
/// A keeper serving another history of the same length, which keeps the host and adds another
/// instead, passes the floor alone but is refused once the head is required. The true history
/// still opens, and a replay that stops short of the seen head is a rollback.
#[test]
fn a_replay_must_reach_the_head_an_old_copy_saw() {
    let mut deployment = Deployment::new();
    let (host, _) = deployment.add_host();
    let first_changes = deployment.changes.clone();
    let first_verifier = deployment.verifier.clone();
    deployment.remove_host(host);
    let seen_pin = TabRoster::open(
        &deployment.anchor(0),
        None,
        Some(&deployment.genesis),
        &deployment.after(0),
    )
    .unwrap()
    .saved()
    .1;
    let seen = SeenHead::from_pin_bytes(&seen_pin).unwrap();
    assert_eq!(seen.generation, 2);
    let true_history = deployment.changes.clone();

    let open_true = |seen: SeenHead, changes: &[Vec<u8>]| {
        let changes: Vec<&[u8]> = changes.iter().map(Vec::as_slice).collect();
        TabRoster::open_reaching(
            &deployment.anchor(0),
            seen,
            Some(&deployment.genesis),
            &changes,
        )
    };
    let reopened = open_true(seen, &true_history).unwrap();
    assert_eq!(reopened.generation(), 2);
    assert_eq!(reopened.node_identity(host), None);
    assert_eq!(
        open_true(seen, &true_history[..1]).err(),
        Some(PinError::Rollback { floor: 2, got: 1 })
    );
    let mut elsewhere = seen;
    elsewhere.deployment.0[0] ^= 1;
    assert_eq!(
        open_true(elsewhere, &true_history).err(),
        Some(PinError::Tampered(RosterError::WrongDeployment))
    );

    // Another history at generation 2: the same first change, then an addition, not the removal.
    let genesis = deployment.genesis.clone();
    let mut branch = Deployment {
        changes: first_changes,
        verifier: first_verifier,
        ..deployment
    };
    branch.add_host();
    let floor_only =
        TabRoster::open(&branch.anchor(2), None, Some(&genesis), &branch.after(0)).unwrap();
    assert!(
        floor_only.node_identity(host).is_some(),
        "the floor alone accepts the branch that keeps the removed host"
    );
    let result =
        TabRoster::open_reaching(&branch.anchor(0), seen, Some(&genesis), &branch.after(0));
    assert_eq!(
        result.err(),
        Some(PinError::Tampered(RosterError::PinMismatch))
    );
}

/// A saved copy is bound to the genesis it was verified from: the same deployment with another
/// genesis digest is refused inside the verifier, whatever the caller checked (#580 review P3.10).
#[test]
fn a_saved_copy_of_another_genesis_is_refused() {
    let mut deployment = Deployment::new();
    deployment.add_host();
    let opened = TabRoster::open(
        &deployment.anchor(0),
        None,
        Some(&deployment.genesis),
        &deployment.after(0),
    )
    .unwrap();
    let (checkpoint, pin) = opened.saved();
    let mut other = deployment.anchor(0);
    other.genesis.digest.0[0] ^= 1;
    let result = TabRoster::open(
        &other,
        Some(SavedCopy {
            anchor: opened.anchor(),
            checkpoint: &checkpoint,
            pin: &pin,
        }),
        None,
        &[],
    );
    assert_eq!(
        result.err(),
        Some(PinError::Tampered(RosterError::PinMismatch))
    );

    // The saved anchor's own floor raises the floor too: a copy saved at 1 cannot reopen below it.
    let mut ahead = opened.anchor();
    ahead.floor = 5;
    let result = TabRoster::open(
        &deployment.anchor(0),
        Some(SavedCopy {
            anchor: ahead,
            checkpoint: &checkpoint,
            pin: &pin,
        }),
        None,
        &[],
    );
    assert_eq!(result.err(), Some(PinError::Rollback { floor: 5, got: 1 }));
}

/// The one host a branch admitted, to remove it again (any change at generation 2 will do).
fn only_host(branch: &Deployment) -> [u8; 16] {
    branch.view().machines().next().unwrap().installation_id.0
}

/// Missing roster: with no saved copy and no genesis from the server, the tab has nothing to
/// verify and refuses; a wrong anchor format is refused too.
#[test]
fn no_roster_fails_closed() {
    let deployment = Deployment::new();
    assert_eq!(
        TabRoster::open(&deployment.anchor(0), None, None, &[]).err(),
        Some(PinError::Missing)
    );
    assert_eq!(Anchor::from_bytes(&[0; 12]), Err(PinError::Malformed));
    let anchor = deployment.anchor(7);
    assert_eq!(Anchor::from_bytes(&anchor.to_bytes()), Ok(anchor));
    let mut wrong = anchor.to_bytes();
    wrong[0] = b'X';
    assert_eq!(Anchor::from_bytes(&wrong), Err(PinError::Malformed));
}

/// A server that skips a change gives the tab what verified before the gap, never more.
#[test]
fn a_gap_keeps_what_verified() {
    let mut deployment = Deployment::new();
    deployment.add_host();
    deployment.add_host();
    deployment.add_host();
    let all = deployment.after(0);
    let gapped = [all[0], all[2]];
    let roster = TabRoster::open(
        &deployment.anchor(0),
        None,
        Some(&deployment.genesis),
        &gapped,
    )
    .unwrap();
    assert_eq!(roster.generation(), 1);
}

/// Where the tab roster vector lives. The TypeScript tests feed it to the real WASM build.
const VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/vectors/browser-roster/tab-roster-v1.json"
);

/// Standard base64, as the server's roster route sends bytes.
fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Decode standard base64 from the vector.
fn unb64(value: &serde_json::Value) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(value.as_str().unwrap())
        .unwrap()
}

/// Regenerate the vector: `cargo test -p infraternal-browser-peer --test roster_pin --
/// --ignored write_tab_roster_vector`. Keys are random, so only rerun it on purpose.
///
/// Chain: generation 1 adds host A, 2 adds host B, 3 removes host A. `forged` is change 1 with a
/// flipped byte inside the signed machine record.
#[test]
#[ignore = "writes contracts/vectors/browser-roster/tab-roster-v1.json"]
fn write_tab_roster_vector() {
    let mut deployment = Deployment::new();
    let (a, a_key) = deployment.add_host();
    let (b, b_key) = deployment.add_host();
    deployment.remove_host(a);
    let mut forged = deployment.changes[0].clone();
    forged[129] ^= 1;
    let vector = serde_json::json!({
        "description": "A signed roster for the tab roster pin tests (#580 JPIN, D449). Written by crates/infraternal-browser-peer/tests/roster_pin.rs write_tab_roster_vector.",
        "anchor": b64(&deployment.anchor(0).to_bytes()),
        "genesis": b64(&deployment.genesis),
        "changes": deployment.changes.iter().map(|c| b64(c)).collect::<Vec<_>>(),
        "forged_change": b64(&forged),
        "host_a": b64(&a),
        "host_a_identity": b64(&a_key.public_key().to_bytes()),
        "host_b": b64(&b),
        "host_b_identity": b64(&b_key.public_key().to_bytes()),
    });
    std::fs::create_dir_all(std::path::Path::new(VECTOR).parent().unwrap()).unwrap();
    std::fs::write(
        VECTOR,
        serde_json::to_string_pretty(&vector).unwrap() + "\n",
    )
    .unwrap();
}

/// The committed vector still verifies with this code: genesis and all three changes apply,
/// host B is listed with its key, removed host A is not, and the forged change is refused.
#[test]
fn the_committed_vector_verifies() {
    let vector: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(VECTOR).unwrap()).unwrap();
    let anchor = Anchor::from_bytes(&unb64(&vector["anchor"])).unwrap();
    let genesis = unb64(&vector["genesis"]);
    let changes: Vec<Vec<u8>> = vector["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(unb64)
        .collect();
    let refs: Vec<&[u8]> = changes.iter().map(Vec::as_slice).collect();
    let roster = TabRoster::open(&anchor, None, Some(&genesis), &refs).unwrap();
    assert_eq!(roster.generation(), 3);
    let host = |name: &str| -> [u8; 16] { unb64(&vector[name]).try_into().unwrap() };
    assert_eq!(roster.node_identity(host("host_a")), None);
    assert_eq!(
        roster.node_identity(host("host_b")),
        Some(unb64(&vector["host_b_identity"]))
    );
    let forged = unb64(&vector["forged_change"]);
    assert!(matches!(
        TabRoster::open(&anchor, None, Some(&genesis), &[&forged]),
        Err(PinError::Tampered(_))
    ));
}

/// The tab names the head digest at every generation it verified, so a first anchor's pin can
/// be checked at its own generation (contract first-anchor §8, #897 FA2). From a saved copy, the
/// generations below the copy were not re-verified and have no head.
#[test]
fn head_at_names_each_verified_generation() {
    let mut deployment = Deployment::new();
    deployment.add_host();
    deployment.add_host();
    deployment.add_host();
    let mut replay = Verifier::from_genesis(&deployment.genesis, &deployment.pin).unwrap();
    let mut heads = vec![replay.head()];
    for change in &deployment.changes {
        replay.offer(change).unwrap();
        heads.push(replay.head());
    }

    let fresh = TabRoster::open(
        &deployment.anchor(0),
        None,
        Some(&deployment.genesis),
        &deployment.after(0),
    )
    .unwrap();
    assert_eq!(heads.len(), 4);
    for head in &heads {
        assert_eq!(fresh.head_at(head.generation), Some(head.digest));
    }
    assert_eq!(fresh.head_at(4), None);
    assert_eq!(fresh.genesis(), deployment.pin);

    // A tab that stopped at generation 1 saved its copy there; reopening it verifies 2 and 3.
    let first = TabRoster::open(
        &deployment.anchor(0),
        None,
        Some(&deployment.genesis),
        &deployment.after(0)[..1],
    )
    .unwrap();
    let (checkpoint, pin) = first.saved();
    let reopened = TabRoster::open(
        &deployment.anchor(0),
        Some(SavedCopy {
            anchor: first.anchor(),
            checkpoint: &checkpoint,
            pin: &pin,
        }),
        None,
        &deployment.after(1),
    )
    .unwrap();
    assert_eq!(reopened.head_at(0), None);
    for head in &heads[1..] {
        assert_eq!(reopened.head_at(head.generation), Some(head.digest));
    }
}

/// Where the checkpoint vector lives. It holds a native checkpoint of the tab roster vector's
/// head, with its pin under the current rules (v2) and under the rules before #951 A4″ (v1).
/// The TypeScript tests give both to the real WASM build: the v2 copy must open there and the
/// v1 copy must be refused, so native code and the vendored WebAssembly never land apart
/// (#951).
const CHECKPOINT_VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/vectors/browser-roster/tab-roster-checkpoint-v2.json"
);

/// The checkpoint vector as native code computes it from the committed tab roster vector. The
/// checkpoint encoding is deterministic, so this is the same JSON every run.
fn checkpoint_vector() -> serde_json::Value {
    let vector: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(VECTOR).unwrap()).unwrap();
    let anchor = Anchor::from_bytes(&unb64(&vector["anchor"])).unwrap();
    let genesis = unb64(&vector["genesis"]);
    let changes: Vec<Vec<u8>> = vector["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(unb64)
        .collect();
    let refs: Vec<&[u8]> = changes.iter().map(Vec::as_slice).collect();
    let roster = TabRoster::open(&anchor, None, Some(&genesis), &refs).unwrap();
    let (checkpoint, pin) = roster.saved();
    let v1 = infraternal_roster::Pin {
        state_digest: infraternal_roster::Digest::of(
            b"infraternal roster checkpoint digest v1",
            &[&checkpoint],
        ),
        ..infraternal_roster::Pin::from_bytes(&pin).unwrap()
    };
    serde_json::json!({
        "description": "A native checkpoint of tab-roster-v1.json's head (generation 3), with its pin under the roster rules v2 and v1 (#951 A4″). Written by crates/infraternal-browser-peer/tests/roster_pin.rs write_tab_checkpoint_vector.",
        "anchor": b64(&roster.anchor().to_bytes()),
        "generation": roster.generation(),
        "checkpoint": b64(&checkpoint),
        "pin_v2": b64(&pin),
        "pin_v1": b64(&v1.to_bytes()),
    })
}

/// Regenerate the checkpoint vector with
/// `cargo test -p infraternal-browser-peer --test roster_pin -- --ignored write_tab_checkpoint_vector`.
/// Rerun it only when the checkpoint rules change.
#[test]
#[ignore = "writes contracts/vectors/browser-roster/tab-roster-checkpoint-v2.json"]
fn write_tab_checkpoint_vector() {
    std::fs::write(
        CHECKPOINT_VECTOR,
        serde_json::to_string_pretty(&checkpoint_vector()).unwrap() + "\n",
    )
    .unwrap();
}

/// The committed checkpoint vector is what native code computes now, its v2 copy reopens
/// natively at generation 3, and its v1 copy is refused as tampering.
#[test]
fn the_committed_checkpoint_vector_matches_native() {
    let committed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(CHECKPOINT_VECTOR).unwrap()).unwrap();
    assert_eq!(committed, checkpoint_vector());
    let anchor = Anchor::from_bytes(&unb64(&committed["anchor"])).unwrap();
    let checkpoint = unb64(&committed["checkpoint"]);
    let open = |pin: &[u8]| {
        TabRoster::open(
            &anchor,
            Some(SavedCopy {
                anchor,
                checkpoint: &checkpoint,
                pin,
            }),
            None,
            &[],
        )
    };
    assert_eq!(open(&unb64(&committed["pin_v2"])).unwrap().generation(), 3);
    assert_eq!(
        open(&unb64(&committed["pin_v1"])).err(),
        Some(PinError::Tampered(RosterError::PinMismatch))
    );
}
