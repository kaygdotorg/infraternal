//! Shared fixtures for the roster tests: a one-admin genesis, machine keys,
//! and the keeper countersignature step done by hand.

#![allow(dead_code, clippy::unwrap_used)]

use infraternal_roster::object::{Approver, Header, ObjectType, RawSignature, contexts};
use infraternal_roster::{
    AccountId, Delta, DeploymentId, GenesisBuilder, GenesisPin, InstallMode, InstallationId,
    LocalAdminKey, MachineKind, MachineRecord, Operation, RoleKey, RosterState, TagId, Verifier,
    propose, prove_possession,
};

/// The account the fixture's admin belongs to, and the owner of every host
/// [`machine`] makes, so a join key the admin issues may admit them.
pub const FIXTURE_OWNER: AccountId = AccountId([0x0a; 16]);

/// A deployment with one admin, one keeper and no machines.
pub struct Fixture {
    /// Deployment ID.
    pub deployment: DeploymentId,
    /// The only admin.
    pub admin: LocalAdminKey,
    /// The keeper role key.
    pub keeper: RoleKey,
    /// Signed genesis bytes.
    pub genesis: Vec<u8>,
    /// Its pin.
    pub pin: GenesisPin,
}

impl Fixture {
    /// Build and sign a fresh genesis.
    pub fn new() -> Self {
        let deployment = DeploymentId::random().unwrap();
        let admin = LocalAdminKey::generate(FIXTURE_OWNER).unwrap();
        let keeper = RoleKey::generate().unwrap();
        let builder = GenesisBuilder::new(deployment)
            .admin(admin.record())
            .delegation(keeper.delegation(infraternal_roster::Role::Keeper, 1));
        let pin = builder.pin().unwrap();
        let genesis = builder.sign(&[&admin], &keeper).unwrap();
        Self {
            deployment,
            admin,
            keeper,
            genesis: genesis.to_bytes(),
            pin,
        }
    }

    /// A verifier started from this genesis.
    pub fn verifier(&self) -> Verifier {
        Verifier::from_genesis(&self.genesis, &self.pin).unwrap()
    }
}

/// The next unused mesh IPv4 address for a fixture host. A live address is
/// held by one device only, so every fixture host gets its own, counting up
/// from 100.80.1.0; tests that pick an address by hand use 100.80.0.x and
/// never meet one of these.
pub fn next_mesh_v4() -> [u8; 4] {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x0100);
    let [_, _, high, low] = NEXT
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        .to_be_bytes();
    [100, 80, high, low]
}

/// A fresh host record with random keys, owned by [`FIXTURE_OWNER`], and its
/// secret.
pub fn machine(tags: Vec<TagId>) -> (MachineRecord, infraternal_sig::SecretKey) {
    let secret = infraternal_sig::SecretKey::generate().unwrap();
    let mut wg = [0u8; 32];
    getrandom::fill(&mut wg).unwrap();
    let record = MachineRecord {
        installation_id: InstallationId::random().unwrap(),
        owner: FIXTURE_OWNER,
        identity_key: infraternal_roster::CompositeKey::from_public(secret.public_key()),
        wireguard_key: Some(wg),
        kind: MachineKind::Host,
        mode: InstallMode::System,
        execution_uid: None,
        mesh_v4: Some(next_mesh_v4()),
        mesh_v6: None,
        tags,
    };
    (record, secret)
}

/// Countersign a proposal with `keeper`, as the roster keeper would.
pub fn order(mut delta: Delta, keeper: &RoleKey) -> Vec<u8> {
    let digest = delta.digest();
    delta.keeper_sig = Some(keeper.sign(contexts::ORDER, &digest.0).unwrap());
    delta.to_bytes()
}

/// An ordered change of `op` on `state`'s head, approved by `approver` and
/// signed with `sign` under that approver's context, then countersigned by
/// the keeper, all without asking the builder.
///
/// A builder refusal alone stops nothing a dishonest key holder signs by
/// hand, so a test offers this to prove the verifier refuses the change on
/// its own. Offer it to a clone of the verifier: a refused change can be
/// fork evidence that halts the one the test goes on with.
pub fn hand_signed_by(
    fx: &Fixture,
    state: &RosterState,
    op: Operation,
    subject_sig: Option<RawSignature>,
    approver: Approver,
    sign: impl FnOnce(&str, &[u8]) -> RawSignature,
) -> Vec<u8> {
    let mut delta = Delta {
        header: Header {
            deployment: fx.deployment,
            generation: state.generation() + 1,
            parent: state.head(),
            object_type: ObjectType::Delta,
        },
        op,
        approver: Some(approver),
        keeper_id: state.keeper().delegation_id,
        subject_sig,
        approver_sig: None,
        keeper_sig: None,
    };
    let digest = delta.digest();
    delta.approver_sig = Some(sign(approver.context(), &digest.0));
    order(delta, &fx.keeper)
}

/// An ordered `AddMachine` change on top of `state`.
pub fn add_machine_change(
    fx: &Fixture,
    state: &RosterState,
    record: &MachineRecord,
    secret: &infraternal_sig::SecretKey,
) -> Vec<u8> {
    let op = Operation::AddMachine(record.clone());
    let proof = prove_possession(&fx.deployment, &op, secret).unwrap();
    order(
        propose(state, op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    )
}

/// An ordered change for an operation that adds no key.
pub fn plain_change(fx: &Fixture, state: &RosterState, op: Operation) -> Vec<u8> {
    order(propose(state, op, &fx.admin, None).unwrap(), &fx.keeper)
}

/// A signature over nothing useful, to test refusal of bad proofs.
pub fn junk_signature() -> RawSignature {
    let secret = infraternal_sig::SecretKey::generate().unwrap();
    RawSignature::from_sig(&secret.sign("infraternal/test/v1", b"junk").unwrap())
}

/// A clock with real monotonic time and no trusted wall time, for keeper
/// calls such as `order` that only check the settle window.
#[cfg(feature = "keeper")]
pub struct SystemClock;

#[cfg(feature = "keeper")]
impl infraternal_roster::keeper::TrustedClock for SystemClock {
    fn now(&self) -> Option<u64> {
        None
    }
}

/// Confirm a reopened keeper's head the way live peers do after a normal
/// restart: every member reports the head and the settle window passes.
#[cfg(feature = "keeper")]
pub fn confirm_restart(keeper: &mut infraternal_roster::keeper::Keeper) {
    use infraternal_roster::keeper::{Continuity, PEER_SETTLE, TrustedClock};
    use std::time::Instant;

    /// A clock that only supplies the monotonic instant for the window.
    struct At(Instant);
    impl TrustedClock for At {
        fn now(&self) -> Option<u64> {
            None
        }
        fn monotonic_now(&self) -> Instant {
            self.0
        }
    }

    let head = keeper.head();
    let members: Vec<_> = keeper
        .view()
        .machines()
        .map(|m| m.installation_id)
        .collect();
    let start = Instant::now();
    for id in &members {
        keeper.peer_head(*id, head, &At(start));
    }
    keeper.peer_head(members[0], head, &At(start + PEER_SETTLE));
    assert_eq!(keeper.continuity(), &Continuity::Proven);
}
