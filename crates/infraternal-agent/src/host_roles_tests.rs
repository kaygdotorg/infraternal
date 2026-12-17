//! Host roles: each capability check, the signed report, the apply loop driven only by the
//! verified roster, and statements a reader must refuse (#801 U5 S4).
//!
//! The roster at generation 0 is a real admin-signed genesis, verified from its pin. Tag
//! changes after it are later generations of the same view built by hand: the tag operation
//! (15) is wired into the verifier by U5 lane (a), and this module only reads what the
//! verifier hands it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use infraternal_roster::host_statement::{Reason, RoleState, Statement};
use infraternal_roster::{
    AccountId, GenesisBuilder, InstallMode, LocalAdminKey, MachineKind, Role, RoleKey, Verifier,
};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The fixed `issued_at` of every statement here.
const NOW: u64 = 1_765_400_000;

/// The account owning the fixture's hosts (also the admin's account).
const OWNER: AccountId = AccountId([0x0a; 16]);

/// Facts of a host that can hold every role it has a handle for.
fn capable(built_in: BTreeSet<HostRole>) -> HostFacts {
    HostFacts {
        built_in,
        relay_off: false,
        system_install: true,
        low_ports: true,
        relay_socket: false,
        persistent_free: Some(MIN_FREE_BYTES * 4),
    }
}

/// Every role built in.
fn all_roles() -> BTreeSet<HostRole> {
    HostRole::ALL.into_iter().collect()
}

/// A host record with `key` and `tags`, in the mesh.
fn record(host: InstallationId, key: &SecretKey, tags: &[HostRole]) -> MachineRecord {
    use sha2::Digest as _;
    let mut tags: Vec<TagId> = tags.iter().map(|role| role.tag()).collect();
    tags.sort_unstable();
    // Distinct per key, so two hosts in one genesis never share a mesh key or address.
    let seed: [u8; 32] = sha2::Sha256::digest(key.public_key().to_bytes()).into();
    MachineRecord {
        installation_id: host,
        owner: OWNER,
        identity_key: CompositeKey::from_public(key.public_key()),
        wireguard_key: Some(seed),
        kind: MachineKind::Host,
        mode: InstallMode::System,
        execution_uid: None,
        mesh_v4: Some([100, 80, seed[0], seed[1] | 1]),
        mesh_v6: None,
        tags,
    }
}

/// The roster as lane (b) would hand it over: settable by the test, never by the host.
#[derive(Default)]
struct Roster(Mutex<Option<OwnRoster>>);

impl VerifiedRoster for Roster {
    fn own(&self) -> Option<OwnRoster> {
        self.0.lock().unwrap().clone()
    }
}

impl Roster {
    /// Move to the next generation with `record` as this host's record.
    fn next(&self, record: Option<MachineRecord>) {
        let mut own = self.0.lock().unwrap();
        let current = own.clone().expect("a genesis first");
        let generation = current.generation + 1;
        *own = Some(OwnRoster {
            deployment: current.deployment,
            generation,
            head: Digest::of(b"host roles test head", &[&generation.to_be_bytes()]),
            record,
        });
    }
}

/// One host in a verified genesis, with its key and its roles object.
struct Host {
    id: InstallationId,
    key: Arc<SecretKey>,
    roster: Arc<Roster>,
    roles: Arc<HostRoles>,
    /// Calls each role's handle saw, in order.
    calls: Arc<Mutex<Vec<(HostRole, bool)>>>,
}

/// A genesis signed by one admin and the keeper, holding this host with `tags` and a second
/// host (`other_tags`), verified from its pin.
fn genesis(
    host: InstallationId,
    key: &SecretKey,
    tags: &[HostRole],
    other_tags: &[HostRole],
) -> OwnRoster {
    let deployment = DeploymentId::random().unwrap();
    let admin = LocalAdminKey::generate(OWNER).unwrap();
    let keeper = RoleKey::generate().unwrap();
    let other_key = SecretKey::generate().unwrap();
    let builder = GenesisBuilder::new(deployment)
        .admin(admin.record())
        .delegation(keeper.delegation(Role::Keeper, 1))
        .machine(record(host, key, tags))
        .machine(record(
            InstallationId::random().unwrap(),
            &other_key,
            other_tags,
        ));
    let pin = builder.pin().unwrap();
    let signed = builder.sign(&[&admin], &keeper).unwrap();
    let verifier = Verifier::from_genesis(&signed.to_bytes(), &pin).unwrap();
    OwnRoster::from_state(&verifier.view(), &host)
}

impl Host {
    /// A host whose genesis record carries `tags`, with handles for `built_in` and `facts`.
    fn new(tags: &[HostRole], built_in: &[HostRole], facts: HostFacts) -> Self {
        Self::with_other(tags, &[], built_in, facts)
    }

    /// The same, with a second host in the roster carrying `other_tags`.
    fn with_other(
        tags: &[HostRole],
        other_tags: &[HostRole],
        built_in: &[HostRole],
        facts: HostFacts,
    ) -> Self {
        let id = InstallationId::random().unwrap();
        let key = Arc::new(SecretKey::generate().unwrap());
        let roster = Arc::new(Roster(Mutex::new(Some(genesis(
            id, &key, tags, other_tags,
        )))));
        let signing = Arc::clone(&key);
        let roles = HostRoles::new(
            id,
            Arc::clone(&roster) as Arc<dyn VerifiedRoster>,
            move || Some(Arc::clone(&signing)),
            move |attached| HostFacts {
                built_in: attached,
                ..facts.clone()
            },
        )
        .with_clock(|| NOW);
        let calls = Arc::new(Mutex::new(Vec::new()));
        for role in built_in {
            let calls = Arc::clone(&calls);
            let role = *role;
            roles.attach(
                role,
                Arc::new(move |on: bool| calls.lock().unwrap().push((role, on))),
            );
        }
        Self {
            id,
            key,
            roster,
            roles: Arc::new(roles),
            calls,
        }
    }

    /// This host's record at the current generation.
    fn record(&self) -> MachineRecord {
        self.roster.own().unwrap().record.unwrap()
    }

    /// Verify `signed` with this host's key from the verified roster.
    fn verify(&self, signed: &[u8]) -> Statement {
        let statement = Statement::verify(signed, &self.record().identity_key).unwrap();
        assert_eq!(statement.host, self.id);
        statement
    }

    /// The switches the handles saw so far: every pass calls every handle with its current
    /// answer, so repeats are folded and the "off" answers before a role first started dropped.
    fn calls(&self) -> Vec<(HostRole, bool)> {
        let mut switched: Vec<(HostRole, bool)> = Vec::new();
        for (role, on) in self.calls.lock().unwrap().iter().copied() {
            let last = switched.iter().rev().find(|(seen, _)| *seen == role);
            if last.map_or(on, |(_, was)| *was != on) {
                switched.push((role, on));
            }
        }
        switched
    }
}

// ---------------------------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------------------------

/// A record for the checks alone.
fn plain_record() -> MachineRecord {
    record(
        InstallationId([1; 16]),
        &SecretKey::generate().unwrap(),
        &[],
    )
}

/// relay: every refusal in order, then green.
#[test]
fn relay_check() {
    let in_mesh = plain_record();
    let facts = capable(all_roles());
    assert_eq!(check_relay(&facts, &in_mesh), None);
    let mut not_built = facts.clone();
    not_built.built_in.remove(&HostRole::Relay);
    assert_eq!(check_relay(&not_built, &in_mesh), Some(Reason::NotBuiltIn));
    let user = HostFacts {
        system_install: false,
        ..facts.clone()
    };
    assert_eq!(check_relay(&user, &in_mesh), Some(Reason::UserInstall));
    let no_port = HostFacts {
        low_ports: false,
        ..facts.clone()
    };
    assert_eq!(check_relay(&no_port, &in_mesh), Some(Reason::UserInstall));
    let off = HostFacts {
        relay_off: true,
        ..facts.clone()
    };
    assert_eq!(check_relay(&off, &in_mesh), Some(Reason::LocalPolicy));
    let outside = MachineRecord {
        wireguard_key: None,
        ..in_mesh
    };
    assert_eq!(check_relay(&facts, &outside), Some(Reason::NotInMesh));
}

/// The server's own host runs its infraternal agent unprivileged (D436): not root and with no
/// right to bind 443. The relay socket the server hands it stands in for the port, so the
/// Relay role the setup genesis gives that host can apply; everything else still counts
/// (#801 L1 slice d).
#[test]
fn a_handed_relay_socket_stands_in_for_the_port() {
    let in_mesh = plain_record();
    let server_host = HostFacts {
        system_install: false,
        low_ports: false,
        relay_socket: true,
        ..capable(all_roles())
    };
    assert_eq!(check_relay(&server_host, &in_mesh), None);
    let without = HostFacts {
        relay_socket: false,
        ..server_host.clone()
    };
    assert_eq!(check_relay(&without, &in_mesh), Some(Reason::UserInstall));
    let off = HostFacts {
        relay_off: true,
        ..server_host.clone()
    };
    assert_eq!(check_relay(&off, &in_mesh), Some(Reason::LocalPolicy));
    let outside = MachineRecord {
        wireguard_key: None,
        ..in_mesh
    };
    assert_eq!(check_relay(&server_host, &outside), Some(Reason::NotInMesh));
    // The socket is for the relay alone: the other roles on 443 still need the port.
    assert_eq!(check_publish(&server_host), Some(Reason::UserInstall));
    assert_eq!(check_ui(&server_host), Some(Reason::UserInstall));
}

/// secrets: built in, persistent storage, the free space floor.
#[test]
fn secrets_check() {
    let facts = capable(all_roles());
    assert_eq!(check_secrets(&facts), None);
    let mut not_built = facts.clone();
    not_built.built_in.remove(&HostRole::Secrets);
    assert_eq!(check_secrets(&not_built), Some(Reason::NotBuiltIn));
    for free in [Some(0), None, Some(MIN_FREE_BYTES - 1)] {
        let short = HostFacts {
            persistent_free: free,
            ..facts.clone()
        };
        assert_eq!(check_secrets(&short), Some(Reason::LowDisk), "{free:?}");
    }
    let floor = HostFacts {
        persistent_free: Some(MIN_FREE_BYTES),
        ..facts
    };
    assert_eq!(check_secrets(&floor), None);
}

/// credential-proxy, publish, ui, logs and backup per the plan table.
#[test]
fn other_role_checks() {
    let record = plain_record();
    let facts = capable(all_roles());
    let none = capable(BTreeSet::new());
    let short = HostFacts {
        persistent_free: Some(0),
        ..facts.clone()
    };
    let user = HostFacts {
        system_install: false,
        ..facts.clone()
    };
    let outside = MachineRecord {
        wireguard_key: None,
        ..record.clone()
    };

    assert_eq!(check_credential_proxy(&facts, &record), None);
    assert_eq!(
        check_credential_proxy(&none, &record),
        Some(Reason::NotBuiltIn)
    );
    assert_eq!(
        check_credential_proxy(&facts, &outside),
        Some(Reason::NotInMesh)
    );
    assert_eq!(
        check_credential_proxy(&short, &record),
        Some(Reason::LowDisk)
    );

    for check in [check_publish, check_ui] {
        assert_eq!(check(&facts), None);
        assert_eq!(check(&none), Some(Reason::NotBuiltIn));
        assert_eq!(check(&user), Some(Reason::UserInstall));
        assert_eq!(check(&short), None, "no data kept");
    }
    for check in [check_logs, check_backup] {
        assert_eq!(check(&facts), None);
        assert_eq!(check(&none), Some(Reason::NotBuiltIn));
        assert_eq!(check(&short), Some(Reason::LowDisk));
        assert_eq!(check(&user), None, "a one-user install may keep data");
    }
}

/// A tag this build does not know is `unknown-role`; a known one goes to its check.
#[test]
fn unknown_role_check() {
    let record = plain_record();
    let facts = capable(all_roles());
    assert_eq!(
        check(&TagId([0x44; 16]), &facts, &record),
        Some(Reason::UnknownRole)
    );
    assert_eq!(
        check(&infraternal_roster::roles::role_tag("vpn"), &facts, &record),
        Some(Reason::UnknownRole)
    );
    for role in HostRole::ALL {
        assert_eq!(check(&role.tag(), &facts, &record), None, "{role:?}");
    }
}

/// The real probe: a folder on disk has free space; a memory-backed one reports 0.
#[test]
fn probe_reads_storage() {
    let disk = std::env::current_dir().unwrap();
    let facts = HostFacts::probe(Some(&disk), BTreeSet::new(), true);
    assert!(facts.relay_off);
    assert!(facts.persistent_free.is_some_and(|free| free > 0));
    let shm = Path::new("/dev/shm");
    if nix::sys::statfs::statfs(shm)
        .is_ok_and(|stats| stats.filesystem_type() == nix::sys::statfs::TMPFS_MAGIC)
    {
        let facts = HostFacts::probe(Some(shm), BTreeSet::new(), false);
        assert_eq!(facts.persistent_free, Some(0));
    }
    assert_eq!(
        HostFacts::probe(None, BTreeSet::new(), false).persistent_free,
        None
    );
}

// ---------------------------------------------------------------------------------------------
// Capability report
// ---------------------------------------------------------------------------------------------

/// The report covers every role, ascending, signed at the verified generation, and verifies
/// with the key the verified genesis pins for this host.
#[test]
fn report_is_signed_at_the_verified_generation() {
    let facts = HostFacts {
        persistent_free: Some(0),
        ..capable(BTreeSet::new())
    };
    let host = Host::new(&[], &[HostRole::Secrets, HostRole::Relay], facts);
    let Answer::Signed(signed) = host.roles.report(&[]).unwrap() else {
        panic!("refused")
    };
    let statement = host.verify(&signed);
    let own = host.roster.own().unwrap();
    assert_eq!(statement.roster_generation, own.head);
    assert_eq!(statement.deployment, own.deployment);
    let Body::Capability(lines) = statement.body else {
        panic!("not a report")
    };
    let mut expected: Vec<TagId> = HostRole::ALL.iter().map(|role| role.tag()).collect();
    expected.sort_unstable();
    assert_eq!(
        lines.iter().map(|line| line.role).collect::<Vec<_>>(),
        expected
    );
    let reason = |role: HostRole| {
        lines
            .iter()
            .find(|line| line.role == role.tag())
            .unwrap()
            .refusal
    };
    assert_eq!(reason(HostRole::Secrets), Some(Reason::LowDisk));
    assert_eq!(reason(HostRole::Relay), None);
    assert_eq!(reason(HostRole::Backup), Some(Reason::NotBuiltIn));
}

/// Asking again reuses the signed report; a new generation signs a new one. An unknown tag
/// asked for is answered `unknown-role`.
#[test]
fn report_cache_and_asked_tags() {
    let host = Host::new(&[], &[HostRole::Secrets], capable(BTreeSet::new()));
    let Answer::Signed(first) = host.roles.report(&[]).unwrap() else {
        panic!("refused")
    };
    let Answer::Signed(again) = host.roles.report(&[]).unwrap() else {
        panic!("refused")
    };
    assert!(Arc::ptr_eq(&first, &again), "same generation, same lines");
    host.roster.next(Some(host.record()));
    let Answer::Signed(later) = host.roles.report(&[]).unwrap() else {
        panic!("refused")
    };
    assert_ne!(first, later);

    let unknown = TagId([0x44; 16]);
    let asked = [HostRole::Secrets.tag(), unknown, HostRole::Secrets.tag()];
    let Answer::Signed(signed) = host.roles.report(&asked).unwrap() else {
        panic!("refused")
    };
    let Body::Capability(lines) = host.verify(&signed).body else {
        panic!("not a report")
    };
    assert_eq!(lines.len(), 2);
    for line in lines {
        let expected = if line.role == unknown {
            Some(Reason::UnknownRole)
        } else {
            None
        };
        assert_eq!(line.refusal, expected);
    }
}

/// A host signs nothing a reader could not check: no verified roster, no durable key, a
/// roster that pins another key, or no own record. The answer is the bare reason.
#[test]
fn report_refusals_are_unsigned() {
    let host = Host::new(&[], &[], capable(BTreeSet::new()));
    *host.roster.0.lock().unwrap() = None;
    assert_eq!(
        host.roles.report(&[]).unwrap(),
        Answer::Refused(Reason::RosterNotVerified)
    );
    assert_eq!(
        host.roles.statuses(),
        Answer::Refused(Reason::RosterNotVerified)
    );

    let host = Host::new(&[], &[], capable(BTreeSet::new()));
    let keyless = HostRoles::new(
        host.id,
        Arc::clone(&host.roster) as Arc<dyn VerifiedRoster>,
        || None,
        capable,
    );
    assert_eq!(
        keyless.report(&[]).unwrap(),
        Answer::Refused(Reason::NoDurableIdentity)
    );

    let stranger = Arc::new(SecretKey::generate().unwrap());
    let other_key = HostRoles::new(
        host.id,
        Arc::clone(&host.roster) as Arc<dyn VerifiedRoster>,
        move || Some(Arc::clone(&stranger)),
        capable,
    );
    assert_eq!(
        other_key.report(&[]).unwrap(),
        Answer::Refused(Reason::NoDurableIdentity)
    );

    host.roster.next(None);
    assert_eq!(
        host.roles.report(&[]).unwrap(),
        Answer::Refused(Reason::RosterNotVerified)
    );
}

/// Prints what a report costs: one signature and its bytes (no assertion on time).
#[test]
fn report_cost() {
    let host = Host::new(&[], &[HostRole::Secrets], capable(BTreeSet::new()));
    let started = std::time::Instant::now();
    let Answer::Signed(signed) = host.roles.report(&[]).unwrap() else {
        panic!("refused")
    };
    let first = started.elapsed();
    let started = std::time::Instant::now();
    let _ = host.roles.report(&[]).unwrap();
    let cached = started.elapsed();
    let started = std::time::Instant::now();
    let statuses = {
        host.roster
            .next(Some(record(host.id, &host.key, &[HostRole::Secrets])));
        host.roles.roster_changed().unwrap()
    };
    let status = started.elapsed();
    eprintln!(
        "U5 report: {} bytes, first {first:?} (signs), again {cached:?} (cached); \
         status: {} bytes, one apply pass {status:?}",
        signed.len(),
        statuses[0].len(),
    );
    assert_eq!(signed.len(), HEAD + 2 + 7 * 18 + SIG);
    assert_eq!(statuses[0].len(), HEAD + 16 + 1 + 2 + SIG);
}

/// Shared head bytes of a host statement.
const HEAD: usize = infraternal_roster::host_statement::HEAD_BYTES;
/// Composite signature bytes.
const SIG: usize = infraternal_sig::SIGNATURE_BYTES;

// ---------------------------------------------------------------------------------------------
// Apply loop
// ---------------------------------------------------------------------------------------------

/// The status the host signed for `role` in `signed`.
fn state_in(host: &Host, signed: &[Arc<[u8]>], role: HostRole) -> RoleState {
    signed
        .iter()
        .map(|bytes| host.verify(bytes))
        .find_map(|statement| match statement.body {
            Body::RoleStatus { role: tag, state } if tag == role.tag() => Some(state),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no status for {role:?}"))
}

/// A tag added in a new generation is checked, started, and answered `applied`, signed at that
/// generation.
#[test]
fn tag_added_then_applied() {
    let host = Host::new(&[], &[HostRole::Secrets], capable(BTreeSet::new()));
    assert!(host.roles.roster_changed().unwrap().is_empty(), "no roles");
    assert!(!host.roles.in_force(HostRole::Secrets));

    host.roster
        .next(Some(record(host.id, &host.key, &[HostRole::Secrets])));
    let signed = host.roles.roster_changed().unwrap();
    assert_eq!(
        state_in(&host, &signed, HostRole::Secrets),
        RoleState::Applied
    );
    assert_eq!(
        host.verify(&signed[0]).roster_generation,
        host.roster.own().unwrap().head
    );
    assert!(host.roles.in_force(HostRole::Secrets));
    assert!(SignedRoles(Arc::clone(&host.roles)).holds_secrets_role());
    assert_eq!(host.calls(), vec![(HostRole::Secrets, true)]);

    // The same generation again changes nothing and signs nothing.
    assert_eq!(host.roles.roster_changed().unwrap(), []);
    let Answer::Signed(kept) = host.roles.statuses() else {
        panic!("refused")
    };
    assert_eq!(kept.len(), 1);

    // A later generation that keeps the tag signs `applied` again at that generation, without
    // restarting the role.
    host.roster.next(Some(host.record()));
    assert!(
        !host.roles.in_force(HostRole::Secrets),
        "no status at the new generation yet"
    );
    let signed = host.roles.roster_changed().unwrap();
    assert_eq!(
        state_in(&host, &signed, HostRole::Secrets),
        RoleState::Applied
    );
    assert!(host.roles.in_force(HostRole::Secrets));
    assert_eq!(host.calls(), vec![(HostRole::Secrets, true)]);
}

/// Losing the roster stops active service and clears its status, even when abort later
/// restores the exact same verified position.
#[test]
fn no_verified_roster_stops_roles_and_allows_the_same_head_to_return() {
    let host = Host::new(
        &[HostRole::Secrets],
        &[HostRole::Secrets],
        capable(BTreeSet::new()),
    );
    host.roles.roster_changed().unwrap();
    assert!(host.roles.in_force(HostRole::Secrets));

    let saved = host.roster.0.lock().unwrap().take();
    assert_eq!(host.roles.roster_changed().unwrap(), []);
    assert!(!host.roles.in_force(HostRole::Secrets));
    assert_eq!(host.roles.status_of(HostRole::Secrets), None);
    assert!(host.calls().contains(&(HostRole::Secrets, false)));

    *host.roster.0.lock().unwrap() = saved;
    let signed = host.roles.roster_changed().unwrap();
    assert_eq!(
        state_in(&host, &signed, HostRole::Secrets),
        RoleState::Applied
    );
    assert!(host.roles.in_force(HostRole::Secrets));
}

/// A tag added whose check fails is refused with the reason, and the role does not start.
#[test]
fn tag_added_but_check_fails() {
    let short = HostFacts {
        persistent_free: Some(MIN_FREE_BYTES - 1),
        ..capable(BTreeSet::new())
    };
    let host = Host::new(
        &[HostRole::Secrets, HostRole::Backup],
        &[HostRole::Secrets],
        short,
    );
    let signed = host.roles.roster_changed().unwrap();
    assert_eq!(
        state_in(&host, &signed, HostRole::Secrets),
        RoleState::Refused(Reason::LowDisk)
    );
    assert_eq!(
        state_in(&host, &signed, HostRole::Backup),
        RoleState::Refused(Reason::NotBuiltIn)
    );
    assert!(!host.roles.in_force(HostRole::Secrets));
    assert!(!SignedRoles(Arc::clone(&host.roles)).holds_secrets_role());
    assert_eq!(host.calls(), []);
}

/// A tag that leaves the roster stops the role and is answered `released`.
#[test]
fn tag_removed_then_released() {
    let host = Host::new(
        &[HostRole::Secrets],
        &[HostRole::Secrets],
        capable(BTreeSet::new()),
    );
    let signed = host.roles.roster_changed().unwrap();
    assert_eq!(
        state_in(&host, &signed, HostRole::Secrets),
        RoleState::Applied
    );
    assert!(host.roles.in_force(HostRole::Secrets));

    host.roster.next(Some(record(host.id, &host.key, &[])));
    assert!(
        !host.roles.in_force(HostRole::Secrets),
        "off the moment the generation without the tag is verified"
    );
    let signed = host.roles.roster_changed().unwrap();
    assert_eq!(
        state_in(&host, &signed, HostRole::Secrets),
        RoleState::Released
    );
    assert!(!host.roles.in_force(HostRole::Secrets));
    assert_eq!(
        host.calls(),
        vec![(HostRole::Secrets, true), (HostRole::Secrets, false)]
    );
    assert_eq!(
        host.roles.status_of(HostRole::Secrets),
        Some(RoleState::Released)
    );
}

/// The server says this host holds `secrets`, but the verified roster does not: the role does
/// not start. Here the tag sits on another host's record, and the control actions the server
/// can call (report, statuses) never start anything.
#[test]
fn server_claim_outside_the_roster_starts_nothing() {
    let host = Host::with_other(
        &[],
        &[HostRole::Secrets],
        &[HostRole::Secrets],
        capable(BTreeSet::new()),
    );
    assert_eq!(host.roles.roster_changed().unwrap(), []);
    for action in [REPORT_ACTION, STATUSES_ACTION] {
        let _ = answer(&host.roles, action, b"{}");
    }
    let claim = serde_json::to_vec(&serde_json::json!({
        "roles": [base64_of(&HostRole::Secrets.tag().0)],
    }))
    .unwrap();
    let _ = answer(&host.roles, REPORT_ACTION, &claim);
    assert!(!host.roles.in_force(HostRole::Secrets));
    assert!(!SignedRoles(Arc::clone(&host.roles)).holds_secrets_role());
    assert_eq!(host.calls(), []);
    assert_eq!(host.roles.status_of(HostRole::Secrets), None);

    // A roster that names another installation as "this host's record" is not ours either.
    host.roster.next(Some(record(
        InstallationId([0x77; 16]),
        &host.key,
        &[HostRole::Secrets],
    )));
    assert_eq!(host.roles.roster_changed().unwrap(), []);
    assert!(!host.roles.in_force(HostRole::Secrets));
    assert_eq!(host.calls(), []);
}

/// A roster that pins another key stops every running role: no status could be checked.
#[test]
fn key_mismatch_stops_roles() {
    let host = Host::new(
        &[HostRole::Secrets],
        &[HostRole::Secrets],
        capable(BTreeSet::new()),
    );
    host.roles.roster_changed().unwrap();
    assert!(host.roles.in_force(HostRole::Secrets));
    let stranger = SecretKey::generate().unwrap();
    host.roster
        .next(Some(record(host.id, &stranger, &[HostRole::Secrets])));
    assert_eq!(host.roles.roster_changed().unwrap(), []);
    assert!(!host.roles.in_force(HostRole::Secrets));
    assert_eq!(
        host.calls(),
        vec![(HostRole::Secrets, true), (HostRole::Secrets, false)]
    );
}

/// A status a reader must refuse: signed by another key, changed after signing, or a report's
/// signature moved onto a status.
#[test]
fn forged_status_fails_verification() {
    let host = Host::new(
        &[HostRole::Secrets],
        &[HostRole::Secrets],
        capable(BTreeSet::new()),
    );
    let signed = host.roles.roster_changed().unwrap();
    let genuine = signed[0].to_vec();
    let pinned = host.record().identity_key;
    assert!(Statement::verify(&genuine, &pinned).is_ok());

    // The server signs a status of its own with a key the roster does not pin for this host.
    let mut claim = Statement::from_bytes(&genuine[..genuine.len() - SIG]).unwrap();
    claim.issued_at += 1;
    let forged = claim.sign(&SecretKey::generate().unwrap()).unwrap();
    assert!(Statement::verify(&forged, &pinned).is_err());

    // A genuine status with one byte changed: refused to applied.
    let refused = {
        let short = HostFacts {
            persistent_free: Some(0),
            ..capable(BTreeSet::new())
        };
        let other = Host::new(&[HostRole::Secrets], &[HostRole::Secrets], short);
        other.roles.roster_changed().unwrap()[0].to_vec()
    };
    let mut flipped = genuine.clone();
    flipped[HEAD + 16] = 2;
    flipped[HEAD + 17..HEAD + 19].copy_from_slice(&Reason::LowDisk.code().to_be_bytes());
    assert!(Statement::verify(&flipped, &pinned).is_err());
    assert!(
        Statement::verify(&refused, &pinned).is_err(),
        "another host"
    );

    // A report's signature cannot pass as a status: the context differs.
    let Answer::Signed(report) = host.roles.report(&[]).unwrap() else {
        panic!("refused")
    };
    let mut spliced = genuine[..genuine.len() - SIG].to_vec();
    spliced.extend_from_slice(&report[report.len() - SIG..]);
    assert!(Statement::verify(&spliced, &pinned).is_err());
}

// ---------------------------------------------------------------------------------------------
// Control action
// ---------------------------------------------------------------------------------------------

/// Standard base64.
fn base64_of(bytes: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    BASE64.encode(bytes)
}

/// The action's JSON carries the signed bytes as they are; bad input is refused.
#[test]
fn control_action_answers() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    let host = Host::new(
        &[HostRole::Secrets],
        &[HostRole::Secrets],
        capable(BTreeSet::new()),
    );
    host.roles.roster_changed().unwrap();

    let json: serde_json::Value =
        serde_json::from_slice(&answer(&host.roles, REPORT_ACTION, b"{}").unwrap()).unwrap();
    let report = BASE64.decode(json["report"].as_str().unwrap()).unwrap();
    assert!(matches!(host.verify(&report).body, Body::Capability(_)));

    let json: serde_json::Value =
        serde_json::from_slice(&answer(&host.roles, STATUSES_ACTION, b"{}").unwrap()).unwrap();
    let statuses = json["statuses"].as_array().unwrap();
    assert_eq!(statuses.len(), 1);
    let status = BASE64.decode(statuses[0].as_str().unwrap()).unwrap();
    assert!(matches!(
        host.verify(&status).body,
        Body::RoleStatus {
            state: RoleState::Applied,
            ..
        }
    ));

    assert_eq!(answer(&host.roles, REPORT_ACTION, b"not json"), None);
    assert_eq!(
        answer(&host.roles, REPORT_ACTION, br#"{"roles":["AAAA"]}"#),
        None
    );
    assert_eq!(answer(&host.roles, REPORT_ACTION, br#"{"other":1}"#), None);
    let too_many = serde_json::to_vec(&serde_json::json!({
        "roles": vec![base64_of(&[0; 16]); 33],
    }))
    .unwrap();
    assert_eq!(answer(&host.roles, REPORT_ACTION, &too_many), None);
    assert_eq!(answer(&host.roles, "host_roles.set", b"{}"), None);

    *host.roster.0.lock().unwrap() = None;
    let json: serde_json::Value =
        serde_json::from_slice(&answer(&host.roles, REPORT_ACTION, b"{}").unwrap()).unwrap();
    assert_eq!(json["refusal"], Reason::RosterNotVerified.code());
}

/// Handles may read the role state from inside their call without a deadlock.
#[test]
fn handle_reads_state_inside_its_call() {
    let host = Host::new(&[], &[], capable(BTreeSet::new()));
    let seen = Arc::new(AtomicUsize::new(0));
    let roles = Arc::clone(&host.roles);
    let observed = Arc::clone(&seen);
    let weak = Arc::downgrade(&roles);
    roles.attach(
        HostRole::Secrets,
        Arc::new(move |on: bool| {
            let roles = weak.upgrade().unwrap();
            assert_eq!(SignedRoles(roles).holds_secrets_role(), on);
            observed.fetch_add(1, Ordering::SeqCst);
        }),
    );
    host.roster
        .next(Some(record(host.id, &host.key, &[HostRole::Secrets])));
    roles.roster_changed().unwrap();
    host.roster.next(Some(record(host.id, &host.key, &[])));
    roles.roster_changed().unwrap();
    assert_eq!(seen.load(Ordering::SeqCst), 2);
}

/// The driver applies at start and at each announced change, and ends with its sender.
#[tokio::test]
async fn follow_applies_on_each_change() {
    let host = Host::new(&[], &[HostRole::Secrets], capable(BTreeSet::new()));
    let (announce, changes) = tokio::sync::watch::channel(0_u64);
    let driver = tokio::spawn(follow(Arc::clone(&host.roles), changes));
    host.roster
        .next(Some(record(host.id, &host.key, &[HostRole::Secrets])));
    announce.send(1).unwrap();
    while !host.roles.in_force(HostRole::Secrets) {
        tokio::task::yield_now().await;
    }
    host.roster.next(Some(record(host.id, &host.key, &[])));
    announce.send(2).unwrap();
    drop(announce);
    driver.await.unwrap();
    assert_eq!(
        host.roles.status_of(HostRole::Secrets),
        Some(RoleState::Released)
    );
    assert_eq!(
        host.calls(),
        vec![(HostRole::Secrets, true), (HostRole::Secrets, false)]
    );
}

/// A state folder for the Secrets plugin, owner-only like a real one, removed when dropped.
#[cfg(feature = "secrets")]
struct SecretsState(std::path::PathBuf);

#[cfg(feature = "secrets")]
impl SecretsState {
    /// A fresh 0700 folder under the temp folder.
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt as _;
        let path = std::env::temp_dir().join(format!("ju5c-secrets-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}

#[cfg(feature = "secrets")]
impl Drop for SecretsState {
    /// Removes the folder.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The real Secrets plugin follows the signed roster: a tag added starts vault service, and the
/// pass that verifies a generation without the tag stops it in the same step.
#[cfg(feature = "secrets")]
#[test]
fn secrets_plugin_follows_the_roster() {
    let state = SecretsState::new();
    let host = Host::new(&[], &[], capable(BTreeSet::new()));
    let plugin = infraternal_plugin_secrets::SecretsAgentPlugin::for_node(&state.0).unwrap();
    let plugin = serve_secrets(&host.roles, plugin);
    let mut registry = infraternal_plugin_api::PluginRegistry::default();
    registry.register(Box::new(plugin)).unwrap();
    let mut serving = || {
        let reply = registry.call("secrets.role.status", b"{}").unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        reply["role_enabled"].as_bool().unwrap()
    };
    assert!(!serving(), "off before any roster");

    host.roster
        .next(Some(record(host.id, &host.key, &[HostRole::Secrets])));
    host.roles.roster_changed().unwrap();
    assert_eq!(
        host.roles.status_of(HostRole::Secrets),
        Some(RoleState::Applied)
    );
    assert!(serving());

    host.roster.next(Some(record(host.id, &host.key, &[])));
    assert!(!SignedRoles(Arc::clone(&host.roles)).holds_secrets_role());
    host.roles.roster_changed().unwrap();
    assert_eq!(
        host.roles.status_of(HostRole::Secrets),
        Some(RoleState::Released)
    );
    assert!(!serving(), "the removing pass stops vault service");
}

/// The Secrets plugin a host with signed roles serves keeps its files on persistent storage:
/// in `<data>/secrets` of the identity home, which is the folder the role check probes, never
/// the runtime state folder (#801 U5, #830). The folder is created private.
#[cfg(feature = "secrets")]
#[test]
fn secrets_keeps_its_files_in_the_folder_the_role_check_probes() {
    use infraternal_plugin_secrets::node_state::{AUTHORITY_FILE, NodeFiles, SECRETS_DIR};
    use std::os::unix::fs::MetadataExt as _;

    let data = SecretsState::new();
    let home = crate::node_identity::IdentityHome {
        data: data.0.clone(),
        installation: uuid::Uuid::new_v4(),
    };
    assert_eq!(role_data_folder(&home), data.0.as_path());
    let probed = HostFacts::probe(Some(role_data_folder(&home)), BTreeSet::new(), false);
    assert!(
        probed.persistent_free.is_some(),
        "the probe reads the data folder"
    );

    let _plugin = secrets_plugin_in(&home).unwrap();
    let folder = data.0.join(SECRETS_DIR);
    assert_eq!(NodeFiles::under(role_data_folder(&home)).base(), folder);
    assert!(
        folder.join(AUTHORITY_FILE).is_file(),
        "the key is in <data>/secrets"
    );
    let metadata = std::fs::symlink_metadata(&folder).unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o700);
    assert_eq!(metadata.uid(), nix::unistd::geteuid().as_raw());
}

/// A `<data>/secrets` folder other users can read is refused, never repaired, so no Secrets
/// plugin is built on it.
#[cfg(feature = "secrets")]
#[test]
fn secrets_refuses_a_shared_folder() {
    use std::os::unix::fs::PermissionsExt as _;

    let data = SecretsState::new();
    let folder = data
        .0
        .join(infraternal_plugin_secrets::node_state::SECRETS_DIR);
    std::fs::create_dir(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o750)).unwrap();
    let home = crate::node_identity::IdentityHome {
        data: data.0.clone(),
        installation: uuid::Uuid::new_v4(),
    };
    let refused = secrets_plugin_in(&home).err().unwrap();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!folder.join("authority.key").exists());
}

/// An identity home on a fresh private scratch data folder, for the Secrets folder tests.
#[cfg(feature = "secrets")]
fn secrets_home(data: &SecretsState) -> crate::node_identity::IdentityHome {
    crate::node_identity::IdentityHome {
        data: data.0.clone(),
        installation: uuid::Uuid::new_v4(),
    }
}

/// Opens `<data>/secrets/host.lock` as a new open file description, the way a second
/// infraternal agent process would, and tries the same exclusive lock.
#[cfg(feature = "secrets")]
fn lock_as_another_process(
    data: &SecretsState,
) -> Result<nix::fcntl::Flock<std::fs::File>, nix::errno::Errno> {
    let path = data
        .0
        .join(infraternal_plugin_secrets::node_state::SECRETS_DIR)
        .join(SECRETS_LOCK_FILE);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
        .map_err(|(_, errno)| errno)
}

/// A second infraternal agent on the same `--data` (another `--state`) cannot use
/// `<data>/secrets` while the first holds it, and an agent that finds the folder held builds
/// no Secrets plugin and writes nothing there. `flock` locks belong to an open file
/// description, so a second open of the lock file stands in for the second process.
#[cfg(feature = "secrets")]
#[test]
fn second_process_on_same_data_is_refused() {
    use infraternal_plugin_secrets::node_state::{AUTHORITY_FILE, SECRETS_DIR};

    // This process holds the folder: the other one is refused.
    let first = SecretsState::new();
    let _plugin = secrets_plugin_in(&secrets_home(&first)).unwrap();
    assert_eq!(
        lock_as_another_process(&first).err(),
        Some(nix::errno::Errno::EWOULDBLOCK)
    );
    // A rebuild in this same process keeps working on its own lock.
    assert!(secrets_plugin_in(&secrets_home(&first)).is_ok());

    // Another process holds the folder: this one is refused before it reads or sweeps it.
    let second = SecretsState::new();
    let folder = second.0.join(SECRETS_DIR);
    crate::node_identity::private_directory(&folder).unwrap();
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(folder.join(SECRETS_LOCK_FILE))
            .unwrap();
    }
    let _other = lock_as_another_process(&second).unwrap();
    let refused = secrets_plugin_in(&secrets_home(&second)).err().unwrap();
    assert_eq!(refused.kind(), std::io::ErrorKind::WouldBlock);
    assert!(!folder.join(AUTHORITY_FILE).exists(), "nothing written");
}

/// A lock file that is not this user's private regular file is refused, never repaired.
#[cfg(feature = "secrets")]
#[test]
fn a_shared_lock_file_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let data = SecretsState::new();
    let folder = data
        .0
        .join(infraternal_plugin_secrets::node_state::SECRETS_DIR);
    crate::node_identity::private_directory(&folder).unwrap();
    let lock = folder.join(SECRETS_LOCK_FILE);
    std::fs::write(&lock, b"").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    let refused = secrets_plugin_in(&secrets_home(&data)).err().unwrap();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
}

/// A role source that grants `secrets`, standing in for a host whose verified roster record
/// carries the tag (the full roster path is `secrets_plugin_follows_the_roster`).
#[cfg(feature = "secrets")]
struct GrantedSecrets;

#[cfg(feature = "secrets")]
impl infraternal_plugin_secrets::role_source::RoleSource for GrantedSecrets {
    /// Always `true`.
    fn holds_secrets_role(&self) -> bool {
        true
    }
}

/// A vault stored by the hosted Secrets plugin lands in `<data>/secrets/vaults`, and a rebuild
/// on the same data folder (an infraternal agent restart, same authority key) reads it back. The
/// create is admitted first with a statement signed by the account's create key, as every create
/// must be since S2.
/// Nothing is written to the runtime state folder.
///
/// This is the narrow form: it drives [`secrets_plugin_in`] directly, because the process-wide
/// identity home and installed roles that [`persistent_secrets`] reads are set once per process
/// and would leak into every other test in this binary.
#[cfg(feature = "secrets")]
#[test]
fn hosted_secrets_survive_restart() {
    use base64::Engine as _;
    use infraternal_plugin_secrets::{
        VaultId, VaultKey,
        create_statement::CreateSigningKey,
        node_state::{AUTHORITY_FILE, SECRETS_DIR, VAULTS_DIR},
        test_support::{
            TestCreateKeys, seal_vault_envelope, sign_create_request, sign_owner_upload,
        },
        unlock::AccountDek,
    };
    /// Unpadded base64url, the encoding Secrets actions use for chunk data.
    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let data = SecretsState::new();
    let state = SecretsState::new();
    let home = secrets_home(&data);
    // Since S2 a host makes a vault only after `owner_create` admits a create statement signed
    // by the account's create key (#830, D434). The stand-in source pins that key for both
    // builds, as the roster will for a real host once slice S5 lands.
    let account = [0x5cu8; 16];
    let create_signer = CreateSigningKey::derive(&AccountDek::from_bytes([0x5d; 32]), &account);
    let create_keys = Arc::new(TestCreateKeys::default());
    assert!(create_keys.pin(account, &create_signer.public()), "pin");
    let registry = || {
        let plugin = secrets_plugin_in(&home)
            .unwrap()
            .with_role_source(Arc::new(GrantedSecrets))
            .with_create_keys(create_keys.clone());
        let mut registry = infraternal_plugin_api::PluginRegistry::default();
        registry.register(Box::new(plugin)).unwrap();
        registry
    };

    let mut first = registry();
    let key_before = std::fs::read(data.0.join(SECRETS_DIR).join(AUTHORITY_FILE)).unwrap();
    let vault_id = VaultId::generate().unwrap();
    let key = VaultKey::generate().unwrap();
    let envelope = seal_vault_envelope(&vault_id, 1, &key, "w1", b"kdbx").unwrap();
    let wrap = serde_json::to_string(&infraternal_plugin_secrets::unlock::VaultKeyWrap {
        version: 1,
        vault_id: vault_id.clone(),
        account_key_binding: envelope.account_key_binding.clone(),
        salt: B64.encode([1u8; 32]),
        nonce: B64.encode([2u8; 12]),
        ciphertext: B64.encode([3u8; 48]),
    })
    .unwrap();
    let raw = serde_json::to_vec(&envelope).unwrap();
    let upload = sign_owner_upload(&key, &envelope, 0, Some(&wrap)).unwrap();
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let admit = sign_create_request(
        &create_signer,
        &TestCreateKeys::GENESIS,
        &account,
        &TestCreateKeys::HOST,
        &vault_id,
        &upload.public_key,
        clock + 600,
    )
    .unwrap();
    first
        .call(
            "secrets.vault.owner_create",
            &serde_json::to_vec(&admit).unwrap(),
        )
        .unwrap();
    for put in upload.requests(0) {
        first
            .call(
                "secrets.vault.owner_put_chunk",
                &serde_json::to_vec(&put).unwrap(),
            )
            .unwrap();
    }
    drop(first);

    let vaults = data.0.join(SECRETS_DIR).join(VAULTS_DIR);
    assert!(
        std::fs::read_dir(&vaults).unwrap().next().is_some(),
        "the vault is stored under <data>/secrets/vaults"
    );
    assert!(
        !state.0.join(SECRETS_DIR).exists(),
        "nothing in the state folder"
    );

    let mut restarted = registry();
    assert_eq!(
        std::fs::read(data.0.join(SECRETS_DIR).join(AUTHORITY_FILE)).unwrap(),
        key_before,
        "the same authority key"
    );
    let get = serde_json::json!({ "vault_id": vault_id, "offset": 0, "max_bytes": 4096 });
    let chunk = restarted
        .call(
            "secrets.vault.owner_get_chunk",
            &serde_json::to_vec(&get).unwrap(),
        )
        .unwrap();
    let chunk: serde_json::Value = serde_json::from_slice(&chunk).unwrap();
    assert_eq!(chunk["data_b64"], B64.encode(&raw));
    assert_eq!(chunk["done"], true);
}

/// A tag assigned while the host was offline (owner Q4/G3): the host comes back several
/// generations later, or restarts with the tag already in its record, and treats the tag like a
/// fresh one: it checks, then signs applied or refused at the generation it verified.
#[test]
fn tag_assigned_while_offline_is_checked_on_return() {
    let host = Host::new(&[], &[HostRole::Secrets], capable(BTreeSet::new()));
    host.roles.roster_changed().unwrap();
    // Offline: generations 1 to 4 pass unseen; the tag arrived at 2.
    for _ in 0..4 {
        host.roster
            .next(Some(record(host.id, &host.key, &[HostRole::Secrets])));
    }
    let signed = host.roles.roster_changed().unwrap();
    let statement = host.verify(&signed[0]);
    assert_eq!(statement.roster_generation, host.roster.own().unwrap().head);
    assert_eq!(
        state_in(&host, &signed, HostRole::Secrets),
        RoleState::Applied
    );

    // A restart with the tag already there, on a host that has since run out of disk.
    let short = HostFacts {
        persistent_free: Some(0),
        ..capable(BTreeSet::new())
    };
    let restarted = Host::new(&[HostRole::Secrets], &[HostRole::Secrets], short);
    let signed = restarted.roles.roster_changed().unwrap();
    assert_eq!(
        state_in(&restarted, &signed, HostRole::Secrets),
        RoleState::Refused(Reason::LowDisk)
    );
    assert!(!restarted.roles.in_force(HostRole::Secrets));
}

// ---------------------------------------------------------------------------------------------
// The server's relay-only child and the real registry (#1134)
// ---------------------------------------------------------------------------------------------

/// The variable carrying the parent run's data folder into its child runs.
#[cfg(feature = "secrets")]
const DATA_ENV: &str = "INFRATERNAL_TEST_DATA";

/// The variable carrying the parent run's state folder into its child runs.
#[cfg(feature = "secrets")]
const STATE_ENV: &str = "INFRATERNAL_TEST_STATE";

/// In the parent run: run the test at `path` once for a first start and once for a restart, each
/// in a child process of its own on the same fresh data and state folders, and return `None`.
/// In a child run: return the phase name. See [`crate::own_process`].
#[cfg(feature = "secrets")]
fn start_then_restart(path: &str) -> Option<String> {
    if let Some(phase) = crate::own_process::child_phase() {
        return Some(phase);
    }
    let data = SecretsState::new();
    let state = SecretsState::new();
    for phase in ["first start", "restart"] {
        crate::own_process::run_alone(
            path,
            phase,
            &[(DATA_ENV, data.0.as_path()), (STATE_ENV, state.0.as_path())],
        );
    }
    None
}

/// In a child run only: make this process an installed host the way the infraternal agent
/// service does at start. The identity home is the parent's data folder, and the installed roles
/// follow a verified genesis whose record for this host carries `genesis_tags`, with `facts`.
/// No role handle is attached here; the real registry build attaches them. Returns the host
/// with the data and state folders.
///
/// The identity home and the installed roles are set once per process, so only child runs call
/// this.
#[cfg(feature = "secrets")]
fn installed_host(
    genesis_tags: &[HostRole],
    facts: HostFacts,
) -> (Host, std::path::PathBuf, std::path::PathBuf) {
    let folder = |name: &str| std::path::PathBuf::from(std::env::var_os(name).expect(name));
    let (data, state) = (folder(DATA_ENV), folder(STATE_ENV));
    assert!(crate::node_identity::set_identity_home(
        crate::node_identity::IdentityHome {
            data: data.clone(),
            installation: uuid::Uuid::new_v4(),
        }
    ));
    let host = Host::new(genesis_tags, &[], facts);
    assert!(install(Arc::clone(&host.roles)));
    (host, data, state)
}

/// Grant `secrets` to `host` at generation one, alone, and return what the host signed for it.
///
/// A later grant, never generation zero and never beside `relay`, so the grant stays one a
/// device's own verifier accepts once generation zero carries no Secrets tag and the two tags
/// exclude each other (#1134).
#[cfg(feature = "secrets")]
fn grant_secrets_later(host: &Host) -> Vec<Arc<[u8]>> {
    host.roster
        .next(Some(record(host.id, &host.key, &[HostRole::Secrets])));
    host.roles.roster_changed().unwrap()
}

/// Reads `role_enabled` from `secrets.role.status`.
#[cfg(feature = "secrets")]
fn role_enabled(registry: &mut infraternal_plugin_api::PluginRegistry) -> bool {
    let reply = registry.call("secrets.role.status", b"{}").unwrap();
    let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    reply["role_enabled"].as_bool().unwrap()
}

/// The child as the server starts it, on the installed path: signed roles are installed with an
/// identity home, as on any installed host, and the relay-only flag is set the way
/// `agent --relay-only` sets it. The agent's own registry build (`plugins::registry_at`, which
/// reads the flag) then hosts no Secrets (#1134, D537 Q3), on the first start and again after a
/// restart on the same folders:
///
/// - there is no Secrets plugin at all: a status call or a vault create is an unknown action;
/// - neither the persistent `<data>/secrets` nor `<state>/secrets` is made;
/// - a later signed grant of `secrets` meets no Secrets handle, so the host signs
///   `refused(not-built-in)` for it, a separate answer from the unknown action, and the role is
///   never in force for the vault plugin's role source.
///
/// [`an_installed_host_hosts_secrets_through_the_real_registry_across_a_restart`] is the
/// control: the same build without the flag does host Secrets there.
#[cfg(feature = "secrets")]
#[test]
fn the_relay_only_child_hosts_no_secrets_through_the_installed_path() {
    use infraternal_plugin_api::PluginError;
    use infraternal_plugin_secrets::{
        create_admission::VAULT_OWNER_CREATE_ACTION, node_state::SECRETS_DIR,
    };

    let Some(phase) = start_then_restart(
        "host_roles::tests::the_relay_only_child_hosts_no_secrets_through_the_installed_path",
    ) else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let relay_child = HostFacts {
        system_install: false,
        low_ports: false,
        relay_socket: true,
        ..capable(BTreeSet::new())
    };
    let (host, data, state) = installed_host(&[HostRole::Relay], relay_child);
    crate::plugins::set_relay_only();
    let mut registry =
        crate::plugins::registry_at(crate::plugins::ExecutionMode::Embedded, Some(&state), None)
            .unwrap();

    for action in ["secrets.role.status", VAULT_OWNER_CREATE_ACTION] {
        assert_eq!(
            registry.call(action, b"{}"),
            Err(PluginError::UnknownAction),
            "{phase}: {action}"
        );
    }
    for root in [&data, &state] {
        assert!(
            !root.join(SECRETS_DIR).exists(),
            "{phase}: the relay-only child made {}",
            root.join(SECRETS_DIR).display()
        );
    }

    let signed = grant_secrets_later(&host);
    assert_eq!(
        state_in(&host, &signed, HostRole::Secrets),
        RoleState::Refused(Reason::NotBuiltIn),
        "{phase}"
    );
    assert!(!host.roles.in_force(HostRole::Secrets), "{phase}");
    assert!(
        !SignedRoles(Arc::clone(&host.roles)).holds_secrets_role(),
        "{phase}"
    );
    assert_eq!(
        registry.call("secrets.role.status", b"{}"),
        Err(PluginError::UnknownAction),
        "{phase}: still no plugin after the grant"
    );
}

/// An installed host that is not the relay-only child hosts Secrets through the agent's own
/// registry build, on persistent storage, across a restart (#801 U5, #830). The first start makes
/// `<data>/secrets` with its authority key and nothing under the state folder; the role is off
/// until a signed grant, which the host answers `applied` and the plugin then serves. The
/// restart, a new process on the same folders, keeps the same authority key and serves again
/// after the grant.
///
/// This is the control for
/// [`the_relay_only_child_hosts_no_secrets_through_the_installed_path`], and the real-registry
/// form of [`hosted_secrets_survive_restart`], which registers the plugin by hand.
#[cfg(feature = "secrets")]
#[test]
fn an_installed_host_hosts_secrets_through_the_real_registry_across_a_restart() {
    use infraternal_plugin_secrets::node_state::{AUTHORITY_FILE, SECRETS_DIR};

    let Some(phase) = start_then_restart(
        "host_roles::tests::an_installed_host_hosts_secrets_through_the_real_registry_across_a_restart",
    ) else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let (host, data, state) = installed_host(&[], capable(BTreeSet::new()));
    let key = data.join(SECRETS_DIR).join(AUTHORITY_FILE);
    let key_before = if phase == "restart" {
        Some(std::fs::read(&key).expect("the first start's authority key"))
    } else {
        assert!(!key.exists(), "{phase}: a key before the first start");
        None
    };
    let mut registry =
        crate::plugins::registry_at(crate::plugins::ExecutionMode::Remote, Some(&state), None)
            .unwrap();

    assert!(
        !role_enabled(&mut registry),
        "{phase}: off before the grant"
    );
    assert!(key.is_file(), "{phase}: the key is in <data>/secrets");
    if let Some(before) = key_before {
        assert_eq!(
            std::fs::read(&key).unwrap(),
            before,
            "the restart kept the key"
        );
    }
    assert!(
        !state.join(SECRETS_DIR).exists(),
        "{phase}: nothing in the state folder"
    );

    let signed = grant_secrets_later(&host);
    assert_eq!(
        state_in(&host, &signed, HostRole::Secrets),
        RoleState::Applied,
        "{phase}"
    );
    assert!(
        SignedRoles(Arc::clone(&host.roles)).holds_secrets_role(),
        "{phase}"
    );
    assert!(
        role_enabled(&mut registry),
        "{phase}: serving after the grant"
    );
}
