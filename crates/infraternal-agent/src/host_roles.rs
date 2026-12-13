//! Host roles from the signed roster: capability checks, signed reports and role statuses, and
//! the apply loop (U5 slice S4, host half; #801, D491, D434; contract `contracts/u5-roles.md`).
//!
//! # What this module decides, and from what
//!
//! A host holds a role (relay, secrets, ...) only because the passkey-signed roster says so:
//! the role's tag is in this host's own record at the roster generation this host verified. The
//! server's word never turns a role on (D491), and there is no switch on the host itself
//! (owner, 2026-12-10). The only input that starts a role is [`HostRoles::roster_changed`], which
//! reads the host's own verified record through [`VerifiedRoster`].
//!
//! For each generation the host verifies, [`HostRoles::roster_changed`]:
//!
//! 1. compares the role tags in its own record with the roles it runs;
//! 2. stops each running role whose tag left, and signs `released` for it;
//! 3. checks each other role tag again ([`check`]: things change between the device's preflight
//!    and the apply), then starts it and signs `applied`, or signs `refused` with the reason;
//! 4. signs `applied` again for each role that keeps running, at the new generation.
//!
//! Step 4 follows the contract's "in force" rule (§2): a reader at generation G counts only a
//! status signed at G or later, so a role that keeps running needs a status at every generation
//! the host verifies. There are no timers: nothing happens until the generation changes.
//!
//! # Signed answers
//!
//! The host signs with its durable node identity key ([`crate::node_identity::durable_identity`],
//! U5 slice 1), the key its roster record pins. It never makes another key.
//!
//! - [`HostRoles::report`] answers the device's preflight with a capability report (`IHC1`): one
//!   line per role, `None` when the host can hold it or the reason it cannot.
//! - [`HostRoles::statuses`] returns the newest role status (`IHS1`) for each role tag.
//!
//! The server only carries these bytes. It can drop them; it cannot forge or change them.
//!
//! When the host has no verified roster, its own record is missing, or the record pins another
//! key, nothing it signs could be checked by a reader, so it signs nothing: the answer is the
//! bare reason code ([`Answer::Refused`]), which can only ever deny.
//!
//! # Roles that run
//!
//! A role runs through a [`RoleHandle`] the binary attaches with [`HostRoles::attach`]. A role
//! with no handle is reported as `not-built-in`: this build cannot serve it from the signed
//! roster, whatever else it can do. The Secrets handle is [`SignedRoles`], the adapter behind
//! the Secrets plugin's role source.

use infraternal_roster::host_statement::{Body, Capability, Reason, RoleState, Statement};
use infraternal_roster::roles::HostRole;
use infraternal_roster::{
    CompositeKey, DeploymentId, Digest, InstallationId, MachineRecord, RosterState, TagId,
};
use infraternal_sig::SecretKey;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{Arc, Mutex, OnceLock, PoisonError},
};

/// Least free space, in bytes, a role that keeps data (secrets, logs, backup, the credential
/// proxy's vault) needs on persistent storage. The plan's words: "less than 200 MB free".
pub const MIN_FREE_BYTES: u64 = 200 * 1024 * 1024;

/// The lowest port a role that faces other hosts listens on (D291: only 443 TCP and UDP).
pub const ROLE_PORT: u16 = 443;

/// This host's own record in the roster it verified, and that roster's generation.
///
/// Lane (b) of U5 (JU5B, the host pin store) provides it; tests build it from a fixture roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnRoster {
    /// The deployment of the verified roster.
    pub deployment: DeploymentId,
    /// The verified generation number.
    pub generation: u64,
    /// The verified generation's ID (its head digest); signed into every statement.
    pub head: Digest,
    /// This host's record at that generation, or `None` when the roster has no live record for
    /// this host.
    pub record: Option<MachineRecord>,
}

impl OwnRoster {
    /// Read this host's view out of a verified roster state.
    #[must_use]
    pub fn from_state(state: &RosterState, host: &InstallationId) -> Self {
        Self {
            deployment: state.deployment(),
            generation: state.generation(),
            head: state.head(),
            record: state.machine(host).cloned(),
        }
    }
}

/// Where the apply loop reads the host's own verified roster from.
///
/// One method, so lane (b)'s pin store plugs in without anything else: it returns the record
/// and generation it last verified from its anchor, or `None` before it verified any. It must
/// never return anything it did not verify; that is the whole security of this module.
pub trait VerifiedRoster: Send + Sync {
    /// The host's own record and generation from the newest roster it verified.
    fn own(&self) -> Option<OwnRoster>;
}

/// The roster source of a host that has not verified any roster: every role stays off and every
/// answer is `roster-not-verified`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoVerifiedRoster;

impl VerifiedRoster for NoVerifiedRoster {
    fn own(&self) -> Option<OwnRoster> {
        None
    }
}

/// Reads role authority from the host's current verified roster publication.
#[derive(Clone, Copy, Debug, Default)]
struct LocalRoster;

impl VerifiedRoster for LocalRoster {
    fn own(&self) -> Option<OwnRoster> {
        let view = crate::host_roster::verified()?;
        Some(OwnRoster::from_state(&view.state, &view.installation))
    }
}

/// Starts and stops one role on this host.
///
/// [`HostRoles`] calls every handle at the end of every apply pass (each verified generation),
/// outside its own lock and after the statuses are signed, so a handle may read
/// [`HostRoles::in_force`] (or [`SignedRoles`]) from inside the call. The call repeats the
/// current answer when nothing changed, so a handle makes its state match rather than toggle.
pub trait RoleHandle: Send + Sync {
    /// The role is in force (`true`) or not (`false`) after this pass. Starting must not block
    /// on the network; a handle that needs time starts in the background.
    fn set_in_force(&self, in_force: bool);
}

/// A closure is a handle.
impl<F: Fn(bool) + Send + Sync> RoleHandle for F {
    fn set_in_force(&self, in_force: bool) {
        self(in_force);
    }
}

/// The host facts the checks read. Gathered once per check pass ([`HostFacts::probe`]); every
/// check is a pure function of these and the host's own record.
// Each flag is a separate fact a check reads on its own; folding them into a state enum
// would hide which check refused.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostFacts {
    /// Roles this build can run from the signed roster (a handle is attached).
    pub built_in: BTreeSet<HostRole>,
    /// The host's own settings refuse the relay role (`--no-relay`).
    pub relay_off: bool,
    /// The infraternal agent runs as the system install (root), not for one user.
    pub system_install: bool,
    /// The process may bind [`ROLE_PORT`] for TCP and UDP.
    pub low_ports: bool,
    /// The server handed this process the relay's UDP socket, already bound by the service
    /// manager (`agent --relay-fd`, D436, #892). Only the server's own host gets one.
    pub relay_socket: bool,
    /// Free bytes on persistent storage under the data folder: `0` when the folder is on
    /// memory-backed storage (cleared at every boot), `None` when it could not be read.
    pub persistent_free: Option<u64>,
}

impl HostFacts {
    /// Read the facts of this process. Cheap and free of side effects: a few `/proc` reads and
    /// one `statfs`/`statvfs` on `data`. It never binds a port, so a role already listening on
    /// [`ROLE_PORT`] does not make its own check fail.
    #[must_use]
    pub fn probe(data: Option<&Path>, built_in: BTreeSet<HostRole>, relay_off: bool) -> Self {
        let root = nix::unistd::geteuid().is_root();
        Self {
            built_in,
            relay_off,
            system_install: root,
            low_ports: root || may_bind_low_ports(),
            relay_socket: handed_relay_socket(),
            persistent_free: data.and_then(persistent_free),
        }
    }
}

/// Whether the server handed this process the relay's socket (see [`HostFacts::relay_socket`]).
#[cfg(feature = "mesh")]
fn handed_relay_socket() -> bool {
    infraternal_plugin_mesh::node_actions::holds_relay_socket()
}

/// A build without the mesh runs no relay, so it never holds the relay's socket.
#[cfg(not(feature = "mesh"))]
const fn handed_relay_socket() -> bool {
    false
}

/// Whether an unprivileged process may bind [`ROLE_PORT`]: it holds `CAP_NET_BIND_SERVICE`, or
/// the kernel lets anyone bind it (`ip_unprivileged_port_start` at or below the port).
fn may_bind_low_ports() -> bool {
    /// Bit of `CAP_NET_BIND_SERVICE` in the capability sets.
    const NET_BIND_SERVICE: u32 = 10;
    let capable = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            let hex = status
                .lines()
                .find_map(|line| line.strip_prefix("CapEff:"))?;
            u64::from_str_radix(hex.trim(), 16).ok()
        })
        .is_some_and(|effective| effective & (1 << NET_BIND_SERVICE) != 0);
    capable
        || std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .ok()
            .and_then(|start| start.trim().parse::<u32>().ok())
            .is_some_and(|start| start <= u32::from(ROLE_PORT))
}

/// Free bytes for an unprivileged writer under `path`, or `0` when `path` is on memory-backed
/// storage. The contract has no code for "storage is cleared at boot", so such a host reports
/// `low-disk`: it has no lasting disk space at all (finding posted on #801).
fn persistent_free(path: &Path) -> Option<u64> {
    use nix::sys::statfs::{FsType, TMPFS_MAGIC, statfs};
    /// `RAMFS_MAGIC` from `linux/magic.h`; the binding has no name for it.
    const RAMFS_MAGIC: FsType = FsType(0x8584_58f6);
    let kind = statfs(path).ok()?.filesystem_type();
    if kind == TMPFS_MAGIC || kind == RAMFS_MAGIC {
        return Some(0);
    }
    let stats = nix::sys::statvfs::statvfs(path).ok()?;
    // The field types differ between targets; on 64-bit Linux both are already `u64`.
    #[allow(clippy::useless_conversion)]
    let free = u64::from(stats.blocks_available()).saturating_mul(u64::from(stats.fragment_size()));
    Some(free)
}

/// Refuse a role this build cannot run from the roster.
fn built_in(facts: &HostFacts, role: HostRole) -> Option<Reason> {
    (!facts.built_in.contains(&role)).then_some(Reason::NotBuiltIn)
}

/// Refuse a role that keeps data when persistent storage is short (or unreadable).
fn disk(facts: &HostFacts) -> Option<Reason> {
    (facts.persistent_free.unwrap_or(0) < MIN_FREE_BYTES).then_some(Reason::LowDisk)
}

/// Refuse a role that listens on [`ROLE_PORT`] for other hosts from a one-user install.
fn port(facts: &HostFacts) -> Option<Reason> {
    (!facts.system_install || !facts.low_ports).then_some(Reason::UserInstall)
}

/// Refuse a role that needs the mesh when the host's record has no `WireGuard` key.
fn mesh(record: &MachineRecord) -> Option<Reason> {
    record.wireguard_key.is_none().then_some(Reason::NotInMesh)
}

/// relay: built in, a system install that may bind 443 TCP and UDP (D291), not turned off on
/// this host (`--no-relay`), and in the mesh.
///
/// A relay socket the server handed in stands in for the port check (#801 L1 slice d). The
/// server's own host runs its infraternal agent as the server's unprivileged service account
/// (D436), which may not bind 443, so the service manager binds the relay's port and the
/// server passes the socket on. Without this the Relay role the setup genesis gives that host
/// would always be refused as `user-install`.
#[must_use]
pub fn check_relay(facts: &HostFacts, record: &MachineRecord) -> Option<Reason> {
    built_in(facts, HostRole::Relay)
        .or_else(|| {
            if facts.relay_socket {
                None
            } else {
                port(facts)
            }
        })
        .or_else(|| facts.relay_off.then_some(Reason::LocalPolicy))
        .or_else(|| mesh(record))
}

/// secrets: built in, and a data folder on persistent storage with [`MIN_FREE_BYTES`] free.
#[must_use]
pub fn check_secrets(facts: &HostFacts) -> Option<Reason> {
    built_in(facts, HostRole::Secrets).or_else(|| disk(facts))
}

/// credential-proxy: built in, in the mesh (peers reach the proxy over it), and room for the
/// proxy vault.
#[must_use]
pub fn check_credential_proxy(facts: &HostFacts, record: &MachineRecord) -> Option<Reason> {
    built_in(facts, HostRole::CredentialProxy)
        .or_else(|| mesh(record))
        .or_else(|| disk(facts))
}

/// publish: built in, and a system install that may bind 443. The plan's "public name resolves
/// to it" is not checked here: it needs a name lookup, which is neither cheap nor free of side
/// effects (follow-up on #801).
#[must_use]
pub fn check_publish(facts: &HostFacts) -> Option<Reason> {
    built_in(facts, HostRole::Publish).or_else(|| port(facts))
}

/// ui: built in, and a system install that may serve HTTPS on 443.
#[must_use]
pub fn check_ui(facts: &HostFacts) -> Option<Reason> {
    built_in(facts, HostRole::Ui).or_else(|| port(facts))
}

/// logs: built in, and persistent storage above the floor.
#[must_use]
pub fn check_logs(facts: &HostFacts) -> Option<Reason> {
    built_in(facts, HostRole::Logs).or_else(|| disk(facts))
}

/// backup: built in, and persistent storage above the floor.
#[must_use]
pub fn check_backup(facts: &HostFacts) -> Option<Reason> {
    built_in(facts, HostRole::Backup).or_else(|| disk(facts))
}

/// The check for one role tag: `None` when this host can hold it now, else the first reason it
/// cannot. A tag this build does not know is `unknown-role`.
#[must_use]
pub fn check(tag: &TagId, facts: &HostFacts, record: &MachineRecord) -> Option<Reason> {
    let Some(role) = HostRole::from_tag(tag) else {
        return Some(Reason::UnknownRole);
    };
    match role {
        HostRole::Relay => check_relay(facts, record),
        HostRole::Secrets => check_secrets(facts),
        HostRole::CredentialProxy => check_credential_proxy(facts, record),
        HostRole::Publish => check_publish(facts),
        HostRole::Ui => check_ui(facts),
        HostRole::Logs => check_logs(facts),
        HostRole::Backup => check_backup(facts),
    }
}

/// What a host answers to a report or statuses request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer<T> {
    /// The signed bytes.
    Signed(T),
    /// The host cannot sign anything a reader could check, for this reason
    /// (`roster-not-verified` or `no-durable-identity`). Unsigned, so it can only deny.
    Refused(Reason),
}

/// The newest status for one role tag, and whether the role runs.
#[derive(Clone, Debug)]
struct Held {
    /// The signed `IHS1` statement.
    signed: Arc<[u8]>,
    /// The state it says.
    state: RoleState,
}

/// Mutable state, behind one lock.
#[derive(Default)]
struct State {
    /// The generation last applied, so a repeated notification does nothing.
    applied: Option<(DeploymentId, u64, Digest)>,
    /// Roles running now. Exactly the roles whose newest status says applied.
    running: BTreeSet<HostRole>,
    /// The newest status per role tag.
    statuses: BTreeMap<TagId, Held>,
    /// The last capability report, reused while nothing it says has changed.
    report: Option<CachedReport>,
}

/// A signed report and what it was made from.
struct CachedReport {
    /// The generation it was signed at.
    head: Digest,
    /// What it says.
    lines: Vec<Capability>,
    /// The signed `IHC1` statement.
    signed: Arc<[u8]>,
}

/// Supplies the host's signing key; `None` when it has no durable identity.
type KeySource = Box<dyn Fn() -> Option<Arc<SecretKey>> + Send + Sync>;
/// Supplies the host facts for one pass, given the roles that have a handle.
type FactSource = Box<dyn Fn(BTreeSet<HostRole>) -> HostFacts + Send + Sync>;

/// The roles of this host: checks, signed answers and the apply loop.
pub struct HostRoles {
    /// This installation's host ID, the `installation_id` of its roster record.
    host: InstallationId,
    /// The only source of role tags.
    roster: Arc<dyn VerifiedRoster>,
    /// The durable identity key.
    key: KeySource,
    /// The host facts for one check pass.
    facts: FactSource,
    /// Unix seconds for `issued_at`.
    clock: fn() -> u64,
    /// How each role this build can run is started and stopped.
    handles: Mutex<BTreeMap<HostRole, Arc<dyn RoleHandle>>>,
    /// Running roles, statuses and the report cache.
    state: Mutex<State>,
}

/// Unix seconds now, `0` if the clock is before 1970.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl HostRoles {
    /// Roles for `host`, read from `roster`, signed with `key`, checked against `facts`.
    #[must_use]
    pub fn new(
        host: InstallationId,
        roster: Arc<dyn VerifiedRoster>,
        key: impl Fn() -> Option<Arc<SecretKey>> + Send + Sync + 'static,
        facts: impl Fn(BTreeSet<HostRole>) -> HostFacts + Send + Sync + 'static,
    ) -> Self {
        Self {
            host,
            roster,
            key: Box::new(key),
            facts: Box::new(facts),
            clock: unix_now,
            handles: Mutex::new(BTreeMap::new()),
            state: Mutex::new(State::default()),
        }
    }

    /// The roles of this process's installation: the durable identity key and the data folder
    /// from [`crate::node_identity::set_identity_home`], and facts from [`HostFacts::probe`].
    /// `relay_off` is the host's own `--no-relay`.
    #[must_use]
    pub fn for_this_host(roster: Arc<dyn VerifiedRoster>, relay_off: bool) -> Option<Self> {
        let home = crate::node_identity::identity_home()?;
        let host = InstallationId(home.installation.into_bytes());
        Some(Self::new(
            host,
            roster,
            || crate::node_identity::durable_identity().ok(),
            move |built_in| HostFacts::probe(Some(role_data_folder(home)), built_in, relay_off),
        ))
    }

    /// The same roles with a fixed clock (tests).
    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    /// Let `role` run through `handle`. Without a handle the role is `not-built-in`. Attach
    /// before the first [`Self::roster_changed`]; a later attach takes effect at the next
    /// generation.
    pub fn attach(&self, role: HostRole, handle: Arc<dyn RoleHandle>) {
        self.handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(role, handle);
    }

    /// Whether `role` is in force on this host: its tag is in the host's own record at the
    /// generation it verified, and its newest signed status says applied (contract §2).
    ///
    /// It reads the roster again, so a newer verified generation that this host has not applied
    /// yet turns every role off until [`Self::roster_changed`] signs statuses for it: a status
    /// counts only at its own generation or a later one.
    #[must_use]
    pub fn in_force(&self, role: HostRole) -> bool {
        let Some(own) = self.roster.own() else {
            return false;
        };
        let tagged = own.record.as_ref().is_some_and(|record| {
            record.installation_id == self.host && record.tags.contains(&role.tag())
        });
        let state = self.lock();
        tagged
            && state.applied == Some((own.deployment, own.generation, own.head))
            && state.running.contains(&role)
    }

    /// The newest signed status per role tag, ascending by tag.
    #[must_use]
    pub fn statuses(&self) -> Answer<Vec<Arc<[u8]>>> {
        if let Err(reason) = self.signer() {
            return Answer::Refused(reason);
        }
        Answer::Signed(
            self.lock()
                .statuses
                .values()
                .map(|held| Arc::clone(&held.signed))
                .collect(),
        )
    }

    /// The signed capability report for `asked` role tags (every role this build knows when
    /// empty). Lines are ascending by tag; a tag asked twice is answered once. A report is
    /// reused while the generation and every line are unchanged, so asking again costs no
    /// signature.
    ///
    /// # Errors
    /// Fails when the identity key cannot sign.
    pub fn report(&self, asked: &[TagId]) -> Result<Answer<Arc<[u8]>>, infraternal_sig::Error> {
        let (own, record, key) = match self.signer() {
            Ok(ready) => ready,
            Err(reason) => return Ok(Answer::Refused(reason)),
        };
        let facts = (self.facts)(self.built_in());
        let tags: BTreeSet<TagId> = if asked.is_empty() {
            HostRole::ALL.iter().map(|role| role.tag()).collect()
        } else {
            asked.iter().copied().collect()
        };
        let lines: Vec<Capability> = tags
            .iter()
            .take(infraternal_roster::host_statement::MAX_CAPABILITY_ENTRIES)
            .map(|tag| Capability {
                role: *tag,
                refusal: check(tag, &facts, &record),
            })
            .collect();
        let mut state = self.lock();
        if let Some(cached) = &state.report
            && cached.head == own.head
            && cached.lines == lines
        {
            return Ok(Answer::Signed(Arc::clone(&cached.signed)));
        }
        let signed: Arc<[u8]> = self
            .statement(&own, Body::Capability(lines.clone()))
            .sign(&key)?
            .into();
        state.report = Some(CachedReport {
            head: own.head,
            lines,
            signed: Arc::clone(&signed),
        });
        Ok(Answer::Signed(signed))
    }

    /// React to a newly verified roster generation: apply the role tags in this host's own
    /// record (see the module docs). Calling it again for the same generation does nothing.
    ///
    /// Call it after the new generation is stored, without holding any lock that
    /// [`VerifiedRoster::own`] takes: role handles run at the end of this call and may read
    /// [`Self::in_force`], which reads the roster. Returns the statuses signed in this pass.
    ///
    /// # Errors
    /// Fails when the identity key cannot sign; roles whose status could not be signed do not
    /// start.
    pub fn roster_changed(&self) -> Result<Vec<Arc<[u8]>>, infraternal_sig::Error> {
        let handles = self
            .handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut state = self.lock();
        let Some(own) = self.roster.own() else {
            *state = State::default();
            drop(state);
            notify(&handles, &BTreeSet::new());
            return Ok(Vec::new());
        };
        let applied = (own.deployment, own.generation, own.head);
        if state.applied == Some(applied) {
            return Ok(Vec::new());
        }
        if state
            .applied
            .is_some_and(|(deployment, _, _)| deployment != own.deployment)
        {
            *state = State::default();
        }
        let ready = self.ready(&own);
        let wanted: BTreeSet<HostRole> = match &ready {
            Ok((record, _)) => record.tags.iter().filter_map(HostRole::from_tag).collect(),
            Err(_) => BTreeSet::new(),
        };
        // A host that cannot sign keeps nothing running: without a signed `applied` status no
        // role is in force, so serving it would only mislead.
        let Ok((record, key)) = ready else {
            state.running.clear();
            state.applied = Some(applied);
            drop(state);
            notify(&handles, &BTreeSet::new());
            return Ok(Vec::new());
        };
        let facts = (self.facts)(handles.keys().copied().collect());
        let mut signed_now = Vec::new();
        for role in HostRole::ALL {
            let running = state.running.contains(&role);
            let next = if wanted.contains(&role) {
                if running {
                    RoleState::Applied
                } else {
                    check(&role.tag(), &facts, &record)
                        .map_or(RoleState::Applied, RoleState::Refused)
                }
            } else if running {
                RoleState::Released
            } else {
                continue;
            };
            let statement = self.statement(
                &own,
                Body::RoleStatus {
                    role: role.tag(),
                    state: next,
                },
            );
            let signed: Arc<[u8]> = match statement.sign(&key) {
                Ok(bytes) => bytes.into(),
                Err(error) => {
                    // Stop what was running rather than serve without a current status.
                    state.running.clear();
                    drop(state);
                    notify(&handles, &BTreeSet::new());
                    return Err(error);
                }
            };
            let on = next == RoleState::Applied;
            if on != running {
                if on {
                    state.running.insert(role);
                } else {
                    state.running.remove(&role);
                }
            }
            state.statuses.insert(
                role.tag(),
                Held {
                    signed: Arc::clone(&signed),
                    state: next,
                },
            );
            signed_now.push(signed);
        }
        state.applied = Some(applied);
        let running = state.running.clone();
        drop(state);
        notify(&handles, &running);
        Ok(signed_now)
    }

    /// The state of one role tag's newest status (tests and diagnostics).
    #[must_use]
    pub fn status_of(&self, role: HostRole) -> Option<RoleState> {
        self.lock().statuses.get(&role.tag()).map(|held| held.state)
    }

    /// Roles with a handle attached.
    fn built_in(&self) -> BTreeSet<HostRole> {
        self.handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect()
    }

    /// The verified roster, the host's own record and its key, or why the host signs nothing.
    fn signer(&self) -> Result<(OwnRoster, MachineRecord, Arc<SecretKey>), Reason> {
        let own = self.roster.own().ok_or(Reason::RosterNotVerified)?;
        let (record, key) = self.ready(&own)?;
        Ok((own, record, key))
    }

    /// The host's own record and key when a reader could check what it signs at `own`.
    ///
    /// - No live record for this host: the reader finds no key for it (`roster-not-verified`;
    ///   the contract has no closer word).
    /// - No durable key, or the record pins another key: `no-durable-identity`.
    fn ready(&self, own: &OwnRoster) -> Result<(MachineRecord, Arc<SecretKey>), Reason> {
        let record = own.record.clone().ok_or(Reason::RosterNotVerified)?;
        if record.installation_id != self.host {
            return Err(Reason::RosterNotVerified);
        }
        let key = (self.key)().ok_or(Reason::NoDurableIdentity)?;
        if record.identity_key != CompositeKey::from_public(key.public_key()) {
            return Err(Reason::NoDurableIdentity);
        }
        Ok((record, key))
    }

    /// A statement from this host at `own`'s generation, now.
    fn statement(&self, own: &OwnRoster, body: Body) -> Statement {
        Statement {
            deployment: own.deployment,
            host: self.host,
            roster_generation: own.head,
            issued_at: (self.clock)(),
            body,
        }
    }

    /// The state lock; a panic elsewhere never poisons role decisions.
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Tell every handle whether its role is in force after this pass, outside every lock.
fn notify(handles: &BTreeMap<HostRole, Arc<dyn RoleHandle>>, running: &BTreeSet<HostRole>) {
    for (role, handle) in handles {
        handle.set_in_force(running.contains(role));
    }
}

/// Run the apply loop for as long as the roster source lives: once now, then once per change
/// `changes` announces. Lane (b)'s pin store announces each generation it verifies and stores
/// (its `watch()`); the value itself is not read here, [`VerifiedRoster::own`] is. No timers.
///
/// Each pass runs on the blocking pool (it may sign up to seven statuses) and never inside the
/// sender's lock. A pass that fails to sign is logged by kind and retried at the next change.
pub async fn follow<T: Send + Sync + 'static>(
    roles: Arc<HostRoles>,
    mut changes: tokio::sync::watch::Receiver<T>,
) {
    loop {
        changes.borrow_and_update();
        let pass = Arc::clone(&roles);
        match tokio::task::spawn_blocking(move || pass.roster_changed()).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => eprintln!("Host roles: a role status could not be signed"),
            Err(_) => eprintln!("Host roles: the apply pass stopped"),
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
}

/// The U5 role source: `secrets` is on exactly while it is in force on this host, that is
/// while its tag is in this host's own record at the verified generation and the newest status
/// the host signed for it says applied (contract §2).
///
/// [`serve_secrets`] hands it to the Secrets plugin (#830) and attaches the handle that calls
/// the plugin's `sync_role` after every apply pass, so the pass that verifies a generation
/// without the tag also stops vault service.
#[derive(Clone)]
pub struct SignedRoles(pub Arc<HostRoles>);

impl SignedRoles {
    /// Whether this host holds the `secrets` role now.
    #[must_use]
    pub fn holds_secrets_role(&self) -> bool {
        self.0.in_force(HostRole::Secrets)
    }
}

#[cfg(feature = "secrets")]
impl infraternal_plugin_secrets::role_source::RoleSource for SignedRoles {
    fn holds_secrets_role(&self) -> bool {
        SignedRoles::holds_secrets_role(self)
    }
}

/// Make the Secrets plugin's role follow the signed roster: its role source becomes
/// [`SignedRoles`], and a [`HostRole::Secrets`] handle calls its `sync_role` at the end of every
/// apply pass. This is the only way the role turns on (D491; owner: no host-local switch).
/// Attaching the handle also makes `secrets` built in for the capability checks.
#[cfg(feature = "secrets")]
#[must_use]
pub fn serve_secrets(
    roles: &Arc<HostRoles>,
    plugin: infraternal_plugin_secrets::SecretsAgentPlugin,
) -> infraternal_plugin_secrets::SecretsAgentPlugin {
    let plugin = plugin.with_role_source(Arc::new(SignedRoles(Arc::clone(roles))));
    let syncing = plugin.clone();
    roles.attach(
        HostRole::Secrets,
        Arc::new(move |_in_force: bool| syncing.sync_role()),
    );
    plugin
}

/// The persistent folder the roles that keep data are checked against and keep their data
/// under: the identity home's data folder (#801 U5, #830).
///
/// [`HostRoles::for_this_host`] probes this exact folder for free space and memory-backed
/// storage, and [`persistent_secrets`] builds the Secrets plugin on it, so a host never signs
/// `applied` for a folder it does not store in. It is never the runtime folder, which the OS
/// empties at boot.
#[must_use]
pub fn role_data_folder(home: &crate::node_identity::IdentityHome) -> &Path {
    &home.data
}

/// The hosted Secrets plugin for this host's signed roles, stored on persistent storage.
///
/// Its files live in `<data>/secrets` under [`role_data_folder`]: the authority key and the
/// `vaults/` store. That folder is created 0700 and must belong to this user with no group or
/// other access, checked with the same helper as `<data>/node-identity`; anything else is
/// refused, never repaired. The plugin then gets [`SignedRoles`] as its role source through
/// [`serve_secrets`].
///
/// `None` when this process has no identity home (no signed roles can exist then), another
/// process already uses the folder ([`lock_secrets_folder`]), or the folder or key cannot be
/// used. With no plugin no Secrets handle is attached, so the host reports `secrets` as not
/// built in. The log names the error kind, never the path or the key. No
/// earlier location is read or moved: no host stored vaults before this (kayg, 2026-12-12: no
/// backwards compatibility).
#[cfg(feature = "secrets")]
#[must_use]
pub fn persistent_secrets(
    roles: &Arc<HostRoles>,
) -> Option<infraternal_plugin_secrets::SecretsAgentPlugin> {
    let home = crate::node_identity::identity_home()?;
    match secrets_plugin_in(home) {
        Ok(plugin) => Some(serve_secrets(roles, plugin)),
        Err(error) => {
            eprintln!(
                "Infraternal Secrets storage unavailable on this host (kind={:?})",
                error.kind()
            );
            None
        }
    }
}

/// Build the Secrets plugin with its files in `<data>/secrets` of `home`; see
/// [`persistent_secrets`]. Its role source is still the plugin's default.
///
/// The folder is created private first, then this process takes its owner lock
/// ([`lock_secrets_folder`]), and only then does the plugin read or sweep anything in it.
///
/// # Errors
/// Fails when the folder is not private, another process holds the folder
/// ([`std::io::ErrorKind::WouldBlock`]), or the authority key cannot be read or created.
#[cfg(feature = "secrets")]
pub(crate) fn secrets_plugin_in(
    home: &crate::node_identity::IdentityHome,
) -> std::io::Result<infraternal_plugin_secrets::SecretsAgentPlugin> {
    let root = role_data_folder(home);
    let folder = root.join(infraternal_plugin_secrets::node_state::SECRETS_DIR);
    crate::node_identity::private_directory(&folder)?;
    lock_secrets_folder(&folder)?;
    infraternal_plugin_secrets::SecretsAgentPlugin::for_node(root)
}

/// Name of the owner lock file inside `<data>/secrets`. The Secrets plugin's own sweeps touch
/// only its `.authority.*.tmp` staging files and the `vaults/` store, never this name.
#[cfg(feature = "secrets")]
pub(crate) const SECRETS_LOCK_FILE: &str = "host.lock";

/// The `<data>/secrets` folders this process owns, each with its held lock. A lock is taken
/// once and kept for the life of the process, as long as any Secrets plugin on that folder can
/// live; dropping it would let a second process in under a running plugin.
#[cfg(feature = "secrets")]
static SECRETS_LOCKS: Mutex<Vec<(std::path::PathBuf, nix::fcntl::Flock<std::fs::File>)>> =
    Mutex::new(Vec::new());

/// Make this process the only one that uses the Secrets folder `folder`.
///
/// The Secrets plugin assumes one process per folder: its write lock, its staging registry and
/// the sweep that runs when the role turns on all live in one process. Two infraternal agents
/// started with the same `--data` and different `--state` folders would otherwise both build
/// on `<data>/secrets`, and one's sweep could delete the other's live side files, or two
/// writers could both succeed at one generation and lose an edit. The startup guard does not
/// cover this, because it locks the state folder.
///
/// Opens `<folder>/host.lock` (created 0600, never through a symbolic link, closed on exec),
/// requires it to be a regular file of this user with no group or other access, and takes a
/// non-blocking exclusive `flock`. A later call for the same folder in this process reuses the
/// lock it already holds (a registry rebuild).
///
/// # Errors
/// [`std::io::ErrorKind::WouldBlock`] when another process holds the folder; the open, check or
/// lock error otherwise. The caller then serves no Secrets on this host (fail closed).
#[cfg(feature = "secrets")]
pub(crate) fn lock_secrets_folder(folder: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let mut held = SECRETS_LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
    if held.iter().any(|(owned, _)| owned == folder) {
        return Ok(());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(folder.join(SECRETS_LOCK_FILE))?;
    let metadata = file.metadata()?;
    // No group or other permission bits at all (the mask reads better than a bit count).
    #[allow(clippy::verbose_bit_mask)]
    let private = metadata.is_file()
        && metadata.uid() == nix::unistd::geteuid().as_raw()
        && metadata.mode() & 0o077 == 0;
    if !private {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the Secrets lock file is not private",
        ));
    }
    let lock = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
        .map_err(|(_, errno)| std::io::Error::from(errno))?;
    held.push((folder.to_owned(), lock));
    Ok(())
}

/// The process-wide roles, set once by the infraternal agent service.
static INSTALLED: OnceLock<Arc<HostRoles>> = OnceLock::new();

/// Make `roles` the roles the host control actions answer from. Returns `false` (and changes
/// nothing) when roles were already installed: one process serves one installation.
#[must_use]
pub fn install(roles: Arc<HostRoles>) -> bool {
    INSTALLED.set(roles).is_ok()
}

/// The installed roles, if any.
#[must_use]
pub fn installed() -> Option<Arc<HostRoles>> {
    INSTALLED.get().cloned()
}

/// Connect this installation's signing and authorization to the verified host roster.
pub fn install_roster_roles() {
    if let Some(roles) = HostRoles::for_this_host(Arc::new(LocalRoster), false) {
        let _ = install(Arc::new(roles));
    }
}

/// Follow the roster once the process registry has attached its role handles.
pub(crate) fn start_following() {
    static FOLLOWING: OnceLock<()> = OnceLock::new();
    if let (Some(roles), Ok(runtime)) = (installed(), tokio::runtime::Handle::try_current()) {
        FOLLOWING.get_or_init(|| {
            runtime.spawn(follow(roles, crate::host_roster::watch()));
        });
    }
}

/// Host control action: the signed capability report.
pub const REPORT_ACTION: &str = "host_roles.report";
/// Host control action: the newest signed role statuses.
pub const STATUSES_ACTION: &str = "host_roles.statuses";

/// What the device may ask for in a report: role tags as base64, at most
/// [`infraternal_roster::host_statement::MAX_CAPABILITY_ENTRIES`].
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportRequest {
    /// The role tags to report on; empty means every role this build knows.
    #[serde(default)]
    roles: Vec<String>,
}

/// Answer a host control action ([`REPORT_ACTION`] or [`STATUSES_ACTION`]) from the server's
/// control stream. The input is the device's request carried as is; the output is JSON with the
/// signed statements in base64 (`report`, `statuses`) or the bare reason code (`refusal`).
/// Returns `None` for malformed input or an unknown action.
#[must_use]
pub fn answer(roles: &HostRoles, action: &str, input: &[u8]) -> Option<Vec<u8>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    let refusal = |reason: Reason| serde_json::json!({ "refusal": reason.code() });
    let json = match action {
        REPORT_ACTION => {
            let request: ReportRequest = serde_json::from_slice(input).ok()?;
            if request.roles.len() > infraternal_roster::host_statement::MAX_CAPABILITY_ENTRIES {
                return None;
            }
            let mut asked = Vec::with_capacity(request.roles.len());
            for role in &request.roles {
                asked.push(TagId(BASE64.decode(role).ok()?.try_into().ok()?));
            }
            match roles.report(&asked).ok()? {
                Answer::Signed(signed) => serde_json::json!({ "report": BASE64.encode(signed) }),
                Answer::Refused(reason) => refusal(reason),
            }
        }
        STATUSES_ACTION => match roles.statuses() {
            Answer::Signed(list) => serde_json::json!({
                "statuses": list.iter().map(|signed| BASE64.encode(signed)).collect::<Vec<_>>(),
            }),
            Answer::Refused(reason) => refusal(reason),
        },
        _ => return None,
    };
    serde_json::to_vec(&json).ok()
}

/// Checks, reports, the apply loop and forged statements.
#[cfg(test)]
#[path = "host_roles_tests.rs"]
mod tests;
