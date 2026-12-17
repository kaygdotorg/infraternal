//! Reads what this node runs from its service unit files and data directories (#237).
//!
//! `infraternal status` must answer from facts on disk, not from a unit's
//! description text or from a service manager that may not be reachable. The
//! probe therefore works in three steps:
//!
//! 1. Find infraternal service definitions in the system and user directories and
//!    classify each by its effective `ExecStart` (drop-ins included, an empty
//!    `ExecStart=` resets earlier ones). The classification uses the
//!    subcommand (`server` or `agent`), so any unit name and any description
//!    works. `--state` comes from the same line, so a node with a
//!    non-default runtime directory is read where it really keeps its state.
//!    On macOS, the installer records the equivalent arguments in a launchd plist.
//! 2. Ask the owning manager for the runtime properties of only those units (at most
//!    two observations per unit, four concurrent `systemctl show` calls). A manager that does not answer makes that
//!    unit "Unknown"; it never makes the whole node unknown, because the
//!    other manager's units are still readable.
//! 3. Read mesh facts from the host agent's `--state` snapshot or the embedded
//!    server snapshot under `<server --data>/mesh`, plus the kernel interface list.
//!
//! Headline/exit contract for configured roles (D299/D303). A retained server
//! database establishes the server role even when its unit is masked/missing.
//! A host role needs an installed infraternal-agent unit; an absent unconfigured
//! role is not a failed component. An inactive masked host unit alone does not
//! establish a host role; a running masked unit still does. Masked below means
//! masked and inactive. Disabled below means disabled and inactive;
//! disabling autostart or masking alone never overrides an observed running process.
//!
//! Standalone server or infraternal agent:
//!
//! | State | Headline predicate | Exit |
//! | --- | --- | --- |
//! | active | is running | 0 |
//! | crash-looping | is restarting repeatedly | 5 |
//! | failed | has failed | 5 |
//! | masked / missing / disabled | is not running | 5 |
//! | unknown | status of part of this machine's setup is unknown | 0 |
//!
//! Both configured roles; rows=server, columns=infraternal agent:
//!
//! | | active | looping | failed | masked | missing | disabled | unknown |
//! | --- | --- | --- | --- | --- | --- | --- | --- |
//! | active | R/0 | P/5 | P/5 | S/0 | P/5 | P/5 | U/0 |
//! | looping | P/5 | L/5 | Q/5 | S/5 | Q/5 | Q/5 | X/5 |
//! | failed | P/5 | Q/5 | F/5 | S/5 | P/5 | P/5 | X/5 |
//! | masked | P/5 | Q/5 | P/5 | S/5 | D/5 | D/5 | X/5 |
//! | missing | P/5 | Q/5 | P/5 | S/5 | D/5 | D/5 | X/5 |
//! | disabled | P/5 | Q/5 | P/5 | S/5 | D/5 | D/5 | X/5 |
//! | unknown | U/0 | X/5 | X/5 | S/0 | X/5 | X/5 | U/0 |
//!
//! S: only the server role is configured; use its standalone headline/exit.
//! R/L/F/D: both running/restarting repeatedly/failed/not running on this
//! machine. P: "Part of this machine's setup is not running." Q: "Part of
//! this machine's setup is restarting repeatedly." U: "The status of part of
//! this machine's setup is unknown." X: "Part of this machine's setup is not
//! running; another status is unknown." Any known down role prevents a Running
//! envelope; an unanswered manager alone retains the established Unknown/0.
//!
//! No network is touched and no file is written. Every path is injected through
//! [`Roots`] so tests build whole nodes in a temporary directory.
//!
//! This is its own crate so that it is built size-optimized with the other
//! management code (D243). The status probe and installed-data lookup run only
//! for their respective CLI commands, never on a data path.

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Read only the public server origin from the private enrollment.
mod enrollment;
/// Observe launchd services and their local mesh tunnel.
#[cfg(any(target_os = "macos", test))]
mod macos;

/// The read-only launchd result used by both status commands on macOS.
#[cfg(target_os = "macos")]
pub use macos::{LaunchdStatus, MacosUserJob, macos_user_job, macos_user_service};

/// Mesh interface created by the mesh component.
const MESH_INTERFACE: &str = "infraternal0";

/// Allow process startup and two local responses under CPU contention (#312).
/// A 25 ms response exceeded 40 ms in 51/100 loaded-host samples (86 ms max).
/// Half a second leaves scheduling margin for both observations; child-exit
/// readiness still returns immediately. Admission uses the same bound, so a
/// stalled manager cannot multiply the wait by the number of installed units.
const MANAGER_QUERY_BUDGET: std::time::Duration = std::time::Duration::from_millis(500);

/// The budget in force. Debug builds let integration tests widen it, because
/// a 470 MB debug binary page-faulting on a contended build disk can spend
/// seconds inside the window (#334); release builds always use the constant.
fn manager_query_budget() -> std::time::Duration {
    #[cfg(debug_assertions)]
    if let Some(milliseconds) = std::env::var("INFRATERNAL_TEST_MANAGER_QUERY_BUDGET_MS")
        .ok()
        .and_then(|value| value.parse().ok())
    {
        return std::time::Duration::from_millis(milliseconds);
    }
    MANAGER_QUERY_BUDGET
}

/// Which service manager owns a unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The system manager (rootful nodes).
    System,
    /// The invoking user's manager (rootless nodes).
    User,
}

impl Scope {
    const fn label(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
        }
    }
}

/// What a unit runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `infraternal server`.
    Server,
    /// `infraternal agent`, the host daemon.
    Agent,
}

/// Activity of one unit as its manager reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    /// Running.
    Active,
    /// Repeated restarts, with the last observed main-process exit.
    Restarting {
        /// systemd wait code: 1 exited, 2 signalled, 3 core dumped; 0 unavailable.
        code: u32,
        /// Exit status or signal number.
        status: i32,
    },
    /// Installed and not running.
    Inactive,
    /// Exited with an error.
    Failed,
    /// The manager gave no answer.
    Unknown,
}

/// One infraternal unit found on disk.
#[derive(Clone, Debug)]
pub struct Unit {
    /// Owning manager.
    pub scope: Scope,
    /// File name, e.g. `infraternal-server.service`.
    pub name: String,
    /// Server or agent.
    pub kind: Kind,
    /// `--data` argument, when given.
    pub data: Option<PathBuf>,
    /// `--state` argument, when given.
    pub state: Option<PathBuf>,
    /// The launchd property list, when the installer registered the infraternal agent
    /// with launchd (macOS); `None` for a systemd unit.
    launchd: Option<PathBuf>,
    /// A canonical installer unit masked on disk is unavailable by configuration.
    masked: bool,
    /// Plain local query failure, without manager output or sensitive arguments.
    pub query_error: Option<&'static str>,
    /// The unit exists, but only root can read its definition, so its data and
    /// state folders are unknown to this account. A Mac's root-mode plist is
    /// root's alone (0600); the service is still reported, with this noted (#799).
    details_need_root: bool,
    /// The absolute program a server unit's `ExecStart` names, when nothing is there any
    /// more: the unit can't start it (#1123). A per-user install runs the program where
    /// `server init` found it, so moving or deleting that file leaves the service without one.
    missing_program: Option<PathBuf>,
}

/// Every location the probe reads; tests substitute a temporary tree.
#[derive(Clone, Debug)]
pub struct Roots {
    /// System unit directories, in manager precedence order.
    pub system_units: Vec<PathBuf>,
    /// The user's unit directory, when a home is known.
    pub user_units: Option<PathBuf>,
    /// Default runtime state of the invoking user's service.
    pub run_dir: Option<PathBuf>,
    /// Default runtime state of the system service, even when called by another user.
    pub system_run_dir: Option<PathBuf>,
    /// Default data directories checked when no unit names one.
    pub data_dirs: Vec<PathBuf>,
    /// Kernel interface list.
    pub net_class: PathBuf,
}

impl Roots {
    /// The real locations of this process.
    #[must_use]
    #[inline(never)]
    pub fn detect() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute());
        let mut launchd = cfg!(target_os = "macos");
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .or_else(|| home.as_ref().map(|home| home.join(".config")));
        let run_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("infraternal"));
        // Debug builds expose a fixture root to CLI integration tests; release
        // builds always read the installer-owned system unit directory.
        #[cfg(debug_assertions)]
        let fixture_units = std::env::var_os("INFRATERNAL_TEST_SYSTEMD_SYSTEM_UNIT_DIR");
        #[cfg(not(debug_assertions))]
        let fixture_units: Option<std::ffi::OsString> = None;
        if fixture_units.is_some() {
            launchd = false;
        }
        let system_units = vec![fixture_units.map_or_else(
            || {
                PathBuf::from(if launchd {
                    "/Library/LaunchDaemons"
                } else {
                    "/etc/systemd/system"
                })
            },
            PathBuf::from,
        )];
        let user_units = if launchd {
            // Match `up`, which writes to the account's registered home even
            // when the invoking shell supplies a different HOME.
            nix::unistd::User::from_uid(nix::unistd::Uid::effective())
                .ok()
                .flatten()
                .map(|account| account.dir.join("Library/LaunchAgents"))
        } else {
            config.map(|config| config.join("systemd/user"))
        };
        Self {
            // Installers write units to /etc; packaged units elsewhere are not ours.
            system_units,
            user_units,
            run_dir,
            system_run_dir: cfg!(target_os = "linux").then(|| PathBuf::from("/run/infraternal")),
            // A server's database lives here when no unit names it. Debug builds
            // take the same fixture hook as `infraternal`'s install paths, so tests
            // never read the machine's real data folder.
            data_dirs: vec![Self::default_data_dir()],
            net_class: PathBuf::from("/sys/class/net"),
        }
    }
}

impl Roots {
    /// The machine's system data folder, where a server with no unit naming one keeps its database.
    ///
    /// Debug builds honour `INFRATERNAL_TEST_LINUX_SYSTEM_BASE`, the same fixture hook
    /// `infraternal` reads for its install defaults, so a test can say which base
    /// the machine has. Release builds always use `/var/lib/infraternal`.
    fn default_data_dir() -> PathBuf {
        #[cfg(debug_assertions)]
        if let Some(base) = std::env::var_os("INFRATERNAL_TEST_LINUX_SYSTEM_BASE") {
            return PathBuf::from(base);
        }
        PathBuf::from("/var/lib/infraternal")
    }
}

/// What the node is, from its units and data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Nothing installed.
    None,
    /// Runs the server.
    Server,
    /// Runs the host daemon only.
    Host,
    /// Both.
    Both,
}

impl Role {
    /// What the role runs, for sentences.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Host => "agent",
            Self::Both => "server and agent",
            Self::None => "node",
        }
    }

    /// Stable identifier for `--json`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Server => "server",
            Self::Host => "host",
            Self::Both => "both",
        }
    }
}

/// One row of the components table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    /// Registered component id.
    pub name: String,
    /// Short state word.
    pub state: String,
    /// Extra fact for the same row (peer count, version, unit).
    pub detail: String,
    /// The last saved coordinator assignment marks this node for Publish.
    pub publish_assigned: bool,
}

/// The whole answer.
#[derive(Debug)]
pub struct NodeStatus {
    /// Role of this node.
    pub role: Role,
    /// Units found with their activity.
    pub units: Vec<(Unit, Activity)>,
    /// Components, in the order asked for.
    pub components: Vec<Component>,
}

/// Probe the node. Never inlined: the caller is speed-optimized and would copy this body. `ids` are the registered component ids, in display order.
#[inline(never)]
pub fn probe(
    roots: &Roots,
    ids: &[String],
    activity: &dyn Fn(Scope, &str) -> Activity,
) -> NodeStatus {
    let units: Vec<_> = discover(roots)
        .into_iter()
        .map(|unit| {
            let state = activity(unit.scope, &unit.name);
            (unit, state)
        })
        .collect();
    assemble(roots, ids, units)
}

/// Read the installed system agent's `--state` only from trusted systemd sources.
///
/// Root CLI socket discovery uses this instead of ordinary status discovery:
/// every matching unit file, drop-in directory, and `.conf` drop-in must be
/// root-owned and protected from group or other writes along its path chain.
/// An absent unit returns `None`; an unsafe or unreadable source returns a
/// permission error so callers can refuse instead of choosing a different
/// socket silently.
///
/// # Errors
///
/// Returns an I/O error if a unit source cannot be inspected or is unsafe.
pub fn trusted_system_agent_state(roots: &Roots) -> std::io::Result<Option<PathBuf>> {
    if !validate_system_unit_sources(roots, "infraternal-agent.service")? {
        return Ok(None);
    }
    let status = probe(roots, &[], &|_, _| Activity::Unknown);
    Ok(status.units.into_iter().find_map(|(unit, _)| {
        (unit.scope == Scope::System
            && unit.kind == Kind::Agent
            && unit.name == "infraternal-agent.service")
            .then_some(unit.state)
            .flatten()
    }))
}

/// Check every systemd source that can contribute to one system unit.
fn validate_system_unit_sources(roots: &Roots, name: &str) -> std::io::Result<bool> {
    let mut found = false;
    for directory in &roots.system_units {
        let unit = directory.join(name);
        if source_exists(&unit)? {
            found = true;
            ensure_root_owned_source(&unit, false)?;
        }

        let dropins = directory.join(format!("{name}.d"));
        if !source_exists(&dropins)? {
            continue;
        }
        found = true;
        ensure_root_owned_source(&dropins, true)?;
        for entry in fs::read_dir(&dropins)? {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "conf")
            {
                ensure_root_owned_source(&path, false)?;
            }
        }
    }
    Ok(found)
}

/// Say whether a filesystem source exists without following a possible mask symlink.
fn source_exists(path: &Path) -> std::io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Refuse a systemd source unless it is a protected root-owned file or directory.
fn ensure_root_owned_source(path: &Path, directory: bool) -> std::io::Result<()> {
    if source_path_is_trusted_for(path, Path::new("/"), 0, directory) {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "system unit source is not root-owned and protected from group or other writes",
    ))
}

/// Check a source and both its written and resolved path chains against one owner.
fn source_path_is_trusted_for(
    path: &Path,
    boundary: &Path,
    expected_owner: u32,
    directory: bool,
) -> bool {
    #[cfg(unix)]
    {
        let Ok(boundary) = fs::canonicalize(boundary) else {
            return false;
        };
        let Ok(resolved) = fs::canonicalize(path) else {
            return false;
        };
        if !path.is_absolute() || !resolved.starts_with(&boundary) {
            return false;
        }
        let masked = resolved == Path::new("/dev/null");
        if !trusted_path_chain(path, &boundary, expected_owner, false)
            || !trusted_path_chain(&resolved, &boundary, expected_owner, masked)
        {
            return false;
        }
        let Ok(metadata) = fs::metadata(path) else {
            return false;
        };
        if directory {
            metadata.is_dir()
        } else {
            metadata.is_file() || (masked && metadata.file_type().is_char_device())
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, boundary, expected_owner, directory);
        false
    }
}

/// Check each path entry up to a trusted boundary for its owner and write mode.
#[cfg(unix)]
fn trusted_path_chain(path: &Path, boundary: &Path, expected_owner: u32, masked: bool) -> bool {
    let mut current = path;
    loop {
        let Ok(metadata) = fs::symlink_metadata(current) else {
            return false;
        };
        let symlink = metadata.file_type().is_symlink();
        let device = masked && current == Path::new("/dev/null");
        if !source_metadata_is_trusted(
            metadata.uid(),
            metadata.mode(),
            symlink,
            device,
            expected_owner,
        ) && !is_nix_store(current, metadata.uid(), metadata.mode(), expected_owner)
        {
            return false;
        }
        if current == boundary {
            return true;
        }
        let Some(parent) = current.parent() else {
            return false;
        };
        current = parent;
    }
}

/// Whether `path` is NixOS's store folder in its safe shape: `/nix/store` itself, a directory
/// owned by the expected owner (root) with the sticky bit set (#795).
///
/// The NixOS module's units live in the store (`/etc/systemd/system` is a link there), and the
/// store folder is `root:nixbld 1775`: the build users' group may add entries. The sticky bit
/// means only an entry's owner may rename or remove it, and store entries are root's and
/// read-only. So a group member can't swap a unit that root's chain already resolved through,
/// and every entry below the store is still checked the ordinary way. Only this one folder is
/// excused, by its exact path; any other group- or world-writable folder still fails. The
/// excuse holds only for a chain root must own (`expected_owner` 0): the store is root's, so
/// it never vouches for a chain an ordinary account should own.
#[cfg(unix)]
fn is_nix_store(path: &Path, owner: u32, mode: u32, expected_owner: u32) -> bool {
    path == Path::new("/nix/store")
        && expected_owner == 0
        && owner == expected_owner
        && mode & 0o170_000 == 0o040_000
        && mode & 0o1000 != 0
        && mode & 0o002 == 0
}

/// Check one source entry's owner and write bits, ignoring symlink mode bits.
#[cfg(unix)]
fn source_metadata_is_trusted(
    owner: u32,
    mode: u32,
    symlink: bool,
    masked_device: bool,
    expected_owner: u32,
) -> bool {
    owner == expected_owner && (symlink || masked_device || mode & 0o022 == 0)
}

/// Assemble component facts after every unit has kept its own observation.
fn assemble(roots: &Roots, ids: &[String], mut units: Vec<(Unit, Activity)>) -> NodeStatus {
    // A bare host-service mask carries no installed ExecStart or retained data.
    // Only an observed live service establishes that role despite the mask.
    units.retain(|(unit, state)| {
        !unit.masked
            || unit.kind == Kind::Server
            || matches!(state, Activity::Active | Activity::Restarting { .. })
    });
    let has = |kind| units.iter().any(|(unit, _)| unit.kind == kind);
    let server_data = has(Kind::Server)
        || roots
            .data_dirs
            .iter()
            .any(|dir| dir.join("infraternal.sqlite").is_file());
    let role = match (server_data, has(Kind::Agent)) {
        (true, true) => Role::Both,
        (true, false) => Role::Server,
        (false, true) => Role::Host,
        (false, false) => Role::None,
    };
    let components = ids
        .iter()
        .map(|id| component(id, role, &units, roots))
        .collect();
    NodeStatus {
        role,
        units,
        components,
    }
}

/// Query with at most four 128 KiB workers and four manager children. Each
/// scope reserves two workers, so a stalled system manager cannot exhaust the
/// user's capacity. Admission ends after 500 ms; each admitted unit has its own
/// 500 ms deadline (including any second observation). Unqueried/refused work
/// stays Unknown with a reason; neither spawn nor join is a panic path.
#[must_use]
pub fn probe_local(roots: &Roots, ids: &[String]) -> NodeStatus {
    let mut units: Vec<_> = installed_units(roots)
        .into_iter()
        .map(|mut unit| {
            unit.query_error = Some("service query worker unavailable");
            let state = Activity::Unknown;
            (unit, state)
        })
        .collect();
    let admission = std::time::Instant::now() + manager_query_budget();
    // Discovery orders system units before user units. Keep observations in
    // that order, so component rows and diagnostics use the same first unit.
    let system = units.partition_point(|(unit, _)| unit.scope == Scope::System);
    std::thread::scope(|scope| {
        let mut workers = Vec::with_capacity(4);
        let (system, user) = units.split_at_mut(system);
        for group in [system, user] {
            let chunk_size = group.len().div_ceil(2).max(1);
            for chunk in group.chunks_mut(chunk_size) {
                let worker = std::thread::Builder::new()
                    .stack_size(128 * 1024)
                    .spawn_scoped(scope, move || {
                        for (unit, state) in chunk {
                            if std::time::Instant::now() >= admission {
                                unit.query_error = Some("service query capacity exhausted");
                                continue;
                            }
                            match local_activity(unit) {
                                Ok(activity) => {
                                    *state = activity;
                                    unit.query_error = None;
                                }
                                Err(reason) => unit.query_error = Some(reason),
                            }
                        }
                    });
                if let Ok(worker) = worker {
                    workers.push(worker);
                }
            }
        }
        // Explicitly join even a panicked worker, preventing scope's automatic
        // join from unwinding the status command. Its unfinished rows stay unknown.
        for worker in workers {
            let _ = worker.join();
        }
    });
    assemble(roots, ids, units)
}

/// Every installed unit, systemd and (on macOS) launchd, system scope first.
///
/// `status` and [`joined_server`] both read this one list, so a launchd install is found
/// by every caller, not only by `status` (#794).
fn installed_units(roots: &Roots) -> Vec<Unit> {
    let units = discover(roots);
    #[cfg(target_os = "macos")]
    let units = {
        let mut units = units;
        units.extend(macos::local_units(roots));
        units.sort_by_key(|unit| unit.scope == Scope::User);
        units
    };
    units
}

/// Query the manager that owns this service, without consulting the CLI binary's location.
fn local_activity(unit: &Unit) -> Result<Activity, &'static str> {
    #[cfg(target_os = "macos")]
    if unit.launchd.is_some() {
        return macos::activity(unit);
    }
    manager_activity_result(unit.scope, &unit.name)
}

/// Units in discovery order: system directories first, then the user's. A
/// name seen in an earlier directory of the same scope wins, as in the manager.
fn discover(roots: &Roots) -> Vec<Unit> {
    let mut found: Vec<Unit> = Vec::new();
    let user = roots.user_units.as_ref().map(|dir| (Scope::User, dir));
    for (scope, dir) in roots
        .system_units
        .iter()
        .map(|dir| (Scope::System, dir))
        .chain(user)
    {
        let Ok(mut entries) = fs::read_dir(dir) else {
            continue;
        };
        while let Some(Ok(entry)) = entries.next() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("infraternal") || !name.ends_with(".service") {
                continue;
            }
            if found.iter().any(|u| u.scope == scope && u.name == name) {
                continue;
            }
            if let Some(unit) = read_unit(scope, dir, &name, false) {
                found.push(unit);
            }
        }
    }
    found
}

/// The HTTPS origin this machine's installed infraternal agent joined, if one can be read.
///
/// Commands use it to name the server in a message ("not signed in to https://…") instead
/// of a placeholder. It reads the same private identity as `status`, so an account that
/// cannot read the enrollment gets `None` rather than an error.
#[must_use]
pub fn joined_server(roots: &Roots) -> Option<String> {
    installed_units(roots)
        .into_iter()
        .filter(|unit| unit.kind == Kind::Agent)
        .find_map(|unit| enrolled_server(unit.data.as_deref()?, unit.scope))
}

/// The HTTPS origin recorded in the enrollment under `data`, an infraternal agent's data
/// folder owned by `scope` (root for system, this account for user).
///
/// Use it when the caller already knows which install it means, as `uninstall --agent --system`
/// does; [`joined_server`] picks the first installed infraternal agent instead. Returns
/// `None` when the enrollment is missing, unreadable by this account, or not owned by
/// `scope`.
#[must_use]
pub fn enrolled_server(data: &Path, scope: Scope) -> Option<String> {
    enrollment::server(data, scope).ok().flatten()
}

/// Return the data directory configured by an installed system server unit.
///
/// Unlike status discovery, this lookup considers custom unit names because
/// `server init --name` lets the installer choose one. It reads only system
/// service files and their drop-ins, where the installer records the absolute
/// `--data` path. User units do not override a system install.
#[must_use]
pub fn server_data_directory(roots: &Roots) -> Option<PathBuf> {
    let mut seen = HashSet::new();
    for directory in &roots.system_units {
        let Ok(entries) = fs::read_dir(directory) else {
            continue;
        };
        let mut names: Vec<String> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".service"))
            .collect();
        names.sort_unstable();
        for name in names {
            if !seen.insert(name.clone()) {
                continue;
            }
            let Some(unit) = read_unit(Scope::System, directory, &name, true) else {
                continue;
            };
            if let (Kind::Server, Some(data)) =
                (unit.kind, unit.data.filter(|path| path.is_absolute()))
            {
                return Some(data);
            }
        }
    }
    None
}

/// The words of a unit's effective `ExecStart`: the unit file, then its
/// `.conf` drop-ins in file-name order, the last non-empty value winning.
///
/// Returns `None` when the unit is unreadable or its command cannot be split
/// without guessing (see [`exec_words`]).
fn effective_exec_words(dir: &Path, name: &str) -> Option<Vec<String>> {
    let mut exec: Option<String> = None;
    let mut apply = |text: &str| {
        for line in text.lines() {
            if let Some(value) = line.trim().strip_prefix("ExecStart=") {
                exec = (!value.trim().is_empty()).then(|| value.trim().to_owned());
            }
        }
    };
    apply(&fs::read_to_string(dir.join(name)).ok()?);
    // Drop-ins apply in file-name order; the directory is small, so insert in place.
    let mut dropins: Vec<PathBuf> = Vec::new();
    if let Ok(mut entries) = fs::read_dir(dir.join(format!("{name}.d"))) {
        while let Some(Ok(entry)) = entries.next() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "conf") {
                let at = dropins
                    .iter()
                    .position(|p| *p > path)
                    .unwrap_or(dropins.len());
                dropins.insert(at, path);
            }
        }
    }
    for path in dropins {
        if let Ok(text) = fs::read_to_string(path) {
            apply(&text);
        }
    }
    exec.as_deref().and_then(exec_words)
}

/// What an installed server unit already records, so a re-run of
/// `server init` can keep it instead of choosing new folders [#516, D395].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordedServer {
    /// The absolute `--data` folder, when the unit names one.
    pub data: Option<PathBuf>,
    /// The absolute `--web-root` folder, when the unit names one.
    pub web_root: Option<PathBuf>,
    /// A RELATIVE `--data` or `--web-root` value the unit holds (a hand edit; the
    /// installer only writes absolute ones). Never resolved, only reported, so
    /// `server init` can refuse to replace a unit it cannot reproduce [#516].
    pub relative: Vec<(String, PathBuf)>,
}

/// Read the server unit `<name>.service` in `scope`, the one `server init`
/// would write, and return the folders it records.
///
/// System scope looks in the system unit directories in precedence order;
/// user scope looks in the user's unit directory. Returns `None` when the unit
/// is missing, masked, not an infraternal server, or unreadable. Relative
/// recorded paths are dropped: the installer only ever writes absolute ones,
/// and resolving one would depend on the caller's current directory.
#[must_use]
pub fn recorded_server_unit(roots: &Roots, scope: Scope, name: &str) -> Option<RecordedServer> {
    let file = format!("{name}.service");
    let directories: Vec<&PathBuf> = match scope {
        Scope::System => roots.system_units.iter().collect(),
        Scope::User => roots.user_units.iter().collect(),
    };
    let directory = directories
        .into_iter()
        .find(|directory| directory.join(&file).exists())?;
    let unit = read_unit(scope, directory, &file, true)?;
    if unit.kind != Kind::Server || unit.masked {
        return None;
    }
    let words = effective_exec_words(directory, &file)?;
    let web_root = option(&words, "--web-root");
    let relative = [
        ("--data", unit.data.clone()),
        ("--web-root", web_root.clone()),
    ]
    .into_iter()
    .filter_map(|(flag, value)| Some((flag.to_owned(), value.filter(|path| path.is_relative())?)))
    .collect();
    Some(RecordedServer {
        data: unit.data.filter(|path| path.is_absolute()),
        web_root: web_root.filter(|path| path.is_absolute()),
        relative,
    })
}

/// Classify a unit by its effective `ExecStart`.
fn read_unit(scope: Scope, dir: &Path, name: &str, require_infraternal: bool) -> Option<Unit> {
    // A mask erases ExecStart, but canonical installer names still identify
    // their configured role. Never guess the role of a masked custom name.
    if fs::canonicalize(dir.join(name)).is_ok_and(|path| path == Path::new("/dev/null")) {
        let kind = match name {
            "infraternal-server.service" => Kind::Server,
            "infraternal-agent.service" => Kind::Agent,
            _ => return None,
        };
        return Some(Unit {
            scope,
            name: name.to_owned(),
            kind,
            data: None,
            state: None,
            launchd: None,
            masked: true,
            query_error: None,
            details_need_root: false,
            missing_program: None,
        });
    }
    let words = effective_exec_words(dir, name)?;
    let program = Path::new(words.first()?);
    if require_infraternal && !is_infraternal_program(program) {
        return None;
    }
    // Exact subcommand words preserve support for global flags before the
    // command; quoted data paths remain one word and cannot match by substring.
    let kind = words.iter().skip(1).find_map(|word| match word.as_str() {
        "server" => Some(Kind::Server),
        "agent" => Some(Kind::Agent),
        _ => None,
    })?;
    Some(Unit {
        scope,
        name: name.to_owned(),
        kind,
        data: option(&words, "--data"),
        state: option(&words, "--state"),
        launchd: None,
        masked: false,
        query_error: None,
        details_need_root: false,
        missing_program: (kind == Kind::Server && program_is_gone(program))
            .then(|| program.to_owned()),
    })
}

/// Whether nothing the service manager could run is at `program`: an absolute path that
/// doesn't exist, or a link that leads nowhere. Any other error (a folder this account can't
/// read) is not proof, so it reads as there.
fn program_is_gone(program: &Path) -> bool {
    program.is_absolute()
        && fs::metadata(program).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// The fix [`NodeStatus::headline`] names for a server unit whose program is gone (#1123):
/// put it back, or run `server init` again from the copy to use, which writes that program
/// into the unit. The path is escaped like the status row's.
fn missing_program_step(scope: Scope, program: &Path) -> String {
    let init = match scope {
        Scope::System => "sudo <path to infraternal> server init --system",
        Scope::User => "<path to infraternal> server init --user",
    };
    format!(
        "The server service starts {}, which is missing. Move the program back there, or run {init} again with the options you used, from the copy it should run.",
        program.display().to_string().escape_debug()
    )
}

/// The installer records the resolved executable, which may have a versioned name.
/// Accept that identity as well as the ordinary command name; an arbitrary
/// program with a `server` argument must not select this CLI's data directory.
///
/// A server that follows its updates starts the boot pointer's server image,
/// `<data>/updates/current/infraternal` (#211 S6), which the plain name already covers.
/// The `infraternal-<arch>-musl` add-host payloads have no `server` command, so a unit
/// naming one is not a server (J1134).
fn is_infraternal_program(program: &Path) -> bool {
    program
        .file_name()
        .is_some_and(|name| name == "infraternal")
        || (program.is_absolute()
            && std::env::current_exe().is_ok_and(|current| {
                program == current
                    || fs::canonicalize(program).is_ok_and(|resolved| resolved == current)
            }))
}

/// Split a systemd `ExecStart` value into arguments for status and installation preflight.
///
/// systemd quotes paths with spaces and backslash-escapes embedded quotes and
/// backslashes. Unclosed quotes or a trailing escape are rejected so callers
/// never guess the command or its data directory.
#[must_use]
pub fn exec_words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut started = false;
    for character in line.chars() {
        if escaped {
            word.push(character);
            escaped = false;
            started = true;
        } else if character == '\\' {
            escaped = true;
            started = true;
        } else if let Some(delimiter) = quote {
            if character == delimiter {
                quote = None;
            } else {
                word.push(character);
            }
        } else if matches!(character, '"' | '\'') {
            quote = Some(character);
            started = true;
        } else if character.is_whitespace() {
            if started {
                words.push(std::mem::take(&mut word));
                started = false;
            }
        } else {
            word.push(character);
            started = true;
        }
    }
    if escaped || quote.is_some() {
        return None;
    }
    if started {
        words.push(word);
    }
    Some(words)
}

/// Value of `--flag value` or `--flag=value` in parsed unit arguments.
fn option(words: &[String], flag: &str) -> Option<PathBuf> {
    for (index, word) in words.iter().enumerate() {
        if word == flag {
            return words.get(index + 1).map(PathBuf::from);
        }
        if let Some(v) = word.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
            return Some(PathBuf::from(v));
        }
    }
    None
}

fn word(activity: Activity) -> &'static str {
    match activity {
        Activity::Active => "Running",
        Activity::Restarting { .. } => "Restarting repeatedly",
        Activity::Inactive => "Stopped",
        Activity::Failed => "Failed",
        Activity::Unknown => "Unknown",
    }
}

/// Build a component row before adding any observed mesh role.
fn row(name: &str, state: &str, detail: impl Into<String>) -> Component {
    Component {
        name: name.to_owned(),
        state: state.to_owned(),
        detail: detail.into(),
        publish_assigned: false,
    }
}

/// Build one component row from the observed service and installed state.
fn component(id: &str, role: Role, units: &[(Unit, Activity)], roots: &Roots) -> Component {
    use std::fmt::Write as _;

    let of = |kind| units.iter().find(|(unit, _)| unit.kind == kind);
    let unit_detail = |unit: &Unit, activity: Activity| {
        let mut detail = if unit.launchd.is_some() {
            let mode = match unit.scope {
                Scope::User => "user mode",
                Scope::System => "root mode",
            };
            format!("{mode} ({})", unit.name)
        } else {
            format!("{} service", unit.scope.label())
        };
        if unit.details_need_root {
            detail.push_str(", details unavailable to this account");
        }
        if unit.kind == Kind::Agent
            && let Some(data) = unit.data.as_deref()
        {
            match enrollment::server(data, unit.scope) {
                Ok(Some(server)) => {
                    detail.push_str(", joined to ");
                    detail.push_str(&server);
                }
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    detail.push_str(", enrollment details unavailable to this account");
                }
                _ => {}
            }
        }
        if let Some(program) = &unit.missing_program {
            detail.push_str("; its program ");
            detail.extend(program.display().to_string().escape_debug());
            detail.push_str(" is missing");
        }
        if unit.masked {
            detail.push_str("; service is masked");
        } else if let Activity::Restarting { code, status } = activity {
            let _ = match code {
                1 => write!(detail, "; last exit status {status}"),
                2 | 3 => write!(detail, "; last signal {status}"),
                _ => detail.write_str("; last exit unavailable"),
            };
        } else if let Some(reason) = unit.query_error {
            detail.push_str("; ");
            detail.push_str(reason);
        }
        detail
    };
    match id {
        "server" => match of(Kind::Server) {
            Some((unit, state)) => row(id, word(*state), unit_detail(unit, *state)),
            None if matches!(role, Role::Server | Role::Both) => {
                row(id, "Stopped", "data found, no service unit")
            }
            None => row(id, "Not installed", ""),
        },
        "agent" | "host" => {
            // The server embeds an agent as its own subprocess, so it is
            // up exactly while the server is.
            let (state, detail) = match (of(Kind::Agent), of(Kind::Server)) {
                (Some((unit, state)), _) => (word(*state), unit_detail(unit, *state)),
                (None, Some((unit, state))) => (
                    word(*state),
                    if matches!(state, Activity::Restarting { .. }) {
                        unit_detail(unit, *state) + "; embedded in the server"
                    } else {
                        "embedded in the server".to_owned()
                    },
                ),
                (None, None) => ("Not installed", String::new()),
            };
            row(id, state, detail)
        }
        "mesh" => mesh(units, roots),
        "release" => {
            if role == Role::None {
                row(id, "Not installed", "")
            } else {
                // Match `infraternal --version`: use the pipeline-stamped release version
                // rather than Cargo's static package version (#653).
                row(
                    id,
                    "Ready",
                    format!("version {}", infraternal_plugin_api::VERSION),
                )
            }
        }
        "ssh" => {
            if matches!(role, Role::Server | Role::Both) {
                row(id, "Ready", "adds hosts over SSH")
            } else {
                row(id, "Server only", "")
            }
        }
        // relay and backup declare their commands only; no runtime exists yet.
        _ => row(id, "Not available yet", ""),
    }
}

/// Peer count from the mesh's public snapshot, read by a bounded scan instead of
/// a JSON parse: parsing would pull a second deserializer into the static binary
/// (D243) for one number. The file is written by our own serializer; a layout
/// this scan cannot follow reads as "unknown", never as a wrong number.
fn peer_count(bytes: &[u8]) -> Option<usize> {
    let key = b"\"peers\"";
    let at = bytes.windows(key.len()).position(|w| w == key)? + key.len();
    let mut rest = bytes[at..]
        .iter()
        .skip_while(|b| b.is_ascii_whitespace() || **b == b':');
    if rest.next() != Some(&b'{') {
        return None;
    }
    let (mut depth, mut count, mut quoted, mut escaped, mut any) = (1_u32, 0, false, false, false);
    for &byte in rest {
        if quoted {
            quoted = escaped || byte != b'"';
            escaped = !escaped && byte == b'\\';
            continue;
        }
        match byte {
            b'"' => (quoted, any) = (true, true),
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(usize::from(any) + count);
                }
            }
            b',' if depth == 1 => count += 1,
            _ => {}
        }
    }
    None
}

/// Add the assigned role to the row from the same directory as the selected mesh snapshot.
fn with_publish_assignment(mut component: Component, directory: &Path) -> Component {
    use std::os::unix::fs::OpenOptionsExt as _;

    if fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(directory.join(infraternal_plugin_api::mesh_publish::FILE))
        .is_ok_and(|file| infraternal_plugin_api::mesh_publish::is_assigned(&file))
    {
        component.publish_assigned = true;
        if !component.detail.is_empty() {
            component.detail.push_str(", ");
        }
        component.detail.push_str("publish node assigned");
    }
    component
}

/// Whether an enabled public mesh state is waiting for its first accepted server snapshot.
fn waiting_for_server_configuration(bytes: &[u8]) -> bool {
    // State writes these fields first, in this order, so status stays a bounded prefix check instead of parsing all peers.
    bytes.starts_with(br#"{"enabled":true,"config":null"#)
}

/// Explain how to recover when the enabled mesh has no accepted server configuration.
fn mesh_waiting() -> Component {
    row(
        "mesh",
        "Waiting",
        "No server configuration accepted; check server and infraternal agent compatibility",
    )
}

/// Count saved peers in either the snapshot or the selected journal's last complete record.
#[cfg(feature = "mesh")]
fn saved_peer_count(dir: &Path, anchor: &[u8]) -> Option<usize> {
    use infraternal_mesh::public_journal;
    use std::io::Read;

    let Some(token) = public_journal::read_token(anchor) else {
        return peer_count(anchor);
    };
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = options.open(dir.join(public_journal::JOURNAL_FILE)).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut body = Vec::new();
    file.take(public_journal::MAX_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() > public_journal::MAX_BYTES {
        return None;
    }
    public_journal::peer_count(&body, token)
}

/// Mesh state: the kernel interface says whether it is up, the snapshot says how many peers.
fn mesh(units: &[(Unit, Activity)], roots: &Roots) -> Component {
    #[cfg(any(target_os = "macos", test))]
    if let Some((unit, activity)) = units
        .iter()
        .filter(|(unit, _)| unit.launchd.is_some())
        .find(|(_, activity)| *activity == Activity::Active)
        .or_else(|| units.iter().find(|(unit, _)| unit.launchd.is_some()))
    {
        return macos::mesh(unit, *activity, &roots.net_class);
    }
    let link = roots.net_class.join(MESH_INTERFACE).exists();
    let mut dirs: Vec<PathBuf> = units
        .iter()
        .filter_map(|(unit, _)| {
            unit.state
                .clone()
                .or_else(|| match (unit.kind, unit.scope) {
                    (Kind::Agent, Scope::System) => roots.system_run_dir.clone(),
                    (Kind::Agent, Scope::User) => roots.run_dir.clone(),
                    (Kind::Server, _) => None,
                })
        })
        .collect();
    dirs.extend(units.iter().filter_map(|(unit, _)| {
        (unit.kind == Kind::Server)
            .then(|| unit.data.as_ref().map(|data| data.join("mesh")))
            .flatten()
    }));
    dirs.extend(roots.run_dir.clone());
    let mut unreadable = false;
    let mut found = false;
    let mut peers = None;
    let mut waiting = false;
    let mut saved = None;
    for dir in dirs {
        match fs::read(dir.join("mesh-public.json")) {
            Ok(bytes) => {
                found = true;
                #[cfg(feature = "mesh")]
                {
                    peers = saved_peer_count(&dir, &bytes);
                }
                #[cfg(not(feature = "mesh"))]
                {
                    peers = peer_count(&bytes);
                }
                waiting = waiting_for_server_configuration(&bytes);
                saved = Some(dir);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => unreadable = true,
            Err(_) => {}
        }
    }
    let component = if waiting {
        mesh_waiting()
    } else {
        match (link, peers) {
            (true, Some(count)) => row("mesh", "Running", format!("peers: {count}")),
            (true, None) if unreadable => row("mesh", "Running", "peers need root to read"),
            (true, None) => row("mesh", "Running", "peers unknown"),
            (false, _) if found => row("mesh", "Stopped", "interface is down"),
            (false, _) => row("mesh", "Not set up", ""),
        }
    };
    match saved {
        Some(dir) => with_publish_assignment(component, &dir),
        None => component,
    }
}

/// A single manager observation. Borrowed properties keep the CLI-only parser small.
#[derive(Default)]
struct Observation<'a> {
    active: &'a str,
    sub: &'a str,
    restarts: u64,
    started: u64,
    pid: u32,
    code: u32,
    status: i32,
}

impl<'a> Observation<'a> {
    fn read(text: &'a str) -> Self {
        let mut value = Self::default();
        for line in text.lines() {
            let Some((key, field)) = line.split_once('=') else {
                continue;
            };
            match key {
                "ActiveState" => value.active = field,
                "SubState" => value.sub = field,
                "NRestarts" => value.restarts = field.parse().unwrap_or(0),
                "ExecMainStartTimestampMonotonic" => {
                    value.started = field.parse().unwrap_or(0);
                }
                "MainPID" => value.pid = field.parse().unwrap_or(0),
                "ExecMainCode" => value.code = field.parse().unwrap_or(0),
                "ExecMainStatus" => value.status = field.parse().unwrap_or(0),
                _ => {}
            }
        }
        value
    }

    fn recent(&self, now: u64) -> bool {
        self.started != 0
            && now
                .checked_sub(self.started)
                .is_some_and(|age| age <= 10_000_000)
    }

    fn activity(&self, previous: Option<&Self>, now: u64) -> Activity {
        // A failed/stopped unit stays failed/stopped, even if it restarted before.
        // Historical restart counts alone never condemn a recovered service.
        if matches!(self.active, "active" | "activating" | "reloading") {
            let changed = previous.is_some_and(|old| {
                self.restarts > old.restarts
                    || (old.pid != 0 && self.pid != 0 && self.pid != old.pid)
            });
            if self.sub == "auto-restart"
                || self.sub == "auto-restart-queued"
                || changed
                || (self.restarts >= 2 && self.recent(now))
            {
                return Activity::Restarting {
                    code: self.code,
                    status: self.status,
                };
            }
            // Without a comparable start time, historical restart counts cannot
            // prove either a stable process or a recent loop. Preserve unknown.
            if self.restarts >= 2 && (self.started == 0 || now < self.started) {
                return Activity::Unknown;
            }
        }
        match self.active {
            "active" | "reloading" => Activity::Active,
            "failed" => Activity::Failed,
            "inactive" | "deactivating" => Activity::Inactive,
            // Starting is not evidence that a process is running yet.
            _ => Activity::Unknown,
        }
    }
}

/// Ask only the owning local manager. The deadline includes a second observation
/// for a newly started process, without a sampling sleep or network request.
#[must_use]
pub fn manager_activity(scope: Scope, unit: &str) -> Activity {
    manager_activity_result(scope, unit).unwrap_or(Activity::Unknown)
}

fn manager_activity_result(scope: Scope, unit: &str) -> Result<Activity, &'static str> {
    manager_activity_before(
        scope,
        unit,
        std::time::Instant::now() + manager_query_budget(),
    )
}

fn manager_activity_before(
    scope: Scope,
    unit: &str,
    deadline: std::time::Instant,
) -> Result<Activity, &'static str> {
    let first = manager_properties(scope, unit, deadline)?;
    let first = Observation::read(&first);
    // systemd reports this property in microseconds of CLOCK_MONOTONIC.
    // Wall time and boot time include different clock adjustments/suspends.
    let now = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .ok()
        .and_then(|time| {
            use nix::sys::time::TimeValLike;
            u64::try_from(time.num_microseconds()).ok()
        })
        .unwrap_or(0);
    let activity = first.activity(None, now);
    if activity == Activity::Active && first.recent(now) {
        // Only a fresh start needs another immediate look. Old healthy services
        // cost one local query; the restart window expires without saved state.
        let second = manager_properties(scope, unit, deadline)?;
        return known_activity(Observation::read(&second).activity(Some(&first), now));
    }
    known_activity(activity)
}

fn known_activity(activity: Activity) -> Result<Activity, &'static str> {
    if activity == Activity::Unknown {
        Err("service manager did not provide a readable runtime state")
    } else {
        Ok(activity)
    }
}

/// Read the runtime properties of one systemd service within its query budget.
fn manager_properties(
    scope: Scope,
    unit: &str,
    deadline: std::time::Instant,
) -> Result<String, &'static str> {
    if std::time::Instant::now() >= deadline {
        return Err("service manager query timed out");
    }
    #[cfg(test)]
    let mut command = Command::new(
        tests::MANAGER_PROGRAM
            .with(|program| program.borrow().clone())
            .unwrap_or_else(|| "systemctl".into()),
    );
    #[cfg(not(test))]
    let mut command = Command::new("systemctl");
    if scope == Scope::User {
        command.arg("--user");
    }
    command.args([
        "show",
        "--property=ActiveState,SubState,NRestarts,MainPID,ExecMainStartTimestampMonotonic,ExecMainCode,ExecMainStatus",
        "--no-pager", unit,
    ]).env("LC_ALL", "C").env("SYSTEMD_COLORS", "0").stderr(Stdio::null());
    let output = command_output(&mut command, deadline)?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err("service manager query was refused")
    }
}

/// Read a fixed macOS system tool under the same stop-and-reap budget as systemd.
#[cfg(target_os = "macos")]
fn manager_output(command: &mut Command) -> Result<std::process::Output, &'static str> {
    command.stderr(Stdio::piped());
    command_output(command, std::time::Instant::now() + manager_query_budget())
}

/// Wait for a local manager query until its deadline, reaping it on timeout.
fn command_output(
    command: &mut Command,
    deadline: std::time::Instant,
) -> Result<std::process::Output, &'static str> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "could not start the service manager query")?;
    let status = wait_manager_child(&mut child, deadline);
    if status.is_ok() {
        child
            .wait_with_output()
            .map_err(|_| "could not read the service manager response")
    } else {
        // Reap only the process this probe started. An unresponsive
        // manager is unknown, never grounds to claim a running service.
        let _ = child.kill();
        let _ = child.wait();
        Err("service manager query timed out")
    }
}

/// Wait for this owned child's exit, keeping both observations on one deadline.
/// The unreaped child pins its PID, so opening its lifetime descriptor cannot
/// subscribe to a reused PID. Readiness wakes immediately without a sampling tick.
fn wait_manager_child(
    child: &mut std::process::Child,
    deadline: std::time::Instant,
) -> Result<std::process::ExitStatus, ()> {
    #[cfg(target_os = "linux")]
    if let Ok(descriptor) = infraternal_shim::process_exit_descriptor(child.id()) {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use std::os::fd::AsFd;

        let mut fds = [PollFd::new(descriptor.as_fd(), PollFlags::POLLIN)];
        loop {
            let left = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or(())?;
            // poll uses milliseconds; round up so sub-millisecond budget
            // never becomes a busy loop or an early timeout.
            let millis = left.as_nanos().div_ceil(1_000_000);
            let timeout = PollTimeout::try_from(millis).map_err(|_| ())?;
            match poll(&mut fds, timeout) {
                Ok(0) => return Err(()),
                Ok(_)
                    if fds[0]
                        .revents()
                        .is_some_and(|flags| flags.contains(PollFlags::POLLIN)) =>
                {
                    return child.wait().map_err(|_| ());
                }
                Err(nix::errno::Errno::EINTR) => {}
                _ => return Err(()),
            }
        }
    }
    // Non-Linux hosts, older kernels and denied/unavailable exit descriptors
    // retain the existing bounded fallback. Readiness registration failure
    // alone must not hide a manager response that was previously readable.
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            _ => return Err(()),
        }
    }
}

impl NodeStatus {
    /// Installed observations plus configured roles whose service disappeared.
    fn activities(&self) -> impl Iterator<Item = Activity> + '_ {
        self.units.iter().map(|(_, state)| *state).chain(
            (matches!(self.role, Role::Server | Role::Both)
                && !self.units.iter().any(|(unit, _)| unit.kind == Kind::Server))
            .then_some(Activity::Inactive),
        )
    }

    /// Count every configured role known down, including a missing server unit.
    #[must_use]
    pub fn confirmed_down_count(&self) -> usize {
        self.activities()
            .filter(|state| {
                matches!(
                    state,
                    Activity::Inactive | Activity::Failed | Activity::Restarting { .. }
                )
            })
            .count()
    }

    /// Units that are installed here and not running: what a script should be told about.
    #[must_use]
    pub fn down(&self) -> Vec<&Unit> {
        self.units
            .iter()
            .filter(|(_, state)| *state != Activity::Active)
            .map(|(unit, _)| unit)
            .collect()
    }

    /// Units that are confirmed unavailable (stopped, failed or restarting). A unit whose manager gave no
    /// answer is unknown, not down: `status` exits 5 only for what is known to be down (D303).
    #[must_use]
    pub fn confirmed_down(&self) -> Vec<&Unit> {
        self.units
            .iter()
            .filter(|(_, state)| {
                matches!(
                    state,
                    Activity::Inactive | Activity::Failed | Activity::Restarting { .. }
                )
            })
            .map(|(unit, _)| unit)
            .collect()
    }

    /// Overall activity, one plain sentence, and the follow-ups that are true now.
    /// A machine with nothing installed is not joined: it reports `Inactive` with how to join.
    #[must_use]
    #[inline(never)]
    pub fn headline(&self) -> (Activity, String, Vec<String>) {
        if self.role == Role::None {
            return (
                Activity::Inactive,
                "This host is not set up yet.".to_owned(),
                vec!["infraternal up <server>".to_owned()],
            );
        }
        let overall = self.overall();
        let down = self.confirmed_down_count();
        let active = self.activities().any(|state| state == Activity::Active);
        let has_unknown = self
            .units
            .iter()
            .any(|(_, state)| *state == Activity::Unknown);
        let who = match self.role {
            Role::Server => "The server",
            Role::Host | Role::None => "The infraternal agent",
            Role::Both => "The server and the infraternal agent",
        };
        let plural = self.role == Role::Both;
        let message = if down == 0 && (overall == Activity::Active || has_unknown) {
            if has_unknown {
                "The status of part of this host's setup is unknown.".to_owned()
            } else {
                format!(
                    "{who} {} running on this host.",
                    if plural { "are" } else { "is" }
                )
            }
        } else if active {
            "Part of this host's setup is not running.".to_owned()
        } else if has_unknown {
            "Part of this host's setup is not running; another status is unknown.".to_owned()
        } else if plural
            && matches!(overall, Activity::Restarting { .. })
            && self
                .activities()
                .any(|state| !matches!(state, Activity::Restarting { .. }))
        {
            // A grouped headline must not turn another stopped/failed role
            // into a second restart loop; component rows keep their own facts.
            "Part of this host's setup is restarting repeatedly.".to_owned()
        } else if plural
            && !matches!(overall, Activity::Restarting { .. })
            && self.activities().any(|state| state != overall)
        {
            "Part of this host's setup is not running.".to_owned()
        } else {
            let state = match (overall, plural) {
                (Activity::Restarting { .. }, false) => "is restarting repeatedly",
                (Activity::Restarting { .. }, true) => "are restarting repeatedly",
                (Activity::Failed, false) => "has failed",
                (Activity::Failed, true) => "have failed",
                (Activity::Unknown, false) => "is not answering",
                (Activity::Unknown, true) => "are not answering",
                (_, false) => "is not running",
                (_, true) => "are not running",
            };
            format!("{who} {state} on this host.")
        };
        let mut next: Vec<_> = self
            .down()
            .iter()
            .take(3)
            .map(|unit| {
                #[cfg(any(target_os = "macos", test))]
                if let Some(plist) = &unit.launchd {
                    return macos::start_step(unit, plist);
                }
                let restarting = self.units.iter().any(|(u, a)| {
                    u.scope == unit.scope
                        && u.name == unit.name
                        && matches!(a, Activity::Restarting { .. })
                });
                match (restarting, unit.scope) {
                    (true, Scope::System) => {
                        format!("journalctl -u {} -n 30 --no-pager", unit.name)
                    }
                    (true, Scope::User) => {
                        format!("journalctl --user -u {} -n 30 --no-pager", unit.name)
                    }
                    (false, Scope::System) => format!("systemctl status {}", unit.name),
                    (false, Scope::User) => format!("systemctl --user status {}", unit.name),
                }
            })
            .collect();
        if let Some(repair) = self.server_recovery_step() {
            next.insert(0, repair);
        }
        // Repair actions share the CLI's three-step budget with diagnostics,
        // including actions prepended above (D299).
        next.truncate(3);
        (overall, message, next)
    }

    /// Recover retained server configuration only when runtime evidence needs it.
    fn server_recovery_step(&self) -> Option<String> {
        if let Some((unit, program)) = self.units.iter().find_map(|(unit, _)| {
            unit.missing_program
                .as_deref()
                .map(|program| (unit, program))
        }) {
            // Whatever the manager says now, a restart can't start a program that is gone,
            // so the fix comes first even while the old process still runs (#1123).
            return Some(missing_program_step(unit.scope, program));
        }
        if let Some((unit, _)) = self.units.iter().find(|(unit, state)| {
            unit.kind == Kind::Server
                && unit.masked
                && matches!(state, Activity::Inactive | Activity::Failed)
        }) {
            // A mask is recoverable without recreating the service. Preserve
            // the owning scope; never advise a running service to be repaired.
            let manager = match unit.scope {
                Scope::System => "systemctl",
                Scope::User => "systemctl --user",
            };
            Some(format!("{manager} unmask {}", unit.name))
        } else if matches!(self.role, Role::Server | Role::Both)
            && !self.units.iter().any(|(unit, _)| unit.kind == Kind::Server)
        {
            Some(
                "Restore the server service for the existing data, then run infraternal status."
                    .to_owned(),
            )
        } else {
            None
        }
    }

    /// Overall activity follows configured roles: a healthy companion cannot
    /// hide a known down role. Unknown alone is not proof of a stopped service.
    #[must_use]
    pub fn overall(&self) -> Activity {
        if let Some(state) = self
            .activities()
            .find(|state| matches!(state, Activity::Restarting { .. }))
        {
            state
        } else if self.activities().any(|state| state == Activity::Failed) {
            Activity::Failed
        } else if self.activities().any(|state| state == Activity::Inactive) {
            Activity::Inactive
        } else if self.activities().any(|state| state == Activity::Active) {
            Activity::Active
        } else if self.activities().any(|state| state == Activity::Unknown) {
            Activity::Unknown
        } else {
            Activity::Inactive
        }
    }
}

#[cfg(test)]
mod tests;
