//! Builds whole nodes in a temporary tree and checks the role and every component (#237).
//!
//! The four fixtures are the owner's real cases: the production server (system
//! unit with a drop-in and a plain description), a rootful host, a rootless
//! host, and a machine with nothing installed.

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{fs, path::Path};

use super::{
    Activity, Kind, NodeStatus, RecordedServer, Role, Roots, Scope, probe, recorded_server_unit,
    server_data_directory,
};

const IDS: [&str; 8] = [
    "release", "server", "agent", "mesh", "host", "relay", "backup", "ssh",
];

#[test]
fn manager_completion_follows_child_exit_even_if_stdout_closes_first() {
    use std::{process::Command, time::Duration, time::Instant};

    let mut child = Command::new("/bin/sh")
        .args(["-c", "exec 1>&-; /bin/sleep 0.02; exit 7"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let result = super::wait_manager_child(&mut child, Instant::now() + Duration::from_secs(1));
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert_eq!(result.unwrap().code(), Some(7));
}

#[test]
#[cfg(target_os = "linux")]
fn manager_completion_handles_an_already_exited_child_and_a_deadline() {
    use std::{process::Command, time::Duration, time::Instant};

    let mut exited = Command::new("/bin/false").spawn().unwrap();
    // Leave the exited child unreaped, exactly as when it exits between spawn
    // and readiness registration. waitid(WNOWAIT) observes without consuming it.
    nix::sys::wait::waitid(
        nix::sys::wait::Id::Pid(nix::unistd::Pid::from_raw(
            i32::try_from(exited.id()).unwrap(),
        )),
        nix::sys::wait::WaitPidFlag::WEXITED | nix::sys::wait::WaitPidFlag::WNOWAIT,
    )
    .unwrap();
    let result = super::wait_manager_child(&mut exited, Instant::now() + Duration::from_secs(1));
    assert_eq!(result.unwrap().code(), Some(1));

    let mut stalled = Command::new("/bin/sleep").arg("5").spawn().unwrap();
    let started = Instant::now();
    let result = super::wait_manager_child(&mut stalled, started + Duration::from_millis(40));
    let _ = stalled.kill();
    stalled.wait().unwrap();
    assert!(
        result.is_err(),
        "a live manager cannot complete after its deadline"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
}

std::thread_local! {
    /// Manager program for queries made on this test's thread; production
    /// always runs `systemctl`. Thread-local, so parallel tests cannot see it.
    pub(super) static MANAGER_PROGRAM: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// A fresh start needs a second observation, and both share one deadline: a
/// 2.5 s second answer fits a 4 s budget, but a per-observation split (2 s
/// each) would cut it (#312, #334). This lives in this small unit binary
/// rather than the CLI matrix, where a cold 470 MB debug binary under gate load
/// can spend the margin on its own page faults.
#[test]
#[cfg(target_os = "linux")]
fn one_deadline_spans_both_observations_of_a_fresh_start() {
    use nix::sys::time::TimeValLike;
    use std::{os::unix::fs::PermissionsExt, time::Duration, time::Instant};

    let fixture = Fixture::new();
    let seen = fixture.root.join("first-observation");
    let started = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .unwrap()
        .num_microseconds();
    let manager = fixture.root.join("systemctl");
    fs::write(
        &manager,
        format!(
            "#!/bin/sh\nif [ -e '{seen}' ]; then /bin/sleep 2.5; fi\n: > '{seen}'\nprintf '%s\\n' ActiveState=active SubState=running MainPID=42 NRestarts=0 ExecMainStartTimestampMonotonic={started}\n",
            seen = seen.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&manager, fs::Permissions::from_mode(0o755)).unwrap();
    MANAGER_PROGRAM.with(|program| *program.borrow_mut() = Some(manager));
    let result = super::manager_activity_before(
        Scope::System,
        "infraternal-server.service",
        Instant::now() + Duration::from_secs(4),
    );
    MANAGER_PROGRAM.with(|program| *program.borrow_mut() = None);
    assert!(seen.exists(), "the manager was never asked");
    assert_eq!(result, Ok(Activity::Active));
}

struct Fixture {
    root: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("infraternal-status-{}", uuid::Uuid::new_v4()));
        for dir in ["etc", "user", "run", "var-lib", "home-data", "net"] {
            fs::create_dir_all(root.join(dir)).expect("create fixture dir");
        }
        Self { root }
    }

    /// Point every status lookup at this fixture.
    fn roots(&self) -> Roots {
        Roots {
            system_units: vec![self.root.join("etc")],
            user_units: Some(self.root.join("user")),
            run_dir: Some(self.root.join("run")),
            system_run_dir: None,
            data_dirs: vec![self.root.join("var-lib"), self.root.join("home-data")],
            net_class: self.root.join("net"),
        }
    }

    /// A program file in the fixture for an `ExecStart` to name: a unit whose program is
    /// missing reports that (#1123), and most tests are about something else.
    fn program(&self) -> String {
        self.write("bin/infraternal", "");
        self.root.join("bin/infraternal").display().to_string()
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.root.join(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
        fs::write(path, text).expect("write fixture file");
    }

    fn status(&self, active: &[(Scope, &str)]) -> NodeStatus {
        let ids: Vec<String> = IDS.iter().map(|id| (*id).to_owned()).collect();
        let active: Vec<(Scope, String)> = active
            .iter()
            .map(|(scope, name)| (*scope, (*name).to_owned()))
            .collect();
        probe(&self.roots(), &ids, &|scope, name| {
            if active.iter().any(|(s, n)| *s == scope && n == name) {
                Activity::Active
            } else {
                Activity::Inactive
            }
        })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(Path::new(&self.root));
    }
}

/// Owner and write-mode checks reject source entries that an unprivileged user can replace.
#[test]
#[cfg(unix)]
fn system_unit_source_metadata_requires_the_expected_owner_and_safe_write_mode() {
    assert!(super::source_metadata_is_trusted(0, 0o644, false, false, 0));
    assert!(!super::source_metadata_is_trusted(
        1000, 0o644, false, false, 0
    ));
    assert!(!super::source_metadata_is_trusted(
        0, 0o664, false, false, 0
    ));
    assert!(!super::source_metadata_is_trusted(
        0, 0o646, false, false, 0
    ));
    assert!(super::source_metadata_is_trusted(0, 0o777, true, false, 0));
}

/// Only `/nix/store` itself, root's and sticky, is excused from the group-write rule, so a
/// NixOS module's unit is trusted while every other writable folder still fails (#795).
#[test]
#[cfg(unix)]
fn only_the_sticky_root_owned_nix_store_is_excused() {
    let store = Path::new("/nix/store");
    assert!(super::is_nix_store(store, 0, 0o041_775, 0));
    // Not sticky, not root's, world-writable, not a directory, or another path.
    assert!(!super::is_nix_store(store, 0, 0o040_775, 0));
    assert!(!super::is_nix_store(store, 30_000, 0o041_775, 0));
    assert!(!super::is_nix_store(store, 0, 0o041_777, 0));
    assert!(!super::is_nix_store(store, 0, 0o101_775, 0));
    assert!(!super::is_nix_store(Path::new("/tmp"), 0, 0o041_775, 0));
    // Only for a chain root must own: never for an account's own chain.
    assert!(!super::is_nix_store(store, 1000, 0o041_775, 1000));
    assert!(!super::is_nix_store(
        Path::new("/nix/store/x"),
        0,
        0o041_775,
        0
    ));
}

/// The installed unit file cannot be group- or world-writable.
#[test]
#[cfg(unix)]
fn system_unit_source_rejects_group_and_world_writable_unit_files() {
    let fixture = Fixture::new();
    let boundary = fixture.root.join("etc");
    let unit = boundary.join("infraternal-agent.service");
    fixture.write("etc/infraternal-agent.service", "[Service]\n");
    let owner = fs::metadata(&boundary).unwrap().uid();

    for mode in [0o664, 0o646] {
        fs::set_permissions(&unit, fs::Permissions::from_mode(mode)).unwrap();
        assert!(
            !super::source_path_is_trusted_for(&unit, &boundary, owner, false),
            "writable unit mode {mode:o} must be refused"
        );
    }
}

/// A systemd drop-in cannot be writable by group or other users.
#[test]
#[cfg(unix)]
fn system_unit_source_rejects_a_world_writable_dropin() {
    let fixture = Fixture::new();
    let boundary = fixture.root.join("etc");
    let dropin = boundary.join("infraternal-agent.service.d/10-state.conf");
    fixture.write(
        "etc/infraternal-agent.service.d/10-state.conf",
        "[Service]\nExecStart=/infraternal agent --state=/tmp/attacker run\n",
    );
    let owner = fs::metadata(&boundary).unwrap().uid();
    fs::set_permissions(&dropin, fs::Permissions::from_mode(0o666)).unwrap();

    assert!(!super::source_path_is_trusted_for(
        &dropin, &boundary, owner, false
    ));
}

/// Every directory between a source and its unit root must stay protected.
#[test]
#[cfg(unix)]
fn system_unit_source_rejects_a_writable_parent_directory() {
    let fixture = Fixture::new();
    let boundary = fixture.root.join("etc");
    let parent = boundary.join("systemd");
    let unit = parent.join("infraternal-agent.service");
    fixture.write("etc/systemd/infraternal-agent.service", "[Service]\n");
    let owner = fs::metadata(&boundary).unwrap().uid();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();

    assert!(!super::source_path_is_trusted_for(
        &unit, &boundary, owner, false
    ));
}

fn state<'a>(status: &'a NodeStatus, name: &str) -> (&'a str, &'a str) {
    let c = status
        .components
        .iter()
        .find(|c| c.name == name)
        .expect("component present");
    (&c.state, &c.detail)
}

const MESH: &str = r#"{"enabled":true,"config":{"peers":{"3":{},"4":{}}}}"#;

/// Set up an installed system server and an active mesh link in the test tree.
fn production_server(fixture: &Fixture) {
    // The unit description is the bare "infraternal server" and the real
    // command line sits in a drop-in that resets ExecStart.
    fixture.write(
        "etc/infraternal-server.service",
        "[Unit]\nDescription=infraternal server\n[Service]\nExecStart=/usr/local/bin/infraternal server --listen 127.0.0.1:1 --data /old\n",
    );
    let program = fixture.program();
    fixture.write(
        "etc/infraternal-server.service.d/remote-listen.conf",
        &format!("[Service]\nExecStart=\nExecStart={program} server --data /var/lib/infraternal --remote-listen 10.0.0.1:7443\n"),
    );
    fixture.write("var-lib/infraternal.sqlite", "");
    fixture.write("run/mesh-public.json", MESH);
    fixture.write("net/infraternal0/.keep", "");
}

/// Node status reads only the Publish marker beside the selected mesh snapshot.
#[test]
fn publish_node_status_uses_the_selected_mesh_directory() {
    let fixture = Fixture::new();
    production_server(&fixture);
    let role = |fixture: &Fixture| {
        fixture
            .status(&[(Scope::System, "infraternal-server.service")])
            .components
            .into_iter()
            .find(|component| component.name == "mesh")
            .unwrap()
    };
    fixture.write("run/mesh-publish.assigned", "assigned\n");
    let assigned = role(&fixture);
    assert!(assigned.publish_assigned);
    assert!(assigned.detail.contains("publish node assigned"));

    fixture.write("run/mesh-publish.assigned", "assigned\nextra");
    fixture.write("var-lib/infraternal/mesh-publish.assigned", "assigned\n");
    assert!(!role(&fixture).publish_assigned);
}

#[test]
fn installed_system_server_data_comes_from_its_effective_execstart() {
    let fixture = Fixture::new();
    fixture.write(
        "etc/custom-name.service",
        "[Service]\nExecStart=\"/usr/bin/infraternal\" \"server\" \"--data\" \"/var/lib/infraternal state\"\n",
    );
    fixture.write(
        "etc/custom-name.service.d/data.conf",
        "[Service]\nExecStart=\nExecStart=\"/usr/bin/infraternal\" \"server\" \"--data\" \"/srv/infraternal state\"\n",
    );
    fixture.write(
        "user/infraternal-server.service",
        "[Service]\nExecStart=\"/home/user/infraternal\" \"server\" \"--data\" \"/home/user/data\"\n",
    );

    assert_eq!(
        server_data_directory(&fixture.roots()),
        Some(Path::new("/srv/infraternal state").to_owned())
    );
}

/// Keeps status tied to the embedded server's public mesh snapshot.
#[test]
fn production_server_is_a_running_server_with_two_mesh_peers() {
    let fixture = Fixture::new();
    production_server(&fixture);
    let status = fixture.status(&[(Scope::System, "infraternal-server.service")]);
    assert_eq!(status.role, Role::Server);
    assert_eq!(status.overall(), Activity::Active);
    assert_eq!(state(&status, "server"), ("Running", "system service"));
    assert_eq!(
        state(&status, "agent"),
        ("Running", "embedded in the server")
    );
    assert_eq!(
        state(&status, "host"),
        ("Running", "embedded in the server")
    );
    assert_eq!(state(&status, "mesh"), ("Running", "peers: 2"));
    assert_eq!(state(&status, "ssh").0, "Ready");
    assert_eq!(
        state(&status, "release"),
        (
            "Ready",
            format!("version {}", infraternal_plugin_api::VERSION).as_str()
        )
    );
    assert_eq!(state(&status, "relay").0, "Not available yet");
    assert_eq!(state(&status, "backup").0, "Not available yet");
}

/// Status reports the same pipeline-stamped release version that `--version` prints (#653).
#[test]
fn release_row_reports_the_stamped_version() {
    let fixture = Fixture::new();
    production_server(&fixture);
    let status = fixture.status(&[(Scope::System, "infraternal-server.service")]);
    let expected = format!("version {}", infraternal_plugin_api::VERSION);
    assert_eq!(state(&status, "release"), ("Ready", expected.as_str()));
}

/// The embedded server node reads its snapshot beside the durable server data directory.
#[test]
fn server_mesh_status_prefers_the_durable_embedded_snapshot() {
    let fixture = Fixture::new();
    let data = fixture.root.join("var-lib/infraternal");
    fixture.write(
        "etc/infraternal-server.service",
        &format!(
            "[Service]\nExecStart=/opt/infraternal server --data {}\n",
            data.display()
        ),
    );
    fixture.write("var-lib/infraternal/infraternal.sqlite", "");
    fixture.write("var-lib/infraternal/mesh/mesh-public.json", MESH);
    fixture.write(
        "run/mesh-public.json",
        r#"{"enabled":true,"config":{"peers":{"7":{},"8":{},"9":{}}}}"#,
    );
    fixture.write("net/infraternal0/.keep", "");

    let status = fixture.status(&[(Scope::System, "infraternal-server.service")]);

    assert_eq!(state(&status, "mesh"), ("Running", "peers: 2"));
}

#[test]
fn stopped_server_unit_is_stopped_not_unknown() {
    let fixture = Fixture::new();
    production_server(&fixture);
    let status = fixture.status(&[]);
    assert_eq!(status.role, Role::Server);
    assert_eq!(status.overall(), Activity::Inactive);
    assert_eq!(state(&status, "server").0, "Stopped");
}

#[test]
fn rootful_agent_is_a_host_with_its_own_state_directory() {
    let fixture = Fixture::new();
    fixture.write(
        "etc/infraternal-agent.service",
        "[Unit]\nDescription=infraternal host daemon\n[Service]\nExecStart=\"/var/lib/infraternal/bin/live\" agent --data \"/var/lib/infraternal/state\" --state \"/var/lib/infraternal/sessions\" run\n",
    );
    fixture.write("var-lib/sessions/mesh-public.json", MESH);
    fixture.write("net/infraternal0/.keep", "");
    let status = fixture.status(&[(Scope::System, "infraternal-agent.service")]);
    assert_eq!(status.role, Role::Host);
    assert_eq!(status.units[0].0.kind, Kind::Agent);
    assert_eq!(
        status.units[0].0.state.as_deref(),
        Some(Path::new("/var/lib/infraternal/sessions"))
    );
    assert_eq!(state(&status, "agent"), ("Running", "system service"));
    assert_eq!(state(&status, "host").0, "Running");
    assert_eq!(state(&status, "server").0, "Not installed");
    assert_eq!(state(&status, "ssh").0, "Server only");
    assert_eq!(state(&status, "relay").0, "Not available yet");
}

/// Rootful service status reads the peer count from the system agent's state directory.
#[test]
fn rootful_agent_reads_mesh_peers_from_its_state_directory() {
    let fixture = Fixture::new();
    let state_dir = fixture.root.join("agent-state");
    fixture.write(
        "etc/infraternal-agent.service",
        &format!(
            "[Service]\nExecStart=/opt/infraternal agent --state={} run\n",
            state_dir.display()
        ),
    );
    fixture.write("agent-state/mesh-public.json", MESH);
    fixture.write("net/infraternal0/.keep", "");
    let status = fixture.status(&[(Scope::System, "infraternal-agent.service")]);
    assert_eq!(state(&status, "mesh"), ("Running", "peers: 2"));
}

/// An enabled mesh with no accepted snapshot tells the operator to check compatibility.
#[test]
fn mesh_without_a_server_configuration_reports_possible_version_mismatch() {
    let fixture = Fixture::new();
    let state_dir = fixture.root.join("agent-state");
    fixture.write(
        "etc/infraternal-agent.service",
        &format!(
            "[Service]\nExecStart=/opt/infraternal agent --state={} run\n",
            state_dir.display()
        ),
    );
    fixture.write(
        "agent-state/mesh-public.json",
        r#"{"enabled":true,"config":null,"backend":null}"#,
    );

    let status = fixture.status(&[(Scope::System, "infraternal-agent.service")]);

    assert_eq!(
        state(&status, "mesh"),
        (
            "Waiting",
            "No server configuration accepted; check server and infraternal agent compatibility"
        )
    );
}

#[test]
fn rootless_agent_is_read_from_the_user_manager() {
    let fixture = Fixture::new();
    fixture.write(
        "user/infraternal-agent.service",
        "[Service]\nExecStart=/home/u/.local/share/infraternal/bin/current agent --data /home/u/.local/share/infraternal/state run\n",
    );
    let status = fixture.status(&[(Scope::User, "infraternal-agent.service")]);
    assert_eq!(status.role, Role::Host);
    assert_eq!(state(&status, "agent"), ("Running", "user service"));
    assert_eq!(state(&status, "mesh"), ("Not set up", ""));
}

#[test]
fn server_and_host_on_one_machine_is_both() {
    let fixture = Fixture::new();
    production_server(&fixture);
    fixture.write(
        "user/infraternal-agent.service",
        "[Service]\nExecStart=/x/infraternal agent run\n",
    );
    let status = fixture.status(&[(Scope::System, "infraternal-server.service")]);
    assert_eq!(status.role, Role::Both);
    assert_eq!(state(&status, "agent").0, "Stopped");
    assert_eq!(state(&status, "server").0, "Running");
}

#[test]
fn nothing_installed_says_so() {
    let fixture = Fixture::new();
    // Unrelated units and session scopes never count.
    fixture.write(
        "etc/infraternal-session-abc.service",
        "[Service]\nExecStart=/usr/local/bin/infraternal __shim --session abc\n",
    );
    fixture.write("etc/other.service", "[Service]\nExecStart=/bin/true\n");
    let status = fixture.status(&[]);
    assert_eq!(status.role, Role::None);
    assert!(status.units.is_empty());
    assert_eq!(state(&status, "server").0, "Not installed");
    assert_eq!(state(&status, "agent").0, "Not installed");
    assert_eq!(state(&status, "release").0, "Not installed");
    assert_eq!(state(&status, "mesh").0, "Not set up");
}

#[test]
fn an_unanswering_manager_only_makes_its_own_unit_unknown() {
    let fixture = Fixture::new();
    production_server(&fixture);
    fixture.write(
        "user/infraternal-agent.service",
        "[Service]\nExecStart=/x/infraternal agent run\n",
    );
    let ids: Vec<String> = IDS.iter().map(|id| (*id).to_owned()).collect();
    let status = probe(&fixture.roots(), &ids, &|scope, _| match scope {
        Scope::System => Activity::Active,
        Scope::User => Activity::Unknown,
    });
    assert_eq!(state(&status, "server").0, "Running");
    assert_eq!(state(&status, "agent").0, "Unknown");
    assert_eq!(status.overall(), Activity::Active);
}

#[test]
fn snapshot_scan_counts_peers_through_nesting_strings_and_spacing() {
    use super::peer_count;
    assert_eq!(peer_count(br#"{"enabled":false,"config":null}"#), None);
    assert_eq!(peer_count(br#"{"config":{"peers":{},"x":1}}"#), Some(0));
    let one = br#"{"config": {"peers" : { "3": {"a": [1,2], "b": "x,}\"y"} }}}"#;
    assert_eq!(peer_count(one), Some(1));
    assert_eq!(peer_count(MESH.as_bytes()), Some(2));
    // A truncated file is "unknown", never a guess.
    assert_eq!(peer_count(br#"{"config":{"peers":{"3":{"#), None);
}

/// An unconfigured machine gives the current join command.
#[test]
fn the_headline_says_how_to_join_when_nothing_is_installed() {
    let fixture = Fixture::new();
    let (activity, message, next) = fixture.status(&[]).headline();
    assert_eq!(activity, Activity::Inactive);
    assert_eq!(message, "This host is not set up yet.");
    assert_eq!(next, ["infraternal up <server>"]);
}

/// Checks that the headline names what is down and how to look at it.
#[test]
fn the_headline_names_what_is_down_and_how_to_look() {
    let fixture = Fixture::new();
    production_server(&fixture);
    let running = fixture.status(&[(Scope::System, "infraternal-server.service")]);
    let (_, message, next) = running.headline();
    assert_eq!(message, "The server is running on this host.");
    assert!(next.is_empty() && running.down().is_empty());
    let stopped = fixture.status(&[]);
    let (_, message, next) = stopped.headline();
    assert_eq!(message, "The server is not running on this host.");
    assert_eq!(next, ["systemctl status infraternal-server.service"]);
    assert_eq!(stopped.down().len(), 1);
}

#[test]
fn a_manager_that_does_not_answer_is_unknown_not_down() {
    let fixture = Fixture::new();
    production_server(&fixture);
    // Same node, but the service manager cannot be asked at all.
    let node = probe(&fixture.roots(), &IDS.map(str::to_owned), &|_, _| {
        Activity::Unknown
    });
    assert_eq!(node.overall(), Activity::Unknown);
    assert!(node.confirmed_down().is_empty(), "unknown is not down");
    let stopped = fixture.status(&[]);
    assert_eq!(stopped.confirmed_down().len(), 1);
}

#[test]
fn installed_server_discovery_recognizes_the_running_executable_identity() {
    let fixture = Fixture::new();
    let current = std::env::current_exe().expect("running test executable");
    fixture.write(
        "etc/custom.service",
        &format!(
            "[Service]\nExecStart=\"{}\" server --data /srv/server\n",
            current.display()
        ),
    );
    assert_eq!(
        server_data_directory(&fixture.roots()),
        Some(Path::new("/srv/server").to_owned())
    );
    fixture.write(
        "etc/custom.service",
        "[Service]\nExecStart=/unrelated/infraternal-versioned server --data /srv/other\n",
    );
    assert_eq!(server_data_directory(&fixture.roots()), None);
}

#[test]
#[ignore = "requires the job-owned transient crash-loop user unit"]
fn real_user_crash_loop_is_not_running() {
    assert_eq!(
        super::word(super::manager_activity(
            Scope::User,
            "status-crash-loop-237.service"
        )),
        "Restarting repeatedly"
    );
}

/// Each role in each scope reports the state its manager's properties give, and its
/// headline's first step looks at the right manager.
#[test]
fn manager_properties_report_each_role_and_scope_truthfully() {
    use super::Observation;
    let fixtures = [
        (
            "ActiveState=activating\nSubState=auto-restart\nMainPID=0\nResult=exit-code\nNRestarts=45\nExecMainStartTimestampMonotonic=100000000\nExecMainCode=1\nExecMainStatus=1\n",
            "Restarting repeatedly",
        ),
        (
            "ActiveState=active\nSubState=running\nMainPID=42\nNRestarts=46\nExecMainStartTimestampMonotonic=100000000\nExecMainCode=2\nExecMainStatus=11\n",
            "Restarting repeatedly",
        ),
        (
            "ActiveState=active\nSubState=running\nMainPID=42\nNRestarts=0\nExecMainStartTimestampMonotonic=100000000\n",
            "Running",
        ),
        (
            "ActiveState=active\nSubState=running\nMainPID=42\nNRestarts=46\nExecMainStartTimestampMonotonic=80000000\n",
            "Running",
        ),
        (
            "ActiveState=inactive\nSubState=dead\nNRestarts=45\nExecMainStartTimestampMonotonic=100000000\n",
            "Stopped",
        ),
        (
            "ActiveState=failed\nSubState=failed\nNRestarts=45\nExecMainStartTimestampMonotonic=100000000\nExecMainCode=1\nExecMainStatus=1\n",
            "Failed",
        ),
        ("", "Unknown"),
    ];
    for scope in [Scope::System, Scope::User] {
        for role in ["server", "agent"] {
            for (properties, expected) in fixtures {
                let fixture = Fixture::new();
                let directory = if scope == Scope::System {
                    "etc"
                } else {
                    "user"
                };
                let name = format!("infraternal-{role}.service");
                let program = fixture.program();
                fixture.write(
                    &format!("{directory}/{name}"),
                    &format!("[Service]\nExecStart={program} {role}\n"),
                );
                let activity = Observation::read(properties).activity(None, 101_000_000);
                let status = probe(&fixture.roots(), &IDS.map(str::to_owned), &|s, n| {
                    assert_eq!(s, scope);
                    assert_eq!(n, name);
                    activity
                });
                assert_eq!(
                    state(&status, role).0,
                    expected,
                    "{scope:?}/{role}: {properties}"
                );
                assert_eq!(
                    status.role,
                    if role == "server" {
                        Role::Server
                    } else {
                        Role::Host
                    }
                );
                let (_, message, next) = status.headline();
                if expected == "Restarting repeatedly" {
                    assert_eq!(status.confirmed_down().len(), 1);
                    assert!(message.contains("restarting repeatedly"));
                    assert!(next[0].starts_with("journalctl"));
                    assert_eq!(next[0].contains("--user"), scope == Scope::User);
                    let detail = state(&status, role).1;
                    assert!(detail.contains(if properties.contains("ExecMainCode=2") {
                        "last signal 11"
                    } else {
                        "last exit status 1"
                    }));
                    if role == "server" {
                        assert_eq!(state(&status, "agent").0, expected);
                    }
                }
            }
        }
    }
}

#[test]
fn consecutive_observations_detect_restart_count_and_pid_churn() {
    use super::Observation;
    let first = Observation::read(
        "ActiveState=active\nSubState=running\nNRestarts=1\nMainPID=41\nExecMainStartTimestampMonotonic=100000000\n",
    );
    for properties in [
        "ActiveState=active\nSubState=running\nNRestarts=2\nMainPID=41\nExecMainStartTimestampMonotonic=100000000\n",
        "ActiveState=active\nSubState=running\nNRestarts=1\nMainPID=42\nExecMainStartTimestampMonotonic=100000000\n",
        "ActiveState=activating\nSubState=auto-restart\nNRestarts=1\nMainPID=0\nExecMainStartTimestampMonotonic=100000000\n",
    ] {
        assert!(matches!(
            Observation::read(properties).activity(Some(&first), 101_000_000),
            Activity::Restarting { .. }
        ));
    }
    assert_eq!(first.activity(Some(&first), 101_000_000), Activity::Active);
    assert_eq!(
        Observation::read("ActiveState=activating\nSubState=start\n").activity(None, 101_000_000),
        Activity::Unknown
    );
}

/// Checks that a restarting role is never described as a stopped or failed one.
#[test]
fn a_restarting_role_does_not_describe_a_stopped_or_failed_role_as_restarting() {
    let fixture = Fixture::new();
    production_server(&fixture);
    fixture.write(
        "user/infraternal-agent.service",
        "[Service]\nExecStart=/usr/bin/infraternal agent run\n",
    );
    let restarting = Activity::Restarting { code: 1, status: 1 };
    for restarting_scope in [Scope::System, Scope::User] {
        for other in [Activity::Inactive, Activity::Failed] {
            let status = probe(&fixture.roots(), &IDS.map(str::to_owned), &|scope, _| {
                if scope == restarting_scope {
                    restarting
                } else {
                    other
                }
            });
            assert_eq!(
                status.headline().1,
                "Part of this host's setup is restarting repeatedly."
            );
            let (restarting_role, other_role) = if restarting_scope == Scope::System {
                ("server", "agent")
            } else {
                ("agent", "server")
            };
            assert_eq!(state(&status, restarting_role).0, "Restarting repeatedly");
            assert_eq!(state(&status, other_role).0, super::word(other));
            assert_eq!(status.confirmed_down().len(), 2);
        }
    }
    let both = probe(&fixture.roots(), &IDS.map(str::to_owned), &|_, _| {
        restarting
    });
    assert_eq!(
        both.headline().1,
        "The server and the infraternal agent are restarting repeatedly on this host."
    );
}

/// A restart's age is read only from monotonic start times that can be compared.
#[test]
fn restart_age_uses_only_comparable_monotonic_microseconds() {
    let observation = super::Observation::read(
        "ActiveState=active\nSubState=running\nNRestarts=3\nExecMainStartTimestampMonotonic=100000000\nExecMainStartTimestamp=@9999999999\n",
    );
    assert!(matches!(
        observation.activity(None, 110_000_000),
        Activity::Restarting { .. }
    ));
    assert_eq!(observation.activity(None, 110_000_001), Activity::Active);
    assert_eq!(observation.activity(None, 99_000_000), Activity::Unknown);
    assert_eq!(
        super::Observation::read("ActiveState=active\nNRestarts=3\n").activity(None, 110_000_000),
        Activity::Unknown
    );
}

/// A server unit whose program was moved away is reported with the path and the fix,
/// first among the next steps, in either scope and whatever the manager says (#1123). The
/// program's own path, once it is back, clears both.
#[test]
fn a_server_unit_whose_program_is_gone_says_so_with_the_fix() {
    for (directory, init) in [
        ("user", "<path to infraternal> server init --user"),
        ("etc", "sudo <path to infraternal> server init --system"),
    ] {
        for activity in [Activity::Active, Activity::Failed] {
            let fixture = Fixture::new();
            let program = fixture.root.join("home/infraternal");
            fixture.write(
                &format!("{directory}/infraternal-server.service"),
                &format!(
                    "[Service]\nExecStart=\"{}\" \"server\" \"--data\" \"/srv/data\"\n",
                    program.display()
                ),
            );
            let status = probe(&fixture.roots(), &IDS.map(str::to_owned), &|_, _| activity);
            let detail = state(&status, "server").1;
            assert!(
                detail.ends_with(&format!("; its program {} is missing", program.display())),
                "{detail}"
            );
            let (_, _, next) = status.headline();
            assert_eq!(
                next[0],
                format!(
                    "The server service starts {}, which is missing. Move the program back there, or run {init} again with the options you used, from the copy it should run.",
                    program.display()
                )
            );
            fixture.write("home/infraternal", "");
            let status = probe(&fixture.roots(), &IDS.map(str::to_owned), &|_, _| activity);
            assert!(!state(&status, "server").1.contains("missing"));
            assert!(
                !status
                    .headline()
                    .2
                    .iter()
                    .any(|step| step.contains("missing"))
            );
        }
    }
}

/// A missing program is reported only when the path is surely empty: a relative name, or a
/// path under a folder this account can't search, is not proof (#1123).
#[test]
fn only_a_surely_missing_program_is_reported() {
    assert!(super::program_is_gone(Path::new(
        "/nonexistent-l1123/infraternal"
    )));
    assert!(!super::program_is_gone(Path::new("infraternal")));
    assert!(!super::program_is_gone(Path::new("/")));
}

/// Checks that retained data gets an honest headline and a repair step.
#[test]
fn retained_data_has_an_honest_headline_and_repair_step() {
    for masked in [false, true] {
        for user in [false, true] {
            let fixture = Fixture::new();
            fixture.write("var-lib/infraternal.sqlite", "");
            if masked {
                std::os::unix::fs::symlink(
                    "/dev/null",
                    fixture.root.join(if user {
                        "user/infraternal-server.service"
                    } else {
                        "etc/infraternal-server.service"
                    }),
                )
                .unwrap();
            }
            let status = fixture.status(&[]);
            let (activity, headline, next) = status.headline();
            assert_eq!(activity, Activity::Inactive);
            assert_eq!(headline, "The server is not running on this host.");
            assert_eq!(state(&status, "server").0, "Stopped");
            if masked {
                assert_eq!(
                    next[0],
                    if user {
                        "systemctl --user unmask infraternal-server.service"
                    } else {
                        "systemctl unmask infraternal-server.service"
                    }
                );
            } else {
                assert!(next[0].contains("Restore the server service"));
            }
        }
    }
}

#[test]
fn stopped_and_failed_services_keep_distinct_headlines_and_diagnostics() {
    let fixture = Fixture::new();
    production_server(&fixture);
    for activity in [Activity::Inactive, Activity::Failed, Activity::Unknown] {
        let status = probe(&fixture.roots(), &IDS.map(str::to_owned), &|_, _| activity);
        let (_, headline, next) = status.headline();
        assert!(headline.contains(match activity {
            Activity::Inactive => "not running",
            Activity::Failed => "has failed",
            _ => "unknown",
        }));
        assert_eq!(next, ["systemctl status infraternal-server.service"]);
    }
}

/// The module's role/state table is checked for both standalone roles and all
/// 49 server/companion combinations, including absent and masked server files.
#[test]
fn configured_role_state_table_controls_headline_and_exit() {
    use Activity::{Active, Failed, Inactive, Restarting, Unknown};
    let activities = [
        Active,
        Restarting { code: 1, status: 7 },
        Failed,
        Inactive,
        Inactive,
        Inactive,
        Unknown,
    ];
    // R=running, L=all looping, F=all failed, D=all stopped,
    // P=part stopped, Q=part looping, U=unknown, X=down plus unknown.
    let matrix = [
        ['R', 'P', 'P', 'P', 'P', 'P', 'U'],
        ['P', 'L', 'Q', 'Q', 'Q', 'Q', 'X'],
        ['P', 'Q', 'F', 'P', 'P', 'P', 'X'],
        ['P', 'Q', 'P', 'D', 'D', 'D', 'X'],
        ['P', 'Q', 'P', 'D', 'D', 'D', 'X'],
        ['P', 'Q', 'P', 'D', 'D', 'D', 'X'],
        ['U', 'X', 'X', 'X', 'X', 'X', 'U'],
    ];
    for (server_index, server) in activities.iter().enumerate() {
        for (agent_index, agent) in activities.iter().enumerate() {
            let fixture = Fixture::new();
            fixture.write("var-lib/infraternal.sqlite", "");
            match server_index {
                3 => std::os::unix::fs::symlink(
                    "/dev/null",
                    fixture.root.join("etc/infraternal-server.service"),
                )
                .unwrap(),
                4 => {}
                _ => fixture.write(
                    "etc/infraternal-server.service",
                    "[Service]\nExecStart=/usr/bin/infraternal server\n",
                ),
            }
            // A standalone host has an installed unit even when the manager
            // reports missing/masked; without it no local host role is known.
            fixture.write(
                "user/infraternal-agent.service",
                "[Service]\nExecStart=/usr/bin/infraternal agent run\n",
            );
            if agent_index == 3 {
                fs::remove_file(fixture.root.join("user/infraternal-agent.service")).unwrap();
                std::os::unix::fs::symlink(
                    "/dev/null",
                    fixture.root.join("user/infraternal-agent.service"),
                )
                .unwrap();
            }
            let node = probe(&fixture.roots(), &IDS.map(str::to_owned), &|scope, _| {
                if scope == Scope::System {
                    *server
                } else if let Restarting { .. } = agent {
                    Restarting {
                        code: 2,
                        status: 11,
                    }
                } else {
                    *agent
                }
            });
            let label = matrix[server_index][agent_index];
            let expected = if agent_index == 3 {
                assert_eq!(node.role, Role::Server);
                match server_index {
                    0 => "The server is running on this host.",
                    1 => "The server is restarting repeatedly on this host.",
                    2 => "The server has failed on this host.",
                    6 => "The status of part of this host's setup is unknown.",
                    _ => "The server is not running on this host.",
                }
            } else {
                match label {
                    'R' => "The server and the infraternal agent are running on this host.",
                    'L' => {
                        "The server and the infraternal agent are restarting repeatedly on this host."
                    }
                    'F' => "The server and the infraternal agent have failed on this host.",
                    'D' => "The server and the infraternal agent are not running on this host.",
                    'Q' => "Part of this host's setup is restarting repeatedly.",
                    'U' => "The status of part of this host's setup is unknown.",
                    'X' => "Part of this host's setup is not running; another status is unknown.",
                    _ => "Part of this host's setup is not running.",
                }
            };
            assert_eq!(
                node.headline().1,
                expected,
                "server={server_index}, infraternal agent={agent_index}"
            );
            let exit = if node.confirmed_down_count() == 0 {
                0
            } else {
                5
            };
            let healthy = if agent_index == 3 {
                matches!(server_index, 0 | 6)
            } else {
                matches!(label, 'R' | 'U')
            };
            assert_eq!(exit, if healthy { 0 } else { 5 });
            if exit == 5 {
                assert_ne!(node.headline().0, Active);
            }
        }
    }
    for (kind, role) in [(Kind::Server, "server"), (Kind::Agent, "infraternal agent")] {
        for (index, activity) in activities.iter().enumerate() {
            let fixture = Fixture::new();
            fixture.write(
                "etc/infraternal.service",
                &format!(
                    "[Service]\nExecStart=/usr/bin/infraternal {}\n",
                    if kind == Kind::Server {
                        "server"
                    } else {
                        "agent run"
                    }
                ),
            );
            let node = probe(&fixture.roots(), &IDS.map(str::to_owned), &|_, _| *activity);
            let (phrase, exit) = match index {
                0 => ("is running", 0),
                1 => ("is restarting repeatedly", 5),
                2 => ("has failed", 5),
                6 => ("unknown", 0),
                _ => ("is not running", 5),
            };
            assert_eq!(
                node.headline().1,
                if index == 6 {
                    "The status of part of this host's setup is unknown.".to_owned()
                } else {
                    format!("The {role} {phrase} on this host.")
                }
            );
            assert_eq!(
                if node.confirmed_down_count() == 0 {
                    0
                } else {
                    5
                },
                exit
            );
        }
    }
}

/// `server init` re-runs read the unit they would overwrite: its effective
/// `--data` and `--web-root`, drop-ins included, in the matching scope only [#516].
#[test]
fn recorded_server_unit_reads_the_named_unit_in_its_own_scope() {
    let fixture = Fixture::new();
    fixture.write(
        "etc/infraternal-server.service",
        "[Service]\nExecStart=\"/usr/bin/infraternal\" \"server\" \"--data\" \"/srv/old\"\n",
    );
    fixture.write(
        "etc/infraternal-server.service.d/data.conf",
        "[Service]\nExecStart=\nExecStart=\"/usr/bin/infraternal\" \"server\" \"--data\" \"/srv/custom state\" \"--web-root\" \"/srv/web\"\n",
    );
    fixture.write(
        "user/infraternal-server.service",
        "[Service]\nExecStart=\"/home/u/infraternal\" \"server\" \"--data\" \"/home/u/data\"\n",
    );
    let roots = fixture.roots();
    assert_eq!(
        recorded_server_unit(&roots, Scope::System, "infraternal-server"),
        Some(RecordedServer {
            data: Some("/srv/custom state".into()),
            web_root: Some("/srv/web".into()),
            relative: Vec::new(),
        })
    );
    assert_eq!(
        recorded_server_unit(&roots, Scope::User, "infraternal-server"),
        Some(RecordedServer {
            data: Some("/home/u/data".into()),
            web_root: None,
            relative: Vec::new(),
        })
    );
    assert_eq!(recorded_server_unit(&roots, Scope::System, "other"), None);
}

/// A server that follows its updates starts the boot pointer's server image `infraternal`
/// (#211 S6) and is still read as an infraternal server, with its data folder. An
/// `infraternal-<arch>-musl` add-host payload never runs a server, so it does not count (J1134).
#[test]
fn recorded_server_unit_reads_a_unit_that_starts_the_boot_pointer() {
    let fixture = Fixture::new();
    fixture.write(
        "etc/infraternal-server.service",
        "[Service]\nExecStart=\"/var/lib/infraternal/updates/current/infraternal\" \"server\" \"--data\" \"/var/lib/infraternal\"\n",
    );
    fixture.write(
        "etc/arm.service",
        "[Service]\nExecStart=/srv/updates/current/infraternal-aarch64-musl server --data /srv\n",
    );
    fixture.write(
        "etc/other.service",
        "[Service]\nExecStart=/srv/updates/current/infraternal-x86_64-gnu server --data /srv\n",
    );
    let roots = fixture.roots();
    assert_eq!(
        recorded_server_unit(&roots, Scope::System, "infraternal-server")
            .and_then(|unit| unit.data),
        Some("/var/lib/infraternal".into())
    );
    assert_eq!(recorded_server_unit(&roots, Scope::System, "arm"), None);
    assert_eq!(recorded_server_unit(&roots, Scope::System, "other"), None);
}

/// Agents, foreign programs and relative recorded paths never count as a recorded server.
#[test]
fn recorded_server_unit_ignores_agents_foreign_programs_and_relative_paths() {
    let fixture = Fixture::new();
    fixture.write(
        "etc/a.service",
        "[Service]\nExecStart=/usr/bin/infraternal agent --data /srv/agent\n",
    );
    fixture.write(
        "etc/b.service",
        "[Service]\nExecStart=/usr/bin/other server --data /srv/b\n",
    );
    fixture.write(
        "etc/c.service",
        "[Service]\nExecStart=/usr/bin/infraternal server --data rel --web-root web\n",
    );
    let roots = fixture.roots();
    assert_eq!(recorded_server_unit(&roots, Scope::System, "a"), None);
    assert_eq!(recorded_server_unit(&roots, Scope::System, "b"), None);
    assert_eq!(
        recorded_server_unit(&roots, Scope::System, "c"),
        Some(RecordedServer {
            relative: vec![
                ("--data".to_owned(), "rel".into()),
                ("--web-root".to_owned(), "web".into())
            ],
            ..RecordedServer::default()
        })
    );
}

/// Write the private enrollment fields used by status without needing a server or a real key.
fn write_enrollment(fixture: &Fixture, directory: &str, identity: &str) {
    let file = format!("{directory}/identity.json");
    fixture.write(&file, identity);
    for (path, mode) in [(directory, 0o700), (&file, 0o600)] {
        fs::set_permissions(fixture.root.join(path), fs::Permissions::from_mode(mode)).unwrap();
    }
}

/// `joined_server` finds the user-scope infraternal agent's server, `enrolled_server` reads
/// one data folder for one scope, and an empty machine names no server (#794).
#[test]
fn joined_server_reads_the_installed_agents_enrollment() {
    let empty = Fixture::new();
    assert_eq!(super::joined_server(&empty.roots()), None);

    let fixture = Fixture::new();
    let data = fixture.root.join("enrollment");
    write_enrollment(
        &fixture,
        "enrollment",
        r#"{"server_name":"legacy.example","public_origin":"https://mesh.example:8443","key_der":"private-fixture"}"#,
    );
    fixture.write(
        "user/infraternal-agent.service",
        &format!(
            "[Service]\nExecStart=/home/u/.local/share/infraternal/bin/current agent run --data \"{}\"\n",
            data.display()
        ),
    );
    assert_eq!(
        super::joined_server(&fixture.roots()).as_deref(),
        Some("https://mesh.example:8443")
    );
    assert_eq!(
        super::enrolled_server(&data, Scope::User).as_deref(),
        Some("https://mesh.example:8443")
    );
    if !nix::unistd::Uid::effective().is_root() {
        // A system install's enrollment must be root's; this account's copy does not count.
        assert_eq!(super::enrolled_server(&data, Scope::System), None);
    }
}

/// Linux discovers the system unit from `up` and the per-user unit from remote installation.
#[test]
fn linux_installs_report_scope_enrollment_and_mesh() {
    for (scope, unit_dir, state_dir) in [
        (Scope::System, "etc", "system-run"),
        (Scope::User, "user", "user-run"),
    ] {
        let fixture = Fixture::new();
        let data = fixture.root.join("enrollment");
        write_enrollment(
            &fixture,
            "enrollment",
            r#"{"server_name":"legacy.example","public_origin":"https://mesh.example:8443","key_der":"private-fixture"}"#,
        );
        fixture.write(
            &format!("{unit_dir}/infraternal-agent.service"),
            &format!("[Service]\nExecStart=/var/lib/infraternal/bin/infraternal agent run --data \"{}\"\n", data.display()),
        );
        fixture.write(&format!("{state_dir}/mesh-public.json"), MESH);
        fixture.write("net/infraternal0/.keep", "");
        let mut roots = fixture.roots();
        roots.run_dir = Some(fixture.root.join("user-run"));
        roots.system_run_dir = Some(fixture.root.join("system-run"));
        let ids = ["agent".to_owned(), "mesh".to_owned()];
        let status = probe(&roots, &ids, &|observed, _| {
            assert_eq!(observed, scope);
            Activity::Active
        });
        assert_eq!(status.role, Role::Host);
        assert_eq!(state(&status, "agent").0, "Running");
        let detail = state(&status, "agent").1;
        assert!(detail.starts_with(&format!("{} service", scope.label())));
        if scope == Scope::User || nix::unistd::Uid::effective().is_root() {
            assert!(
                detail.ends_with("joined to https://mesh.example:8443"),
                "{detail}"
            );
        } else {
            assert!(
                detail.ends_with("enrollment details unavailable to this account"),
                "{detail}"
            );
        }
        assert_eq!(state(&status, "mesh"), ("Running", "peers: 2"));
    }
}

/// Both launchd modes take their enrollment and mesh directories from the installed job.
/// A reused utun name without the configured address does not establish a live mesh.
#[test]
fn macos_installs_report_scope_service_and_their_own_tunnel() {
    use super::macos;
    for (scope, directory, label, base) in [
        (
            Scope::System,
            "Library/LaunchDaemons",
            "kayg.infraternal.mesh",
            "Library/Application Support/infraternal",
        ),
        (
            Scope::User,
            "home/Library/LaunchAgents",
            "kayg.infraternal.agent",
            "home/Library/Application Support/infraternal",
        ),
    ] {
        let fixture = Fixture::new();
        let plist = format!("{directory}/{label}.plist");
        fixture.write(&plist, "<?xml version=\"1.0\"?><plist version=\"1.0\"/>");
        write_enrollment(
            &fixture,
            &format!("{base}/agent"),
            r#"{"server_name":"mesh.example","public_origin":"https://mesh.example","key_der":"private-fixture"}"#,
        );
        let state_directory = format!("{base}/state");
        fixture.write(&format!("{state_directory}/mesh-public.json"), r#"{"enabled":true,"config":{"addresses":{"ipv4":"192.0.2.3","ipv6":"2001:db8::3"},"peers":{"4":{}}},"interface":"utun7"}"#);
        let units = macos::units(
            &fixture.root.join("Library/LaunchDaemons"),
            Some(&fixture.root.join("home/Library/LaunchAgents")),
            |path| {
                assert_eq!(path, fixture.root.join(&plist));
                Some(vec![
                    fixture
                        .root
                        .join(base)
                        .join("bin/infraternal")
                        .display()
                        .to_string(),
                    "agent".to_owned(),
                    "run".to_owned(),
                    "--data".to_owned(),
                    fixture.root.join(base).join("agent").display().to_string(),
                    "--state".to_owned(),
                    fixture.root.join(&state_directory).display().to_string(),
                ])
            },
        );
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].scope, scope);
        assert_eq!(units[0].name, label);
        let ids = ["agent".to_owned(), "mesh".to_owned()];
        let observation = macos::observed(true, b"\tstate = running\n\tpid = 42\n", b"").unwrap();
        assert_eq!(
            observation,
            macos::LaunchdStatus {
                loaded: true,
                running: true,
                pid: Some(42)
            }
        );
        let activity = observation.activity();
        let status =
            |activity| super::assemble(&fixture.roots(), &ids, vec![(units[0].clone(), activity)]);
        fixture.write("net/utun7/192.0.2.55", "");
        assert_eq!(
            state(&status(activity), "mesh"),
            ("Stopped", "interface is down")
        );
        fixture.write("net/utun7/192.0.2.3", "");
        let running = status(activity);
        assert_eq!(running.role, Role::Host);
        assert_eq!(state(&running, "agent").0, "Running");
        let detail = state(&running, "agent").1;
        let mode = if scope == Scope::User { "user" } else { "root" };
        assert!(
            detail.starts_with(&format!("{mode} mode ({label})")),
            "{detail}"
        );
        if scope == Scope::User || nix::unistd::Uid::effective().is_root() {
            assert!(
                detail.ends_with("joined to https://mesh.example"),
                "{detail}"
            );
        }
        assert_eq!(state(&running, "mesh"), ("Running", "peers: 1"));
        let missing = macos::observed(false, b"", b"Could not find service").unwrap();
        assert_eq!(missing, macos::LaunchdStatus::default());
        let stopped = status(missing.activity());
        assert_eq!(stopped.confirmed_down_count(), 1);
        assert_eq!(state(&stopped, "mesh").0, "Stopped");
        // The next step starts the job again from its own plist, not `launchctl print` (#802).
        let loaded_plist = fixture.root.join(&plist);
        let start = if scope == Scope::User {
            format!(
                "launchctl bootstrap gui/{} {}",
                nix::unistd::Uid::effective(),
                loaded_plist.display()
            )
        } else {
            format!("sudo launchctl bootstrap system {}", loaded_plist.display())
        };
        assert_eq!(stopped.headline().2, [start]);
        assert!(macos::observed(false, b"", b"Could not find domain").is_err());
    }
}

/// A Mac joined with `--root` keeps its plist readable by root alone. Without
/// sudo, status still reports the running root-mode service (and says its details
/// need root) instead of "isn't set up" (#799).
#[test]
fn an_unreadable_root_mode_plist_still_reports_the_service() {
    use super::macos;
    if nix::unistd::Uid::effective().is_root() {
        // Root reads a 0600 file anyway; the case only exists for other accounts.
        return;
    }
    let fixture = Fixture::new();
    let plist = "Library/LaunchDaemons/kayg.infraternal.mesh.plist";
    fixture.write(plist, "<?xml version=\"1.0\"?><plist version=\"1.0\"/>");
    fs::set_permissions(fixture.root.join(plist), fs::Permissions::from_mode(0o000)).unwrap();
    let units = macos::units(
        &fixture.root.join("Library/LaunchDaemons"),
        Some(&fixture.root.join("home/Library/LaunchAgents")),
        |_| panic!("an unreadable plist is never parsed"),
    );
    assert_eq!(units.len(), 1);
    assert_eq!(units[0].scope, Scope::System);
    assert_eq!(units[0].name, "kayg.infraternal.mesh");
    let ids = ["agent".to_owned(), "mesh".to_owned()];
    let running = super::assemble(
        &fixture.roots(),
        &ids,
        vec![(units[0].clone(), Activity::Active)],
    );
    assert_eq!(running.role, Role::Host);
    let (state_word, detail) = state(&running, "agent");
    assert_eq!(state_word, "Running");
    assert_eq!(
        detail,
        "root mode (kayg.infraternal.mesh), details unavailable to this account"
    );
    assert_eq!(
        state(&running, "mesh"),
        ("Unknown", "mesh details unavailable to this account")
    );
    fs::set_permissions(fixture.root.join(plist), fs::Permissions::from_mode(0o600)).unwrap();
}

/// An enrollment containing URL credentials or a link to another identity supplies no server.
#[test]
fn enrollment_rejects_credentials_and_symlinks() {
    let fixture = Fixture::new();
    write_enrollment(
        &fixture,
        "agent",
        r#"{"server_name":"mesh.example","public_origin":"https://user:private@mesh.example"}"#,
    );
    let data = fixture.root.join("agent");
    assert_eq!(super::enrollment::server(&data, Scope::User).unwrap(), None);
    fs::rename(data.join("identity.json"), data.join("old-identity.json")).unwrap();
    std::os::unix::fs::symlink("old-identity.json", data.join("identity.json")).unwrap();
    assert!(super::enrollment::server(&data, Scope::User).is_err());
}

/// An enrollment without a public origin supplies no server: its server name
/// is never read as `https://<server name>` (#1137).
#[test]
fn enrollment_without_a_public_origin_supplies_no_server() {
    let fixture = Fixture::new();
    write_enrollment(
        &fixture,
        "agent",
        r#"{"server_name":"mesh.example","key_der":"private-fixture"}"#,
    );
    let data = fixture.root.join("agent");
    assert_eq!(super::enrollment::server(&data, Scope::User).unwrap(), None);
    let fixture = Fixture::new();
    write_enrollment(
        &fixture,
        "agent",
        r#"{"server_name":"mesh.example","public_origin":"https://Mesh.Example:443","key_der":"private-fixture"}"#,
    );
    let data = fixture.root.join("agent");
    assert_eq!(
        super::enrollment::server(&data, Scope::User).unwrap(),
        Some("https://mesh.example".to_owned())
    );
}

/// A copy-pasted start command keeps a path with spaces or quotes as one shell word (#802).
#[test]
fn launchd_start_step_quotes_unsafe_paths() {
    use super::macos;
    use std::path::Path;
    assert_eq!(
        macos::shell_word(Path::new(
            "/Users/a/Library/LaunchAgents/kayg.infraternal.agent.plist"
        )),
        "/Users/a/Library/LaunchAgents/kayg.infraternal.agent.plist"
    );
    assert_eq!(
        macos::shell_word(Path::new("/Users/O'Neil/My Agents/x.plist")),
        r"'/Users/O'\''Neil/My Agents/x.plist'"
    );
}

/// `mesh up`/`mesh down` print the job detection found: its own label (current or older) and
/// its plist under the registered home, quoted for an apostrophe in the account folder (#802).
#[test]
fn user_job_steps_name_the_detected_label_and_quoted_plist() {
    let fixture = Fixture::new();
    let agents = fixture.root.join("O'Neil/Library/LaunchAgents");
    fs::create_dir_all(&agents).unwrap();
    let system = fixture.root.join("LaunchDaemons");
    fs::create_dir_all(&system).unwrap();
    let plist = agents.join("org.infraternal.agent.plist");
    fs::write(&plist, "").unwrap();
    let units = super::macos::units(&system, Some(&agents), |_| {
        Some(vec!["/usr/local/bin/infraternal".into(), "agent".into()])
    });
    let job = super::macos::MacosUserJob::from_unit(
        &units[0],
        Ok(super::macos::LaunchdStatus::default()),
    )
    .unwrap();
    let uid = nix::unistd::Uid::effective();
    assert_eq!(job.label, "org.infraternal.agent");
    assert_eq!(job.status, Ok(super::macos::LaunchdStatus::default()));
    assert_eq!(job.plist, plist);
    assert_eq!(
        job.start_step(),
        format!(
            "launchctl bootstrap gui/{uid} {}",
            super::macos::shell_word(&plist)
        )
    );
    assert!(
        job.start_step().contains(r"O'\''Neil"),
        "{}",
        job.start_step()
    );
    assert_eq!(
        job.stop_step(),
        format!("launchctl bootout gui/{uid}/org.infraternal.agent")
    );
}
