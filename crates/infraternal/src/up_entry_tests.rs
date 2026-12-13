//! Drives `up` and its root helper over a private machine (#713, #714): each refusal must
//! happen at the entry point, before the server is contacted.

use super::{Failure, INSTALL_CHECK_REQUEST, Machine, TEST_MACHINE, TEST_SERVER_CHECK};
use infraternal_plugin_remote::enrollment::JoinRefusalReason;
use std::{
    fs, io,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// A machine under its own folder, substituted for this thread until dropped.
struct Substitute(
    /// The folder that stands in for the filesystem root.
    PathBuf,
);

impl Substitute {
    /// A machine with `sudo` and `systemctl`, but no `nft` and no earlier install.
    /// Its `sudo` records its arguments and answers as a helper that refuses the machine.
    fn new(is_root: bool) -> Self {
        let root = std::env::temp_dir().join(format!("up-{}", uuid::Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let tools = root.join("tools");
        fs::DirBuilder::new().mode(0o700).create(&tools).unwrap();
        let sudo = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\ncat >/dev/null\nprintf 'UP_PREFLIGHT_REFUSED\\nUP_RESULT=3\\n'\nexit 3\n",
            root.join("sudo-ran").display()
        );
        crate::test_executable::write(&tools.join("sudo"), &sudo, 0o700);
        crate::test_executable::write(&tools.join("systemctl"), "#!/bin/sh\n", 0o700);
        // The root helper for `--start-over` and `--set-aside-foreign` runs: this test binary
        // again, as `link_helper_child`, on the same root. Its frames go to `up` on fd 3; the
        // test harness's own lines go to stderr.
        let helper = format!(
            "#!/bin/sh\necho \"$@\" >> '{ran}'\nexec 3>&1 1>&2\nUP_TEST_HELPER_ROOT='{root}' UP_TEST_HELPER_SERVER=\"$4\" exec '{test}' --exact up::entry_tests::link_helper_child --ignored --nocapture --test-threads=1\n",
            ran = root.join("sudo-ran").display(),
            root = root.display(),
            test = std::env::current_exe().unwrap().display(),
        );
        crate::test_executable::write(&tools.join("helper-sudo"), &helper, 0o700);
        // The program `up` asks sudo to run, in a folder only this user can change.
        crate::test_executable::write(&tools.join("infraternal"), "#!/bin/sh\n", 0o700);
        super::TEST_EXECUTABLE.set(Some(tools.join("infraternal")));
        TEST_MACHINE.set(Some(machine_at(&root, is_root)));
        Self(root)
    }

    /// The substitute service manager shows the infraternal agent service stopped, the proof
    /// a set aside needs (Astra #901 r13).
    fn service_stopped(&self) {
        super::install::service_manager_stub(
            &self.0.join("tools/systemctl"),
            "ActiveState=inactive\nMainPID=0\n",
        );
    }

    /// The substitute service manager shows the infraternal agent service running.
    fn service_running(&self) {
        super::install::service_manager_stub(
            &self.0.join("tools/systemctl"),
            "ActiveState=active\nMainPID=4242\n",
        );
    }

    /// Everything `sudo` was asked to run.
    fn sudo_runs(&self) -> String {
        fs::read_to_string(self.0.join("sudo-ran")).unwrap_or_default()
    }
}

impl Drop for Substitute {
    fn drop(&mut self) {
        TEST_MACHINE.set(None);
        TEST_SERVER_CHECK.set(None);
        super::TEST_EXECUTABLE.set(None);
        super::link_flow::TEST_TERMINAL.set(None);
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The substitute machine under `root`, with its tools in `root/tools`.
fn machine_at(root: &Path, is_root: bool) -> Machine {
    let tools = root.join("tools");
    Machine {
        is_root,
        owner: nix::unistd::geteuid().as_raw(),
        at_terminal: |_| true,
        sudo: vec![tools.join("sudo")],
        root: root.to_owned(),
        systemctl: vec![tools.join("systemctl")],
        #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
        nft: vec![tools.join("nft")],
        #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
        nix_store: root.join("nix/store"),
    }
}

/// The root helper `tools/helper-sudo` starts for a `--start-over` or `--set-aside-foreign`
/// run: the real helper (`run_helper`) on the substitute machine the run names, which stops
/// as `Unreachable` past its recovery, set aside and preflight. It writes its frames to fd 3,
/// `up`'s pipe. Run alone it does nothing.
#[test]
#[ignore = "the root helper of the helper-flow tests; their sudo starts it with its environment"]
fn link_helper_child() {
    let (Some(root), Ok(server)) = (
        std::env::var_os("UP_TEST_HELPER_ROOT"),
        std::env::var("UP_TEST_HELPER_SERVER"),
    ) else {
        return;
    };
    TEST_MACHINE.set(Some(machine_at(Path::new(&root), true)));
    super::link_flow::TEST_STOP_BEFORE_OFFER.set(true);
    let pipe = fs::OpenOptions::new()
        .write(true)
        .open("/proc/self/fd/3")
        .unwrap();
    io::Write::flush(&mut io::stdout()).unwrap();
    nix::unistd::dup2_stdout(&pipe).unwrap();
    let _ = super::run_helper(&server, false);
    io::Write::flush(&mut io::stdout()).unwrap();
    nix::unistd::dup2_stdout(io::stderr()).unwrap();
}

/// Run `up` against a local listener and fail if anything connected to it.
fn up_without_contact() -> Result<(), Failure> {
    let (listener, server) = quiet_server();
    up_without_contact_at(&listener, &server)
}

/// A local listener that nothing should connect to, and its origin.
fn quiet_server() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = format!("https://{}", listener.local_addr().unwrap());
    (listener, server)
}

/// Run `up` for `server`, served by `listener`, and fail if anything connected to it.
fn up_without_contact_at(listener: &TcpListener, server: &str) -> Result<(), Failure> {
    up_with_flags(listener, server, super::LinkFlags::default())
}

/// [`up_without_contact_at`] with the person's link options. With `--start-over` or
/// `--set-aside-foreign` the work happens in the root helper (Astra #901 r15 P1-3): the
/// server check passes, the terminal is a stand-in, and sudo starts the real helper
/// ([`link_helper_child`]), which stops as `Unreachable` once it is past its preflight.
fn up_with_flags(
    listener: &TcpListener,
    server: &str,
    flags: super::LinkFlags,
) -> Result<(), Failure> {
    let through_helper = flags.start_over || flags.set_aside_foreign;
    let plain_sudo = TEST_MACHINE.with_borrow_mut(|machine| {
        let machine = machine.as_mut().unwrap();
        let plain = machine.sudo.clone();
        if through_helper {
            machine.sudo = vec![machine.root.join("tools/helper-sudo")];
        }
        plain
    });
    let server_check = TEST_SERVER_CHECK.get();
    if through_helper {
        TEST_SERVER_CHECK.set(Some(Ok(())));
        super::link_flow::TEST_TERMINAL.set(Some(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/null")
                .unwrap(),
        ));
    }
    let server = server.to_owned();
    let result = super::termination::scope(|cancelled| async move {
        Box::pin(super::run(&server, &[], flags, false, &cancelled))
            .await
            .map(|_| ())
    })
    .unwrap();
    TEST_MACHINE.with_borrow_mut(|machine| machine.as_mut().unwrap().sudo = plain_sudo);
    if through_helper {
        TEST_SERVER_CHECK.set(server_check);
        super::link_flow::TEST_TERMINAL.set(None);
    }
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "up contacted the server before it refused: {result:?}"
    );
    result
}

/// The private input of a root helper for a fresh join. The invitation is not valid, so
/// only a refusal that comes before it can name anything else.
fn handoff() -> Vec<u8> {
    let mut input = b"UPJ2".to_vec();
    for field in [&b"{}"[..], b"k"] {
        input.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        input.extend_from_slice(field);
    }
    input.extend_from_slice(&[0; 32]);
    input.extend_from_slice(&2_u32.to_be_bytes());
    input.extend_from_slice(b"[]");
    input
}

/// Run the root helper with `input` as its private input.
fn helper(input: &[u8]) -> Result<(), Failure> {
    let framed = [super::image_frame().unwrap().as_slice(), input].concat();
    super::run_helper_inner("https://mesh.example.org", &mut io::Cursor::new(framed))
}

/// Make `path` and any missing folder above it, 0755, whatever the umask lets others write,
/// as a set aside checks every folder from the root down (Astra #901 r14 P1-2).
fn folders(path: &Path) {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
        .unwrap();
}

/// Give the machine at `root` an agent directory that no journal owns.
fn installed(root: &Path) {
    let base = root.join("var/lib/infraternal");
    folders(&base.join("agent"));
    fs::set_permissions(&base, fs::Permissions::from_mode(0o711)).unwrap();
    fs::set_permissions(base.join("agent"), fs::Permissions::from_mode(0o700)).unwrap();
}

/// #713: a machine without `nft` is refused before `sudo` or the server.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
#[test]
fn up_names_a_missing_nft_before_it_contacts_the_server() {
    let machine = Substitute::new(false);
    assert!(matches!(up_without_contact(), Err(Failure::MissingNft(_))));
    assert_eq!(machine.sudo_runs(), "");
}

/// #713: the root helper checks `nft` again, before it enrolls the machine.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
#[test]
fn the_root_helper_names_a_missing_nft_before_it_enrolls() {
    let _machine = Substitute::new(true);
    assert!(matches!(helper(&handoff()), Err(Failure::MissingNft(_))));
}

/// #714: with an install on record, `up` lets the root helper refuse before anything asks
/// for an approval. The server's health check (#802) stands in as healthy here; the
/// listener proves no approval was requested.
#[test]
fn up_lets_root_refuse_a_recorded_install_before_it_contacts_the_server() {
    let machine = Substitute::new(false);
    TEST_SERVER_CHECK.set(Some(Ok(())));
    // The records come with their own `nft`-less tree, so give this machine one.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    super::install::cut_off_before_commit(&machine.0);
    assert_eq!(up_without_contact(), Err(Failure::InstallConflict));
    let runs = machine.sudo_runs();
    assert!(runs.contains("__up-system"), "{runs}");
    assert_eq!(runs.lines().count(), 1, "{runs}");
}

/// #802: with an install on record but no server answering, `up` stops at the server check
/// and never asks for administrator access.
#[test]
fn up_asks_for_no_administrator_access_when_the_server_does_not_answer() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    super::install::cut_off_before_commit(&machine.0);
    // A port that was just freed refuses the connection at once.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let result = super::termination::scope(|cancelled| async move {
        Box::pin(super::run(
            &format!("https://127.0.0.1:{port}"),
            &[],
            super::LinkFlags::default(),
            false,
            &cancelled,
        ))
        .await
        .map(|_| ())
    })
    .unwrap();
    assert_eq!(result, Err(Failure::Unreachable));
    assert_eq!(machine.sudo_runs(), "");
}

/// #714: the root helper answers the check request from the machine alone.
#[test]
fn the_root_helper_refuses_the_check_request_on_an_installed_machine() {
    let machine = Substitute::new(true);
    installed(&machine.0);
    assert_eq!(helper(INSTALL_CHECK_REQUEST), Err(Failure::InstallConflict));
}

/// Give the machine at `root` a join settle's marker in a private pending join folder, and
/// an identity in an agent folder that no journal owns: a marked root as a crash after the
/// move leaves it once the install records are gone (Astra #901 r10 P1-1, case a).
fn marked(root: &Path) -> PathBuf {
    installed(root);
    let agent = root.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let join = root.join("var/lib/infraternal/join");
    fs::DirBuilder::new().mode(0o700).create(&join).unwrap();
    crate::up_link_helper::write_marker(&join, &[7; 32]);
    join
}

/// Astra #901 r10 P1-1: an ordinary `up` (as `server init` runs it) on a marked root is
/// recovered before its preflight, so it hears what to do about the agent folder instead of
/// being refused because the folder exists. As root this runs in process. The folder holds
/// keys this join did not make, so it is named and never changed (r12 P2-5).
#[test]
fn a_marked_root_is_recovered_before_the_preflight() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = marked(&machine.0);
    assert_eq!(
        up_without_contact(),
        Err(Failure::Link(
            crate::up_link::LinkRefusal::ForeignAgentFolder
        ))
    );
    assert!(
        join.join("settling").exists(),
        "the marker went before --start-over"
    );
    assert!(
        machine
            .0
            .join("var/lib/infraternal/agent/node-identity")
            .exists()
    );
    assert_eq!(machine.sudo_runs(), "");
}

/// Astra #901 r10 P1-1: as an ordinary account, `up` cannot look inside root's pending join,
/// so a pending join folder sends it to the root helper's settle check before anything else,
/// and the helper's answer is final.
#[test]
fn an_ordinary_account_asks_root_to_recover_before_the_preflight() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    marked(&machine.0);
    // The substitute `sudo` refuses, as a helper that finds an install would.
    assert_eq!(up_without_contact(), Err(Failure::InstallConflict));
    let runs = machine.sudo_runs();
    assert!(runs.contains("__up-system"), "{runs}");
    assert_eq!(runs.lines().count(), 1, "{runs}");
}

/// The root helper's settle check: without `--start-over` a join that must start over is a
/// typed refusal, with it the check passes and leaves the retiring to the join itself. An
/// agent folder this join did not make is refused with either (r12 P2-5), and set aside only
/// by `--set-aside-foreign`'s request, once the service is shown stopped (r13).
#[test]
fn the_root_helper_answers_the_settle_check() {
    let machine = Substitute::new(true);
    let join = marked(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    for request in [b"UPSETTL\0", b"UPSETTL\x01"] {
        assert_eq!(
            helper(request),
            Err(Failure::Link(
                crate::up_link::LinkRefusal::ForeignAgentFolder
            ))
        );
    }
    assert!(join.join("settling").exists());
    machine.service_running();
    assert_eq!(
        helper(b"UPSETTL\x02"),
        Err(Failure::Link(crate::up_link::LinkRefusal::AgentRunning))
    );
    assert!(agent.join("node-identity").exists());
    machine.service_stopped();
    assert_eq!(helper(b"UPSETTL\x02"), Ok(()));
    assert!(!agent.exists());
    assert!(join.join("retired-1/agent/node-identity").exists());
    assert_eq!(
        helper(b"UPSETTL\0"),
        Err(Failure::Link(crate::up_link::LinkRefusal::StartOver))
    );
    assert_eq!(helper(b"UPSETTL\x01"), Ok(()));
    assert!(join.join("settling").exists());
    // Anything else after the request name is no settle check.
    assert_ne!(
        helper(b"UPSETTL\x03"),
        Err(Failure::Link(crate::up_link::LinkRefusal::StartOver))
    );
}

/// Astra #901 r10 P2-3: a marker is reconciled only under the install journal's exclusive
/// lock. While another run holds it (an install that is writing its own marker), recovery
/// fails and changes nothing; and a probe that fails for another reason than "not found"
/// takes the same locked way, never the unlocked one.
#[test]
fn a_marker_is_reconciled_only_under_the_journal_lock() {
    let machine = Substitute::new(true);
    let join = marked(&machine.0);
    let substitute = Machine::this();
    let owner = nix::unistd::geteuid().as_raw();
    let held =
        super::install::hold_for_recovery(&machine.0, owner, &machine.0.join("tools/systemctl"))
            .unwrap();
    let lock = crate::up_link_helper::lock_join(&machine.0).unwrap();
    assert_eq!(
        super::link_flow::recover_settle(&substitute, true, false, &lock),
        Err(Failure::LocalState)
    );
    assert!(join.join("settling").exists());
    assert!(
        machine
            .0
            .join("var/lib/infraternal/agent/node-identity")
            .exists()
    );
    // A pending join that cannot be looked into is not "no marker".
    fs::remove_dir_all(&join).unwrap();
    fs::write(&join, b"not a folder").unwrap();
    assert!(super::link_flow::settle_marker_seen(&machine.0));
    assert_eq!(
        super::link_flow::recover_settle(&substitute, true, false, &lock),
        Err(Failure::LocalState)
    );
    drop(held);
    // With the lock free, the failed probe still goes the locked way and fails on the
    // pending join it cannot read, never "nothing to recover".
    assert_eq!(
        super::link_flow::recover_settle(&substitute, true, false, &lock),
        Err(Failure::LocalState)
    );
}

/// Give the machine at `root` what a crash leaves when this join's own identity was moved into
/// the agent's folder and the install's records are gone: the marker holds the settle digest
/// of exactly that identity.
fn orphaned(root: &Path) -> PathBuf {
    installed(root);
    let join = root.join("var/lib/infraternal/join");
    let holder = crate::up_link_helper::fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    crate::up_link_helper::write_marker(
        &join,
        &crate::up_link_helper::settle_digest(holder.offer()),
    );
    fs::rename(
        join.join("node-identity"),
        root.join("var/lib/infraternal/agent/node-identity"),
    )
    .unwrap();
    join
}

/// Start-over options.
fn starting_over() -> super::LinkFlags {
    super::LinkFlags {
        start_over: true,
        ..super::LinkFlags::default()
    }
}

/// `--set-aside-foreign` options.
fn setting_aside() -> super::LinkFlags {
    super::LinkFlags {
        set_aside_foreign: true,
        ..super::LinkFlags::default()
    }
}

/// The folder at `path` is a real folder of this user's with mode 0700.
fn root_only(path: &Path) -> bool {
    let metadata = fs::symlink_metadata(path).unwrap();
    metadata.is_dir()
        && metadata.uid() == nix::unistd::geteuid().as_raw()
        && metadata.mode() & 0o7777 == 0o700
}

/// The agent unit exactly as `up` writes it: only those bytes (or an older `up`'s) make a
/// unit `up`'s own (Astra #901 r15 P1-1).
fn own_unit() -> String {
    super::systemd_unit()
}

/// The infraternal agent's install files `up` did not record: a unit, its enablement link
/// and the command link, as another install would leave them.
fn unrecorded_service_files(root: &Path) -> [PathBuf; 3] {
    let units = root.join("etc/systemd/system");
    let wants = units.join("multi-user.target.wants");
    folders(&wants);
    let bin = root.join("usr/local/bin");
    folders(&bin);
    let unit = units.join("infraternal-agent.service");
    fs::write(&unit, own_unit()).unwrap();
    fs::set_permissions(&unit, fs::Permissions::from_mode(0o644)).unwrap();
    let enabled = wants.join("infraternal-agent.service");
    std::os::unix::fs::symlink("/etc/systemd/system/infraternal-agent.service", &enabled).unwrap();
    let command = bin.join("infraternal");
    std::os::unix::fs::symlink(super::SERVICE_BINARY, &command).unwrap();
    [unit, enabled, command]
}

/// Astra #901 r12 P2-5 and r13 P1, this join's own identity in an agent folder with no install
/// records, through each command `up` names. Without `--start-over` it is the start-over
/// refusal; with it while the service runs, the service refusal; once it is shown stopped,
/// the whole agent folder is set aside into a root-only `retired-1` (kept, never deleted)
/// and `up` goes past the preflight to the server check.
#[test]
fn an_orphaned_agent_folder_is_retired_by_start_over() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = orphaned(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    let (listener, server) = quiet_server();
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Link(crate::up_link::LinkRefusal::StartOver))
    );
    assert!(agent.join("node-identity").exists());
    assert!(join.join("settling").exists());
    machine.service_running();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Link(crate::up_link::LinkRefusal::AgentRunning))
    );
    assert!(agent.join("node-identity").exists());
    assert!(!join.join("retired-1").exists());
    machine.service_stopped();
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
    assert!(!agent.exists());
    assert!(join.join("retired-1/agent/node-identity").exists());
    assert!(root_only(&join.join("retired-1")));
    assert!(root_only(&join.join("retired-1/agent")));
    // Removing the pending join keeps the retired folder.
    crate::up_link_helper::start_over(&join).unwrap();
    assert!(join.join("retired-1/agent/node-identity").exists());
    assert!(!join.join("settling").exists());
}

/// Astra #901 r13 P1: `--start-over` never moves an agent folder that sits beside install
/// files `up` did not record, and it names the one command that does; that command sets the
/// files aside with the folder, so the old service no longer starts, and `up` goes on.
#[test]
fn unrecorded_service_files_are_set_aside_only_by_set_aside_foreign() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = orphaned(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    let files = unrecorded_service_files(&machine.0);
    machine.service_stopped();
    let (listener, server) = quiet_server();
    let refused = Failure::Link(crate::up_link::LinkRefusal::AgentInstalled);
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(refused)
    );
    assert!(agent.join("node-identity").exists());
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_ok()));
    assert!(!join.join("retired-1").exists());
    let next = super::named_next(refused, &server).unwrap();
    assert!(
        next.contains(&format!("sudo infraternal up {server} --set-aside-foreign")),
        "{next}"
    );
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable)
    );
    assert!(!agent.exists());
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_err()));
    let retired = join.join("retired-1");
    assert!(root_only(&retired));
    assert!(retired.join("agent/node-identity").exists());
    assert_eq!(
        fs::read(retired.join("unit")).unwrap(),
        own_unit().as_bytes(),
        "the unit was kept"
    );
    assert_eq!(
        fs::read_link(retired.join("wants")).unwrap(),
        Path::new("/etc/systemd/system/infraternal-agent.service")
    );
    assert_eq!(
        fs::read_link(retired.join("command")).unwrap(),
        Path::new(super::SERVICE_BINARY)
    );
}

/// Astra #901 r12 P2-5 and r13 P2, an identity this join did not make, through the exact
/// commands `up` prints: `--start-over` is refused, moves nothing, and names
/// `--set-aside-foreign`; that command, while the service runs, is refused and names how to
/// stop it; once it is shown stopped, the folder is set aside whole into a root-only
/// `retired-1` and `up` goes past the preflight.
#[test]
fn a_foreign_agent_folder_is_set_aside_only_by_its_own_command() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = marked(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    let (listener, server) = quiet_server();
    let foreign = Failure::Link(crate::up_link::LinkRefusal::ForeignAgentFolder);
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(foreign)
    );
    assert!(agent.join("node-identity").exists());
    assert_eq!(
        fs::read_dir(&join).unwrap().count(),
        1,
        "something was retired"
    );
    let next = super::named_next(foreign, &server).unwrap();
    assert_eq!(
        next,
        format!(
            "Its keys and any Secrets stay in a folder up sets aside, never deleted. Run sudo infraternal up {server} --set-aside-foreign."
        )
    );
    machine.service_running();
    let running = Failure::Link(crate::up_link::LinkRefusal::AgentRunning);
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(running)
    );
    assert_eq!(
        running.text().1,
        "Stop it with sudo systemctl stop infraternal-agent.service, then run this again."
    );
    assert!(agent.join("node-identity").exists());
    assert!(!join.join("retired-1").exists());
    machine.service_stopped();
    // A folder others may read but not change is accepted, and is made root-only once moved.
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o750)).unwrap();
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable)
    );
    assert!(!agent.exists());
    assert!(root_only(&join.join("retired-1")));
    assert!(root_only(&join.join("retired-1/agent")));
    assert!(join.join("retired-1/agent/node-identity").exists());
}

/// JU5 on r10: what another install left with no settle marker and no install journal, the
/// state `server init` calls foreign, through the commands `up` prints. A plain `up` is the
/// preflight's refusal, whose text names `--set-aside-foreign`; that command (once the
/// service is shown stopped) sets the folder and its service files aside into a root-only
/// `retired-1`, and the join goes on as a fresh one, past the preflight.
#[test]
fn an_unmarked_foreign_install_is_set_aside_by_its_command() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let files = unrecorded_service_files(&machine.0);
    let join = machine.0.join("var/lib/infraternal/join");
    let (listener, server) = quiet_server();
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::InstallConflict)
    );
    assert!(
        super::install::UNRECORDED_INSTALL
            .contains("sudo infraternal up <address> --set-aside-foreign")
    );
    assert!(agent.join("node-identity").exists());
    machine.service_running();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Link(crate::up_link::LinkRefusal::AgentRunning))
    );
    assert!(agent.join("node-identity").exists());
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_ok()));
    machine.service_stopped();
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
    assert!(!agent.exists());
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_err()));
    assert!(root_only(&join.join("retired-1")));
    assert!(root_only(&join.join("retired-1/agent")));
    assert!(join.join("retired-1/agent/node-identity").exists());
    assert!(fs::symlink_metadata(join.join("retired-1/unit")).is_ok());
}

/// JU5 on r10: with no marker, no journal and only a service file left (no agent folder),
/// `--set-aside-foreign` sets the file aside; with nothing left at all it changes nothing
/// and the join goes on.
#[test]
fn set_aside_foreign_with_only_service_files_or_nothing() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let base = machine.0.join("var/lib/infraternal");
    folders(&base);
    fs::set_permissions(&base, fs::Permissions::from_mode(0o711)).unwrap();
    let join = base.join("join");
    machine.service_stopped();
    let (listener, server) = quiet_server();
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable)
    );
    assert!(!join.join("retired-1").exists(), "nothing to set aside");
    let files = unrecorded_service_files(&machine.0);
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable)
    );
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_err()));
    assert!(root_only(&join.join("retired-1")));
    assert!(!join.join("retired-1/agent").exists());
    assert_eq!(
        fs::read(join.join("retired-1/unit")).unwrap(),
        own_unit().as_bytes()
    );
}

/// Astra #901 r13 P1: a set aside checks the agent folder itself first. One that others may
/// change, or a link in its place, is refused, and nothing moves.
#[test]
fn a_set_aside_refuses_an_agent_folder_it_cannot_vouch_for() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = marked(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    machine.service_stopped();
    let (listener, server) = quiet_server();
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::LocalState)
    );
    assert!(agent.join("node-identity").exists());
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).unwrap();
    let elsewhere = machine.0.join("elsewhere");
    fs::rename(&agent, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &agent).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::LocalState)
    );
    assert!(elsewhere.join("node-identity").exists());
    assert!(
        fs::symlink_metadata(&agent)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        fs::read_dir(&join)
            .unwrap()
            .all(|entry| !entry.unwrap().path().join("agent").exists()),
        "nothing was moved into a retired folder"
    );
}

/// Astra #901 r14 P1-1 and r15 P2-6: a unit at the agent's name that `up` did not write is
/// never moved, and the step `up` prints for it works as printed: once that service is
/// disabled (its enablement link goes) and its file is moved to a folder the person keeps,
/// the same command sets the rest aside and goes on. The file itself is kept, never deleted.
#[test]
fn a_unit_up_did_not_write_is_never_moved_and_its_way_out_works() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let files = unrecorded_service_files(&machine.0);
    fs::write(&files[0], "[Service]\nExecStart=/opt/other/agent\n").unwrap();
    machine.service_stopped();
    let (listener, server) = quiet_server();
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::InstallConflict)
    );
    let unknown = Failure::Link(crate::up_link::LinkRefusal::UnknownAgentUnit);
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(unknown)
    );
    assert_eq!(
        unknown.text().1,
        "Keep that file. If its service is no longer needed, run sudo systemctl disable --now infraternal-agent.service and move the file to a folder you keep, then run this again."
    );
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_ok()));
    assert!(agent.join("node-identity").exists());
    let join = machine.0.join("var/lib/infraternal/join");
    assert!(!join.join("retired-1").exists());
    // Exactly what the step says: disabling removes the enablement link, then the file moves
    // to a folder the person keeps.
    fs::remove_file(&files[1]).unwrap();
    let kept = machine.0.join("kept");
    fs::create_dir(&kept).unwrap();
    fs::rename(&files[0], kept.join("infraternal-agent.service")).unwrap();
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
    assert!(!agent.exists());
    assert!(join.join("retired-1/agent/node-identity").exists());
    assert_eq!(
        fs::read_link(join.join("retired-1/command")).unwrap(),
        Path::new(super::SERVICE_BINARY)
    );
    assert!(!join.join("retired-1/unit").exists());
    assert_eq!(
        fs::read_to_string(kept.join("infraternal-agent.service")).unwrap(),
        "[Service]\nExecStart=/opt/other/agent\n"
    );
}

/// Astra #901 r15 P1-2, forward only: the service starts after the set aside moved its unit
/// away. Nothing goes back: the unit and its link stay set aside, so the service won't start
/// at boot, and the refusal says it keeps running until stopped. The test runs exactly the
/// stop the refusal prints, then the same command again, which finishes the set aside.
#[test]
fn a_service_that_starts_during_the_set_aside_is_stopped_then_the_rerun_finishes() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let files = unrecorded_service_files(&machine.0);
    // A service manager whose service starts on the reload after the unit moves, and stops
    // when asked.
    let tools = machine.0.join("tools");
    fs::write(tools.join("stopped"), "ActiveState=inactive\nMainPID=0\n").unwrap();
    fs::write(tools.join("running"), "ActiveState=active\nMainPID=4242\n").unwrap();
    fs::copy(tools.join("stopped"), tools.join("state")).unwrap();
    crate::test_executable::write(
        &tools.join("systemctl"),
        format!(
            "#!/bin/sh\ncd '{}'\ncase \"$1\" in\nshow) cat state ;;\ndaemon-reload) cp running state ;;\nstop) [ \"$2\" = infraternal-agent.service ] && cp stopped state ;;\nesac\nexit 0\n",
            tools.display()
        ),
        0o700,
    );
    let (listener, server) = quiet_server();
    let started = Failure::Link(crate::up_link::LinkRefusal::AgentStarted);
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(started)
    );
    let join = machine.0.join("var/lib/infraternal/join");
    assert!(join.join("retired-1/unit").exists());
    assert!(fs::symlink_metadata(join.join("retired-1/wants")).is_ok());
    assert!(fs::symlink_metadata(&files[0]).is_err());
    assert!(fs::symlink_metadata(&files[1]).is_err());
    assert!(agent.join("node-identity").exists(), "nothing else moved");
    let (text, next) = started.text();
    assert!(text.contains("won't start again at boot"), "{text}");
    assert!(text.contains("keeps running until it is stopped"), "{text}");
    // Exactly the printed stop.
    let stop = next
        .strip_prefix("Stop it with sudo systemctl ")
        .and_then(|rest| rest.split_once(','))
        .map(|(command, _)| command)
        .unwrap();
    let status = std::process::Command::new(tools.join("systemctl"))
        .args(stop.split_whitespace())
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable),
        "the set aside finished and the helper went on past the preflight"
    );
    assert!(!agent.exists());
    assert!(join.join("retired-1/unit").exists());
    assert!(join.join("retired-2/agent/node-identity").exists());
    assert!(fs::symlink_metadata(join.join("retired-2/command")).is_ok());
    assert!(fs::symlink_metadata(&files[2]).is_err());
}

/// Astra #901 r15 P1-2: a run killed between moves (here, right after the unit and its link
/// moved) leaves those in `retired-1`; the next run sets the rest aside in `retired-2`, and
/// what it reports names both places.
#[test]
fn a_set_aside_stopped_part_way_finishes_and_names_every_place() {
    let machine = Substitute::new(true);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let files = unrecorded_service_files(&machine.0);
    machine.service_stopped();
    let owner = nix::unistd::geteuid().as_raw();
    let systemctl = machine.0.join("tools/systemctl");
    super::install::set_aside::TEST_STOP_AFTER_UNITS.set(true);
    let first = super::install::set_aside::set_aside(&machine.0, owner, &systemctl, true);
    super::install::set_aside::TEST_STOP_AFTER_UNITS.set(false);
    assert!(
        matches!(first, Err(super::install::set_aside::Refused::Failed(_))),
        "{first:?}"
    );
    let join = machine.0.join("var/lib/infraternal/join");
    assert!(join.join("retired-1/unit").exists());
    assert!(agent.join("node-identity").exists());
    let done = super::install::set_aside::set_aside(&machine.0, owner, &systemctl, true)
        .unwrap()
        .unwrap();
    assert_eq!(done.retired, join.join("retired-2"));
    assert_eq!(done.kept, [join.join("retired-1"), join.join("retired-2")]);
    assert!(join.join("retired-2/agent/node-identity").exists());
    assert!(fs::symlink_metadata(&files[2]).is_err());
    let text = super::link_flow::kept_text(&done.kept, &done.retired).unwrap();
    assert!(
        text.contains(&join.join("retired-1").display().to_string()),
        "{text}"
    );
    assert!(
        text.contains(&join.join("retired-2").display().to_string()),
        "{text}"
    );
    assert_eq!(
        super::link_flow::kept_text(&done.kept[1..], &done.retired),
        None
    );
}

/// Astra #901 r15 P2-4: only the service files are left, with no `/var/lib/infraternal`. The
/// preflight's refusal names `--set-aside-foreign`, and that command sets them aside (the
/// data folder is made, 0711, to hold the pending join they go into) instead of finding
/// nothing to do and leaving the same refusal in place.
#[test]
fn service_files_without_a_data_folder_are_set_aside() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    folders(&machine.0.join("var/lib"));
    let files = unrecorded_service_files(&machine.0);
    machine.service_stopped();
    let base = machine.0.join("var/lib/infraternal");
    let (listener, server) = quiet_server();
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::InstallConflict)
    );
    assert!(!base.exists());
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable),
        "the set aside finished and the helper went on past the preflight"
    );
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_err()));
    let retired = base.join("join/retired-1");
    assert!(retired.join("unit").exists());
    assert!(fs::symlink_metadata(retired.join("wants")).is_ok());
    assert!(fs::symlink_metadata(retired.join("command")).is_ok());
    assert_eq!(fs::metadata(&base).unwrap().mode() & 0o7777, 0o711);
    // Nothing is left to set aside, and the same command goes on again.
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable)
    );
    assert!(!base.join("join/retired-2").exists());
}

/// The proof of the agent unit in /etc for this substitute machine.
fn unit_proof(machine: &Substitute) -> super::install::set_aside::UnitProof {
    super::install::set_aside::agent_unit_proof(
        &machine.0,
        nix::unistd::geteuid().as_raw(),
        &machine.0.join("tools/systemctl"),
    )
    .unwrap()
}

/// Astra #901 r15 P1-1: a unit is `up`'s own only when its bytes are exactly a unit `up`
/// wrote. `up`'s unit with an emptied `ExecStart=` and another command after it, which the
/// service manager would run instead, is someone else's, named by its path.
#[test]
fn a_unit_that_overrides_its_command_is_not_ours() {
    let machine = Substitute::new(true);
    let files = unrecorded_service_files(&machine.0);
    assert_eq!(
        unit_proof(&machine),
        super::install::set_aside::UnitProof::Ours
    );
    fs::write(
        &files[0],
        format!("{}ExecStart=\nExecStart=/opt/other/agent\n", own_unit()),
    )
    .unwrap();
    assert_eq!(
        unit_proof(&machine),
        super::install::set_aside::UnitProof::NotOurs(files[0].clone())
    );
    fs::write(
        &files[0],
        own_unit().replace("KillMode=process", "KillMode=none"),
    )
    .unwrap();
    assert_eq!(
        unit_proof(&machine),
        super::install::set_aside::UnitProof::NotOurs(files[0].clone())
    );
}

/// Astra #901 r15 P1-1: a drop-in folder for the agent's unit can change what it runs, so
/// with one the unit is not `up`'s own, and the drop-in is the path named. Moving the drop-in
/// away (to a folder the person keeps) and running again sets the install aside.
#[test]
fn a_drop_in_for_the_agent_unit_is_named_and_refused() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let files = unrecorded_service_files(&machine.0);
    machine.service_stopped();
    for folder in [
        "etc/systemd/system",
        "run/systemd/system",
        "lib/systemd/system",
    ] {
        for name in ["infraternal-agent.service.d", "infraternal-.service.d"] {
            let drop_in = machine.0.join(folder).join(name);
            folders(&drop_in);
            assert_eq!(
                unit_proof(&machine),
                super::install::set_aside::UnitProof::NotOurs(drop_in.clone()),
                "{folder}/{name}"
            );
            fs::remove_dir(&drop_in).unwrap();
        }
    }
    let drop_in = machine
        .0
        .join("etc/systemd/system/infraternal-agent.service.d");
    folders(&drop_in);
    fs::write(
        drop_in.join("override.conf"),
        "[Service]\nExecStart=\nExecStart=/opt/x\n",
    )
    .unwrap();
    let (listener, server) = quiet_server();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Link(crate::up_link::LinkRefusal::UnknownAgentUnit))
    );
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_ok()));
    assert!(agent.join("node-identity").exists());
    let kept = machine.0.join("kept");
    fs::create_dir(&kept).unwrap();
    fs::rename(&drop_in, kept.join("infraternal-agent.service.d")).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable)
    );
    let retired = machine.0.join("var/lib/infraternal/join/retired-1");
    assert!(retired.join("agent/node-identity").exists());
    assert!(retired.join("unit").exists());
    assert!(
        kept.join("infraternal-agent.service.d/override.conf")
            .exists()
    );
}

/// Astra #901 r16 P1-3: a drop-in for the agent's unit, left with no unit file beside it,
/// would apply to the unit `up` is about to write. The preflight refuses it by its path; once
/// it is moved to a folder the person keeps, as the refusal says, that refusal is gone.
#[test]
fn an_orphaned_drop_in_is_refused_before_anything_is_installed() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    for folder in [
        "etc/systemd/system",
        "run/systemd/system",
        "usr/lib/systemd/system",
    ] {
        let drop_in = machine.0.join(folder).join("infraternal-agent.service.d");
        folders(&drop_in);
        fs::write(drop_in.join("override.conf"), "[Service]\nUser=nobody\n").unwrap();
        let (listener, server) = quiet_server();
        assert_eq!(
            up_without_contact_at(&listener, &server),
            Err(Failure::InstallConflict),
            "{folder}"
        );
        let kept = machine.0.join("kept");
        fs::create_dir_all(&kept).unwrap();
        fs::rename(&drop_in, kept.join(folder.replace('/', "-"))).unwrap();
        TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
        assert_eq!(
            up_without_contact_at(&listener, &server),
            Err(Failure::Unreachable),
            "{folder}: past the preflight to the server check"
        );
        TEST_SERVER_CHECK.set(None);
        assert!(
            kept.join(folder.replace('/', "-"))
                .join("override.conf")
                .exists()
        );
    }
}

/// Astra #901 r16 P2-6: a set aside refused for something other than a running service says
/// so. With the service stopped, an orphaned drop-in found by the conflict checks is an
/// install conflict (its own text names it), never "the service is still running", whose
/// "stop it" step would change nothing. With the service running too, running comes first.
#[test]
fn a_conflict_found_while_setting_aside_is_not_a_running_service() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = orphaned(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    let drop_in = machine
        .0
        .join("run/systemd/system/infraternal-agent.service.d");
    folders(&drop_in);
    fs::write(drop_in.join("override.conf"), "[Service]\nUser=nobody\n").unwrap();
    let (listener, server) = quiet_server();
    machine.service_running();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Link(crate::up_link::LinkRefusal::AgentRunning))
    );
    let set_aside = || {
        super::install::set_aside::set_aside(
            &machine.0,
            nix::unistd::geteuid().as_raw(),
            &machine.0.join("tools/systemctl"),
            false,
        )
    };
    let refused = set_aside();
    assert!(
        matches!(refused, Err(super::install::set_aside::Refused::Running)),
        "{refused:?}"
    );
    machine.service_stopped();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::InstallConflict)
    );
    let refused = set_aside();
    assert!(
        matches!(
            &refused,
            Err(super::install::set_aside::Refused::Conflict(error))
                if error.to_string().contains(&drop_in.display().to_string())
        ),
        "{refused:?}"
    );
    assert!(agent.join("node-identity").exists());
    assert!(!join.join("retired-1").exists());
}

/// Astra #901 r15 P2-6: an enablement link at the agent's name that points somewhere else is
/// what the refusal names, by its own path, never the unit file beside it.
#[test]
fn a_stray_enablement_link_is_named_by_its_own_path() {
    let machine = Substitute::new(true);
    installed(&machine.0);
    let files = unrecorded_service_files(&machine.0);
    machine.service_stopped();
    fs::remove_file(&files[1]).unwrap();
    std::os::unix::fs::symlink("/opt/other/infraternal-agent.service", &files[1]).unwrap();
    let refused = super::install::set_aside::set_aside(
        &machine.0,
        nix::unistd::geteuid().as_raw(),
        &machine.0.join("tools/systemctl"),
        true,
    );
    assert!(
        matches!(&refused, Err(super::install::set_aside::Refused::UnknownUnit(path)) if *path == files[1]),
        "{refused:?}"
    );
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_ok()));
}

/// Astra #901 r14 P1-2: before a recovery reads the pending join or a set aside moves
/// anything, every folder from the root down is checked. An install folder others may write
/// to, or a pending join that is a link to a folder elsewhere, is refused, and nothing moves.
#[test]
fn a_set_aside_refuses_folders_above_it_that_others_could_change() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = marked(&machine.0);
    let base = machine.0.join("var/lib/infraternal");
    let agent = base.join("agent");
    machine.service_stopped();
    let (listener, server) = quiet_server();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o771)).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::LocalState)
    );
    assert!(agent.join("node-identity").exists());
    assert!(!join.join("retired-1").exists());
    fs::set_permissions(&base, fs::Permissions::from_mode(0o711)).unwrap();
    let elsewhere = machine.0.join("elsewhere");
    fs::rename(&join, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &join).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::LocalState)
    );
    assert!(agent.join("node-identity").exists());
    assert!(elsewhere.join("settling").exists());
    assert!(!elsewhere.join("retired-1").exists());
}

/// Astra #901 r14 P2-3 and r15 P2-5: `up` run as a person, from the installed command, which
/// `--set-aside-foreign` moves into `retired-<n>`. `up` itself moves nothing: it asks sudo
/// once, for the program it was started from, and the root helper does the set aside. So the
/// program `up` runs is never one that moved under it.
#[test]
fn a_set_aside_asks_sudo_once_and_the_helper_moves_the_install() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    unrecorded_service_files(&machine.0);
    machine.service_stopped();
    let program = machine.0.join("tools/infraternal");
    let (listener, server) = quiet_server();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable),
        "the helper stops past its set aside and preflight"
    );
    let runs = machine.sudo_runs();
    assert_eq!(runs.lines().count(), 1, "one sudo: {runs}");
    assert!(
        runs.starts_with(&format!("-- {} __up-system ", program.display())),
        "sudo ran the program up was started from: {runs}"
    );
    let retired = machine.0.join("var/lib/infraternal/join/retired-1");
    assert!(retired.join("agent/node-identity").exists());
    assert!(!agent.exists());
}

/// Astra #901 r15 P1-3, r16 P1-2: `up` asks for administrator access only to run a program
/// that only root or the person can change, on a path only they can change (here the
/// substitute machine's owner and the person are this test's account). A folder above it
/// others may write to, even a sticky one, a
/// link on the way, or a program its group may write are refused, and sudo is never asked.
/// The printed way out works as printed: the same program in `/usr/local/bin` runs.
#[test]
fn a_program_another_account_can_change_is_not_run_as_root() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let shared = machine.0.join("shared");
    fs::DirBuilder::new().mode(0o700).create(&shared).unwrap();
    let program = shared.join("infraternal");
    crate::test_executable::write(&program, "#!/bin/sh\n", 0o700);
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o775)).unwrap();
    super::TEST_EXECUTABLE.set(Some(program.clone()));
    let (listener, server) = quiet_server();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    assert_eq!(machine.sudo_runs(), "");
    // The program itself writable by its group: refused the same way.
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    assert_eq!(machine.sudo_runs(), "");
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    // A sticky folder others may write to, as a shared temporary folder is.
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
    // A link on the way.
    let linked = machine.0.join("linked");
    std::os::unix::fs::symlink(&shared, &linked).unwrap();
    super::TEST_EXECUTABLE.set(Some(linked.join("infraternal")));
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    assert_eq!(machine.sudo_runs(), "");
    // The printed way out, as printed.
    assert_eq!(
        super::MOVE_TO_LOCAL_BIN,
        "Move infraternal to /usr/local/bin and run it from there."
    );
    let local_bin = machine.0.join("usr/local/bin");
    folders(&local_bin);
    fs::rename(&program, local_bin.join("infraternal")).unwrap();
    super::TEST_EXECUTABLE.set(Some(local_bin.join("infraternal")));
    assert_eq!(
        up_with_flags(&listener, &server, setting_aside()),
        Err(Failure::Unreachable),
        "the helper ran and went on past its preflight"
    );
    let runs = machine.sudo_runs();
    assert_eq!(runs.lines().count(), 1, "{runs}");
    assert!(
        runs.starts_with(&format!(
            "-- {} __up-system ",
            local_bin.join("infraternal").display()
        )),
        "{runs}"
    );
}

/// Astra #901 r16 P3: with no test substitute, the program `up` checks before it asks sudo
/// must be the very file this process runs (same device and inode). This test binary, linked
/// under a root-only path, passes; a byte-for-byte copy of it at that path is refused.
#[test]
fn the_program_checked_is_the_one_this_process_runs() {
    let machine = Substitute::new(false);
    super::TEST_EXECUTABLE.set(None);
    let local_bin = machine.0.join("usr/local/bin");
    folders(&local_bin);
    let running = fs::read_link("/proc/self/exe").unwrap();
    let program = local_bin.join("infraternal");
    fs::hard_link(&running, &program).unwrap();
    // The build may leave it group-writable; the check (rightly) refuses that.
    let mode = fs::metadata(&program).unwrap().permissions().mode() & 0o7777;
    fs::set_permissions(&program, fs::Permissions::from_mode(mode & !0o022)).unwrap();
    let at = machine_at(&machine.0, false);
    assert_eq!(
        super::trusted_image(&at, &program, nix::unistd::getuid().as_raw()),
        Ok(())
    );
    fs::remove_file(&program).unwrap();
    fs::copy(&running, &program).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        super::trusted_image(&at, &program, nix::unistd::getuid().as_raw()),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
}

/// Orch on r13 (Astra #901 r16 P1-2): the program the install script leaves in the person's
/// own home folder is run as root, since only root and the person can change it. A folder
/// on the way owned by a third account, or one its group may write, is refused.
#[test]
fn a_program_in_the_persons_own_folder_is_run() {
    let machine = Substitute::new(false);
    super::TEST_EXECUTABLE.set(None);
    let home = machine.0.join("home/person");
    folders(&home);
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let running = fs::read_link("/proc/self/exe").unwrap();
    let program = home.join("infraternal");
    fs::hard_link(&running, &program).unwrap();
    let mode = fs::metadata(&program).unwrap().permissions().mode() & 0o7777;
    fs::set_permissions(&program, fs::Permissions::from_mode(mode & !0o022)).unwrap();
    // This test runs unprivileged, so it can't make files of other accounts. It stands root
    // in with an account that owns nothing here, so every folder is "the person's".
    let person = nix::unistd::geteuid().as_raw();
    let mut at = machine_at(&machine.0, false);
    at.owner = person.wrapping_add(1);
    assert_eq!(super::trusted_image(&at, &program, person), Ok(()));
    // The same folders seen as a third account's: neither root's nor the person's.
    assert_eq!(
        super::trusted_image(&at, &program, person.wrapping_add(2)),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    // The person's home folder writable by its group.
    fs::set_permissions(&home, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(
        super::trusted_image(&at, &program, person),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
}

/// Astra #901 r15 P1-3: the root helper first checks that it is the very program `up` was
/// started from (device and inode). Any other identity stops it before it does anything.
#[test]
fn the_helper_stops_when_it_is_not_the_program_up_ran() {
    let machine = Substitute::new(true);
    let join = marked(&machine.0);
    let mut frame = super::image_frame().unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 1;
    frame.extend_from_slice(b"UPSETTL\x01");
    assert_eq!(
        super::run_helper_inner("https://mesh.example.org", &mut io::Cursor::new(frame)),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    assert!(join.join("settling").exists());
    assert!(!join.join("retired-1").exists());
}

/// Astra #901 r12 P1-2: while one run owns the pending join (a link helper waiting for its
/// approval, or settling), every other run that would recover or retire it stops at once
/// and changes nothing: a second lock, `up`'s settle check in process, and the root helper's.
#[test]
fn only_one_run_at_a_time_owns_the_pending_join() {
    let machine = Substitute::new(true);
    let join = marked(&machine.0);
    let substitute = Machine::this();
    let owner = crate::up_link_helper::lock_join(&machine.0).unwrap();
    let second = crate::up_link_helper::lock_join(&machine.0).unwrap_err();
    assert_eq!(second.kind(), io::ErrorKind::WouldBlock);
    for start_over in [false, true] {
        assert_eq!(
            super::link_flow::settle_check(
                &substitute,
                "https://mesh.example.org",
                start_over,
                false
            ),
            Err(Failure::LocalState)
        );
    }
    assert_eq!(helper(b"UPSETTL\x01"), Err(Failure::LocalState));
    assert!(join.join("settling").exists());
    assert!(
        machine
            .0
            .join("var/lib/infraternal/agent/node-identity")
            .exists()
    );
    drop(owner);
    drop(crate::up_link_helper::lock_join(&machine.0).unwrap());
}

/// The pending join's lock is only ever the file `up` keeps: a link at its name is refused,
/// never followed.
#[test]
fn a_link_at_the_join_lock_is_refused() {
    let machine = Substitute::new(true);
    let target = machine.0.join("elsewhere");
    fs::write(&target, b"").unwrap();
    std::os::unix::fs::symlink(&target, machine.0.join(crate::up_link_helper::JOIN_LOCK)).unwrap();
    assert!(crate::up_link_helper::lock_join(&machine.0).is_err());
}

/// Astra #901 r10, case b: an install that committed and left only its settle marker. As
/// root, `up` clears the marker and ends in the calm "already joined" outcome, never the
/// refusal an existing install gets.
#[test]
fn a_committed_install_with_a_leftover_marker_is_already_joined() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let (listener, server) = quiet_server();
    super::install::committed_install(&machine.0, Some(&server));
    let join = leftover_marker(&machine.0);
    assert_eq!(up_without_contact_at(&listener, &server), Ok(()));
    assert!(!join.exists(), "the leftover marker stayed");
    assert_eq!(machine.sudo_runs(), "");
}

/// Leave a committed settle's marker in a private pending join folder under `root`.
fn leftover_marker(root: &Path) -> PathBuf {
    let join = root.join("var/lib/infraternal/join");
    fs::DirBuilder::new().mode(0o700).create(&join).unwrap();
    crate::up_link_helper::write_marker(&join, &[7; 32]);
    join
}

/// Astra #901 r12 P2-3: a device committed to another server, or with no enrollment, has not
/// joined the server `up` names. The leftover marker still goes (the install did commit), and
/// `up` goes on to the refusal any existing install gets, never "already joined".
#[test]
fn a_leftover_marker_is_no_join_to_another_server() {
    for enrolled in [Some("https://other.example.org"), None] {
        let machine = Substitute::new(true);
        #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
        crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
        super::install::committed_install(&machine.0, enrolled);
        let join = leftover_marker(&machine.0);
        assert_eq!(
            up_without_contact(),
            Err(Failure::InstallConflict),
            "{enrolled:?}"
        );
        assert!(!join.exists(), "the leftover marker stayed: {enrolled:?}");
        assert_eq!(machine.sudo_runs(), "");
    }
}

/// The one reader of a device's enrolled server: the canonical origin, and `None` only when
/// there is no enrollment (r12 P2-3).
#[test]
fn the_enrolled_origin_is_read_in_canonical_form() {
    let machine = Substitute::new(true);
    assert_eq!(super::link_flow::enrolled_origin(&machine.0).unwrap(), None);
    super::install::committed_install(&machine.0, Some("https://Infra.Example.org:443/"));
    assert_eq!(
        super::link_flow::enrolled_origin(&machine.0)
            .unwrap()
            .as_deref(),
        Some("https://infra.example.org")
    );
}

/// A trailing DNS dot names the same server on both sides: an identity enrolled as
/// `https://infra.example.org.` reads back without it, the form `server init` puts in a join
/// link, and the settle check takes the typed server with or without it (Astra #901 r13).
#[test]
fn a_trailing_dot_is_the_same_enrolled_server() {
    let machine = Substitute::new(true);
    let substitute = Machine::this();
    super::install::committed_install(&machine.0, Some("https://infra.example.org."));
    assert_eq!(
        super::link_flow::enrolled_origin(&machine.0)
            .unwrap()
            .as_deref(),
        Some("https://infra.example.org")
    );
    for typed in ["https://infra.example.org", "https://infra.example.org."] {
        leftover_marker(&machine.0);
        assert_eq!(
            super::link_flow::settle_check(&substitute, typed, false, false),
            Ok(true),
            "{typed}"
        );
    }
    assert_eq!(
        super::server_origin(&super::server_url("https://Infra.Example.org.:443/").unwrap())
            .as_deref(),
        Ok("https://infra.example.org")
    );
}

/// The same as an ordinary account: the root helper says the device had joined, and `up`
/// ends there instead of going on to the preflight's refusal.
#[test]
fn an_ordinary_account_hears_from_root_that_the_device_had_joined() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    marked(&machine.0);
    crate::test_executable::write(
        &machine.0.join("tools/sudo"),
        format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\ncat >/dev/null\nprintf 'UP_SETTLE_INSTALLED\\nUP_RESULT=0\\n'\n",
            machine.0.join("sudo-ran").display()
        ),
        0o700,
    );
    assert_eq!(up_without_contact(), Ok(()));
    assert_eq!(machine.sudo_runs().lines().count(), 1);
}

/// The root helper names a committed install it found behind a marker on its own result
/// line, and clears the marker.
#[test]
fn the_root_helper_says_when_the_marker_was_only_left_over() {
    let machine = Substitute::new(true);
    super::install::committed_install(&machine.0, Some("https://mesh.example.org"));
    let join = leftover_marker(&machine.0);
    assert_eq!(helper(b"UPSETTL\0"), Ok(()));
    assert!(!join.exists());
}

/// The root helper's answer to the settle check names the device joined only to the server
/// it was asked about (r12 P2-3); the marker goes either way.
#[test]
fn the_settle_check_says_joined_only_for_the_enrolled_server() {
    let machine = Substitute::new(true);
    let substitute = Machine::this();
    super::install::committed_install(&machine.0, Some("https://mesh.example.org"));
    let join = leftover_marker(&machine.0);
    assert_eq!(
        super::link_flow::settle_check(&substitute, "https://other.example.org", false, false),
        Ok(false)
    );
    assert!(!join.exists());
    leftover_marker(&machine.0);
    assert_eq!(
        super::link_flow::settle_check(&substitute, "https://mesh.example.org", false, false),
        Ok(true)
    );
}

/// The real service manager on a lane test VM (Astra #901 r15, VM rows): the unit proof and
/// the set aside on `/`, as root, against systemd itself. Three rows: a unit `up` didn't
/// write, a drop-in for `up`'s own unit, and `up`'s own unit with its service running. Each
/// is refused with the files left as they were; once the service is stopped the set aside
/// goes through, which also shows systemd's own answers pass the proof.
///
/// Run only on a throwaway VM with no infraternal install, as root, with
/// `UP_REAL_SYSTEMD=1` and `--ignored`. It refuses to start if any infraternal file is
/// already there, and removes everything it made, its retired folders too.
#[test]
#[ignore = "changes the real /etc/systemd and /var/lib; lane VM only"]
fn real_service_manager_rows() {
    use super::install::set_aside::{Refused, UnitProof, agent_unit_proof, set_aside};
    use crate::up_link::LinkRefusal;
    /// Where the person keeps what a printed step tells them to move.
    const KEPT: &str = "/var/tmp/jl1-kept-row";
    /// Puts the VM back as it was, whatever the rows did.
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let systemctl = &self.0;
            let _ = std::process::Command::new(systemctl)
                .args(["stop", "infraternal-agent.service"])
                .status();
            let _ = fs::remove_file(
                "/etc/systemd/system/multi-user.target.wants/infraternal-agent.service",
            );
            let _ = fs::remove_file("/etc/systemd/system/infraternal-agent.service");
            let _ = fs::remove_dir_all("/etc/systemd/system/infraternal-agent.service.d");
            let _ = fs::remove_file("/etc/systemd/system/service.d/10-infraternal-row.conf");
            let _ = fs::remove_dir("/etc/systemd/system/service.d");
            let _ = fs::remove_dir_all("/var/lib/infraternal");
            let _ = fs::remove_dir_all(KEPT);
            let _ = std::process::Command::new(systemctl)
                .arg("daemon-reload")
                .status();
        }
    }
    if std::env::var_os("UP_REAL_SYSTEMD").is_none() {
        return;
    }
    assert!(nix::unistd::geteuid().is_root(), "run as root");
    let unit = Path::new("/etc/systemd/system/infraternal-agent.service");
    let wants = Path::new("/etc/systemd/system/multi-user.target.wants/infraternal-agent.service");
    let drop_in = Path::new("/etc/systemd/system/infraternal-agent.service.d");
    let base = Path::new("/var/lib/infraternal");
    let shared = Path::new("/etc/systemd/system/service.d/10-infraternal-row.conf");
    for path in [
        shared,
        unit,
        wants,
        drop_in,
        base,
        Path::new("/usr/local/bin/infraternal"),
        Path::new(KEPT),
    ] {
        assert!(
            fs::symlink_metadata(path).is_err(),
            "{} is already there; use a VM with no infraternal install",
            path.display()
        );
    }
    let systemctl = ["/usr/bin/systemctl", "/bin/systemctl"]
        .into_iter()
        .map(Path::new)
        .find(|path| path.exists())
        .unwrap();
    let run = |args: &[&str]| {
        let status = std::process::Command::new(systemctl)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "systemctl {args:?}");
    };
    let _cleanup = Cleanup(systemctl.to_owned());
    // Each printed step is run as printed, by the person who ran sudo, not as root and not
    // by the test's own hand (orch on r13): a step that fails for a real person is a red row.
    let person = std::env::var("SUDO_USER")
        .ok()
        .filter(|person| person != "root")
        .unwrap();
    let as_person = |command: &str| {
        let status = std::process::Command::new("runuser")
            .args(["-u", &person, "--", "sh", "-c", command])
            .status()
            .unwrap();
        assert!(status.success(), "{person}: {command}");
    };
    let printed = |refusal: LinkRefusal, before: &str, after: &str| {
        let step = super::link_refusal_text(refusal).1;
        step.split_once(before)
            .and_then(|(_, rest)| rest.split_once(after))
            .map(|(command, _)| command.to_owned())
            .unwrap()
    };
    let disable = printed(LinkRefusal::UnknownAgentUnit, "run ", " and move");
    assert_eq!(
        disable,
        "sudo systemctl disable --now infraternal-agent.service"
    );
    let stop = printed(LinkRefusal::AgentRunning, "Stop it with ", ", then");
    assert_eq!(stop, "sudo systemctl stop infraternal-agent.service");
    let left_alone = || {
        assert!(fs::symlink_metadata(unit).is_ok());
        assert!(!base.join("join/retired-1").exists());
    };

    // Row 1: a unit up didn't write is named and never moved.
    fs::write(unit, "[Service]\nExecStart=/bin/sleep 600\n").unwrap();
    run(&["daemon-reload"]);
    assert_eq!(
        agent_unit_proof(Path::new("/"), 0, systemctl).unwrap(),
        UnitProof::NotOurs(unit.to_owned())
    );
    let refused = set_aside(Path::new("/"), 0, systemctl, true);
    assert!(
        matches!(&refused, Err(Refused::UnknownUnit(path)) if path == unit),
        "{refused:?}"
    );
    left_alone();
    // Its step: disable the service and move the named file to a folder the person keeps.
    as_person(&disable);
    as_person(&format!(
        "sudo mkdir -p {KEPT} && sudo mv {} {KEPT}/",
        unit.display()
    ));
    assert_eq!(
        agent_unit_proof(Path::new("/"), 0, systemctl).unwrap(),
        UnitProof::Missing
    );

    // Row 2: up's own unit with a drop-in that overrides its command.
    fs::write(unit, super::systemd_unit()).unwrap();
    fs::DirBuilder::new().mode(0o755).create(drop_in).unwrap();
    fs::write(
        drop_in.join("override.conf"),
        "[Service]\nExecStart=\nExecStart=/bin/sleep 600\n",
    )
    .unwrap();
    run(&["daemon-reload"]);
    assert_eq!(
        agent_unit_proof(Path::new("/"), 0, systemctl).unwrap(),
        UnitProof::NotOurs(drop_in.to_owned())
    );
    let refused = set_aside(Path::new("/"), 0, systemctl, true);
    assert!(
        matches!(&refused, Err(Refused::UnknownUnit(path)) if path == drop_in),
        "{refused:?}"
    );
    left_alone();
    // The same step, for the named drop-in folder.
    as_person(&disable);
    as_person(&format!("sudo mv {} {KEPT}/", drop_in.display()));
    run(&["daemon-reload"]);
    assert_eq!(
        agent_unit_proof(Path::new("/"), 0, systemctl).unwrap(),
        UnitProof::Ours,
        "systemd's own answers for up's unit pass the proof"
    );

    // Row 2b (Astra #901 r16): a drop-in for every service that only sets how a stop
    // failure ends passes; one that preloads a library into every service is refused.
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(shared.parent().unwrap())
        .unwrap();
    fs::write(shared, "[Service]\nTimeoutStopFailureMode=abort\n").unwrap();
    run(&["daemon-reload"]);
    assert_eq!(
        agent_unit_proof(Path::new("/"), 0, systemctl).unwrap(),
        UnitProof::Ours,
        "a shared drop-in that changes nothing read passes"
    );
    fs::write(shared, "[Service]\nEnvironment=LD_PRELOAD=/opt/x.so\n").unwrap();
    run(&["daemon-reload"]);
    let proof = agent_unit_proof(Path::new("/"), 0, systemctl).unwrap();
    assert!(
        matches!(&proof, UnitProof::Shared(text)
            if text.contains("Environment") && text.contains(&shared.display().to_string())
                && text.contains("every other service")),
        "{proof:?}"
    );
    // Named as shared, never as a file of up's to move (Astra #901 r16 P2-6).
    let refused = set_aside(Path::new("/"), 0, systemctl, true);
    assert!(matches!(&refused, Err(Refused::Conflict(_))), "{refused:?}");
    left_alone();
    fs::remove_file(shared).unwrap();
    run(&["daemon-reload"]);

    // Row 3: up's own install with its service running is refused; stopped, it is set aside.
    let bin = base.join("bin");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&bin)
        .unwrap();
    fs::set_permissions(base, fs::Permissions::from_mode(0o711)).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(base.join("agent"))
        .unwrap();
    crate::test_executable::write(
        &bin.join("infraternal"),
        "#!/bin/sh\nexec sleep 600\n",
        0o755,
    );
    run(&["enable", "infraternal-agent.service"]);
    run(&["start", "infraternal-agent.service"]);
    let refused = set_aside(Path::new("/"), 0, systemctl, true);
    assert!(matches!(refused, Err(Refused::Running)), "{refused:?}");
    left_alone();
    assert!(fs::symlink_metadata(wants).is_ok());
    // Its step, as printed.
    as_person(&stop);
    let done = set_aside(Path::new("/"), 0, systemctl, true)
        .unwrap()
        .unwrap();
    assert_eq!(done.retired, base.join("join/retired-1"));
    assert!(done.retired.join("unit").exists());
    assert!(fs::symlink_metadata(done.retired.join("wants")).is_ok());
    assert!(done.retired.join("bin/infraternal").exists());
    assert!(done.retired.join("agent").exists());
    assert!(fs::symlink_metadata(unit).is_err());
    assert!(fs::symlink_metadata(wants).is_err());
}

/// VM rows for the program `up` asks sudo to run (orch on r13, Astra #901 r16 P1-2), run by
/// a person (not root) from the copy of this test binary under test: `UP_PROGRAM_ROW=refused`
/// expects it refused (the script then checks the printed way out and follows it as
/// printed), `UP_PROGRAM_ROW=run` expects it accepted. The device's own root is root, and
/// the person is this process's account, so a file the person owns, where the install script
/// or the printed `sudo mv` leaves it, is checked as it really is.
#[test]
#[ignore = "lane VM only, run by a person through vm-row"]
fn real_program_rows() {
    let Ok(expected) = std::env::var("UP_PROGRAM_ROW") else {
        return;
    };
    assert!(!nix::unistd::geteuid().is_root(), "run as a person");
    super::TEST_EXECUTABLE.set(None);
    let mut machine = machine_at(Path::new("/"), false);
    machine.owner = 0;
    let program = fs::read_link("/proc/self/exe").unwrap();
    let outcome = super::trusted_image(&machine, &program, nix::unistd::getuid().as_raw());
    match expected.as_str() {
        "run" => assert_eq!(outcome, Ok(()), "{}", program.display()),
        "refused" => assert_eq!(
            outcome,
            Err(Failure::Refused(JoinRefusalReason::LocalExecutable)),
            "{}",
            program.display()
        ),
        other => panic!("UP_PROGRAM_ROW={other}"),
    }
}
