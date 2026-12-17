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
        Self::new_in(&std::env::temp_dir(), is_root)
    }

    /// [`Substitute::new`] with its folder in `parent`. A test that hard-links this test
    /// binary into the machine puts it beside the binary, so the link never crosses devices
    /// whatever filesystem the runner gives the temporary folder (orch on r13k's EXDEV reds).
    fn new_in(parent: &Path, is_root: bool) -> Self {
        let root = parent.join(format!("up-{}", uuid::Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let tools = root.join("tools");
        fs::DirBuilder::new().mode(0o700).create(&tools).unwrap();
        let sudo = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\ncat >/dev/null\nprintf 'UP_PREFLIGHT_REFUSED\\nUP_RESULT=3\\n'\nexit 3\n",
            root.join("sudo-ran").display()
        );
        crate::test_executable::write(&tools.join("sudo"), &sudo, 0o700);
        crate::test_executable::write(&tools.join("systemctl"), "#!/bin/sh\n", 0o700);
        // The root helper for `--start-over` runs: this test binary
        // again, as `link_helper_child`, on the same root. Its frames go to `up` on fd 3; the
        // test harness's own lines go to stderr.
        crate::test_executable::write(&tools.join("helper-sudo"), helper_sudo(&root, ""), 0o700);
        // The program `up` asks sudo to run, in a folder only this user can change.
        crate::test_executable::write(&tools.join("infraternal"), "#!/bin/sh\n", 0o700);
        super::TEST_EXECUTABLE.set(Some(tools.join("infraternal")));
        TEST_MACHINE.set(Some(machine_at(&root, is_root)));
        Self(root)
    }

    /// The root helper `tools/helper-sudo` starts goes one step further: past the fresh join's
    /// key holder, so a `--start-over` has retired the old pending join and the new keys are
    /// on disk, then it stops before it offers them (#801 L1).
    fn helper_stops_after_holder(&self) {
        crate::test_executable::write(
            &self.0.join("tools/helper-sudo"),
            helper_sudo(
                &self.0,
                &format!(
                    "UP_TEST_HELPER_AFTER_HOLDER='{}' ",
                    self.holder_checkpoint().display()
                ),
            ),
            0o700,
        );
    }

    /// Where the helper [`Self::helper_stops_after_holder`] starts writes the settle digest of
    /// the keys it holds, once it holds them.
    fn holder_checkpoint(&self) -> PathBuf {
        self.0.join("holder-reached")
    }

    /// The substitute service manager shows the infraternal agent service stopped, the proof
    /// a set aside needs (#901).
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
        super::link_flow::TEST_DEVICE_PREFLIGHT.set(None);
        super::TEST_EXECUTABLE.set(None);
        super::link_flow::TEST_TERMINAL.set(None);
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The substitute `sudo` that starts the root helper for a run under `root`: this test binary
/// again, as [`link_helper_child`], with `environment` (`NAME=value `, or empty) added.
fn helper_sudo(root: &Path, environment: &str) -> String {
    format!(
        "#!/bin/sh\necho \"$@\" >> '{ran}'\nexec 3>&1 1>&2\n{environment}UP_TEST_HELPER_ROOT='{root}' UP_TEST_HELPER_SERVER=\"$4\" exec '{test}' --exact up::entry_tests::link_helper_child --ignored --nocapture --test-threads=1\n",
        ran = root.join("sudo-ran").display(),
        root = root.display(),
        test = std::env::current_exe().unwrap().display(),
    )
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

/// The root helper `tools/helper-sudo` starts for a `--start-over` run: the real helper (`run_helper`) on the substitute machine the run names, which stops
/// as `Unreachable` past its recovery, set aside and preflight, or with
/// `UP_TEST_HELPER_AFTER_HOLDER` once it holds a fresh join's keys
/// ([`Substitute::helper_stops_after_holder`]). It writes its frames to fd 3, `up`'s pipe.
/// Run alone it does nothing.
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
    if let Some(checkpoint) = std::env::var_os("UP_TEST_HELPER_AFTER_HOLDER") {
        super::link_flow::TEST_STOP_AFTER_HOLDER.set(Some(PathBuf::from(checkpoint)));
    } else {
        super::link_flow::TEST_STOP_BEFORE_OFFER.set(true);
    }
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

/// The root helper writes its markers to a closed stdout pipe without panicking and keeps
/// its computed status (#1074).
#[test]
fn the_helper_exits_quietly_when_its_output_pipe_is_closed() {
    let machine = Substitute::new(true);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "up::entry_tests::closed_pipe_helper_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("UP_TEST_HELPER_ROOT", &machine.0)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "closed-pipe helper child failed: {stderr}"
    );
    for forbidden in ["panicked", "Broken pipe", "failed printing to stdout"] {
        assert!(
            !stderr.contains(forbidden),
            "{forbidden} reached stderr: {stderr}"
        );
    }
}

/// The child [`the_helper_exits_quietly_when_its_output_pipe_is_closed`] starts: it points
/// stdout at a pipe whose reader is already closed, runs the real helper and restores
/// stdout before the test harness writes its summary. The helper reads EOF on stdin, refuses
/// the handoff, and must print its usage markers and exit 3 without a panic.
#[test]
#[ignore = "the closed-pipe child of the helper test; the parent starts it with its environment"]
fn closed_pipe_helper_child() {
    let Some(root) = std::env::var_os("UP_TEST_HELPER_ROOT") else {
        return;
    };
    TEST_MACHINE.set(Some(machine_at(Path::new(&root), true)));
    let Ok((read, write)) = nix::unistd::pipe() else {
        return;
    };
    let _ = io::Write::flush(&mut io::stdout());
    drop(read);
    nix::unistd::dup2_stdout(&write).unwrap();
    drop(write);
    let status = super::run_helper("https://mesh.example.org", false);
    nix::unistd::dup2_stdout(io::stderr()).unwrap();
    assert_eq!(status, std::process::ExitCode::from(3));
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

/// [`up_without_contact_at`] with the person's link options. With `--start-over` the
/// work happens in the root helper (#901): the
/// server check passes, the terminal is a stand-in, and sudo starts the real helper
/// ([`link_helper_child`]), which stops as `Unreachable` once it is past its preflight.
fn up_with_flags(
    listener: &TcpListener,
    server: &str,
    flags: super::LinkFlags,
) -> Result<(), Failure> {
    let server = server.to_owned();
    let result = as_the_person_runs(flags.start_over, || {
        super::termination::scope(|cancelled| async move {
            Box::pin(super::run(&server, &[], flags, false, &cancelled))
                .await
                .map(|_| ())
        })
        .unwrap()
    });
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "up contacted the server before it refused: {result:?}"
    );
    result
}

/// Run `up` (`run`) on this thread's machine as [`up_with_flags`] does. With `--start-over`
/// (`through_helper`) the server check passes, the terminal is a stand-in, and sudo starts
/// the real root helper ([`link_helper_child`]); everything is put back after.
fn as_the_person_runs<R>(through_helper: bool, run: impl FnOnce() -> R) -> R {
    let plain_sudo = TEST_MACHINE.with_borrow_mut(|machine| {
        let machine = machine.as_mut().unwrap();
        let plain = machine.sudo.clone();
        if through_helper {
            machine.sudo = vec![machine.root.join("tools/helper-sudo")];
        }
        plain
    });
    let server_check = TEST_SERVER_CHECK.get();
    let device_preflight = super::link_flow::TEST_DEVICE_PREFLIGHT.get();
    if through_helper {
        TEST_SERVER_CHECK.set(Some(Ok(())));
        super::link_flow::TEST_DEVICE_PREFLIGHT.set(Some(Ok(())));
        super::link_flow::TEST_TERMINAL.set(Some(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/null")
                .unwrap(),
        ));
    }
    let result = run();
    TEST_MACHINE.with_borrow_mut(|machine| machine.as_mut().unwrap().sudo = plain_sudo);
    if through_helper {
        TEST_SERVER_CHECK.set(server_check);
        super::link_flow::TEST_DEVICE_PREFLIGHT.set(device_preflight);
        super::link_flow::TEST_TERMINAL.set(None);
    }
    result
}

/// What [`up_cli`]'s child printed, each stream on its own: the commands `up` prints for a
/// person to paste go to standard error, so a test takes them from `stderr` only, never from
/// both streams run together, where a line of the harness's could land between two of them.
struct Printed {
    /// Standard output: the test harness's lines, and the result where `up` writes it there.
    stdout: String,
    /// Standard error: `up`'s own lines, the printed commands among them.
    stderr: String,
}

impl Printed {
    /// Both streams, standard output first, for checks of a sentence wherever it went.
    fn both(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

impl std::fmt::Display for Printed {
    /// Both streams, each under its name, for a failed check's message.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "stdout:\n{}\nstderr:\n{}",
            self.stdout, self.stderr
        )
    }
}

/// `infraternal <arguments>` as a person types it, run in a child of this test binary
/// ([`up_cli_child`]) on `machine`: the real command-line parsing and dispatch, and what it
/// printed on each stream ([`Printed`]). Fails if anything connected to `listener`.
fn up_cli(machine: &Substitute, listener: &TcpListener, arguments: &[&str]) -> Printed {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "up::entry_tests::up_cli_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("UP_TEST_CLI_ROOT", &machine.0)
        .env(
            "UP_TEST_CLI_ARGS",
            ["infraternal"]
                .iter()
                .chain(arguments)
                .copied()
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .output()
        .unwrap();
    let printed = Printed {
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    assert!(output.status.success(), "{printed}");
    assert!(
        printed.stdout.contains("test result: ok. 1 passed"),
        "{printed}"
    );
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "up contacted the server before it refused: {printed}"
    );
    printed
}

/// The child [`up_cli`] starts: this test binary again, on the machine the parent made. It
/// parses `UP_TEST_CLI_ARGS` (one argument per line) with the real command tree and
/// dispatches it as `main` does. Run alone it does nothing.
#[test]
#[ignore = "the command-line child of up_cli; the parent starts it with its environment"]
fn up_cli_child() {
    let (Some(root), Ok(arguments)) = (
        std::env::var_os("UP_TEST_CLI_ROOT"),
        std::env::var("UP_TEST_CLI_ARGS"),
    ) else {
        return;
    };
    let root = PathBuf::from(root);
    super::TEST_EXECUTABLE.set(Some(root.join("tools/infraternal")));
    TEST_MACHINE.set(Some(machine_at(&root, true)));
    let arguments = arguments.split('\n').collect::<Vec<_>>();
    let registry = crate::cli::actions::registry_for(Some("up")).unwrap();
    let matches = crate::cli::command_tree::build(&registry)
        .try_get_matches_from(arguments.iter().copied())
        .unwrap();
    let selected = crate::cli::command_tree::selected(&matches);
    let json = matches.get_flag("json");
    // What the person reads is the output; the exit status is the harness's.
    let _ = as_the_person_runs(arguments.contains(&"--start-over"), || {
        crate::dispatch_selected_action(&registry, &selected, json)
    });
}

/// The steps text in what [`up_cli`] printed on standard error: the line that starts it and
/// every command line under it.
fn printed_steps(printed: &str) -> String {
    let start = printed
        .find(&format!(
            "infraternal up: {}",
            super::install::manual::HEADER
        ))
        .unwrap_or_else(|| panic!("no steps printed: {printed}"));
    let mut lines = printed[start..].lines();
    let mut text = lines.next().unwrap().to_owned();
    for line in lines.take_while(|line| line.starts_with("  ")) {
        text.push('\n');
        text.push_str(line);
    }
    text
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
/// as a set aside checks every folder from the root down (#901).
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
/// move leaves it once the install records are gone (#901, case a).
fn marked(root: &Path) -> PathBuf {
    installed(root);
    let agent = root.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let join = root.join("var/lib/infraternal/join");
    fs::DirBuilder::new().mode(0o700).create(&join).unwrap();
    crate::up_link_helper::write_marker(&join, &[7; 32]);
    join
}

/// An ordinary `up` (as `server init` runs it) on a marked root is
/// recovered before its preflight, so it hears what to do about the agent folder instead of
/// being refused because the folder exists. As root this runs in process. The folder holds
/// keys this join did not make, so it is named and never changed.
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

/// As an ordinary account, `up` cannot look inside root's pending join,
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
/// agent folder this join did not make is refused with either and never moved
/// (D545): the commands that move it aside are printed instead.
#[test]
fn the_root_helper_answers_the_settle_check() {
    let machine = Substitute::new(true);
    let join = marked(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    let foreign = Err(Failure::Link(
        crate::up_link::LinkRefusal::ForeignAgentFolder,
    ));
    for request in [b"UPSETTL\0", b"UPSETTL\x01"] {
        assert_eq!(helper(request), foreign);
    }
    assert!(join.join("settling").exists());
    assert!(agent.join("node-identity").exists());
    assert!(!join.join("retired-1").exists());
    // Anything else after the request name is no settle check: the foreign set-aside
    // request (2) is gone with the automatic set aside (D545).
    for request in [b"UPSETTL\x02", b"UPSETTL\x03"] {
        assert_ne!(helper(request), foreign);
    }
    assert!(agent.join("node-identity").exists());
}

/// A marker is reconciled only under the install journal's exclusive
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
        super::link_flow::recover_settle(&substitute, true, &lock),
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
        super::link_flow::recover_settle(&substitute, true, &lock),
        Err(Failure::LocalState)
    );
    drop(held);
    // With the lock free, the failed probe still goes the locked way and fails on the
    // pending join it cannot read, never "nothing to recover".
    assert_eq!(
        super::link_flow::recover_settle(&substitute, true, &lock),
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

/// The folder at `path` is a real folder of this user's with mode 0700.
fn root_only(path: &Path) -> bool {
    let metadata = fs::symlink_metadata(path).unwrap();
    metadata.is_dir()
        && metadata.uid() == nix::unistd::geteuid().as_raw()
        && metadata.mode() & 0o7777 == 0o700
}

/// The agent unit exactly as `up` writes it: only those bytes (or an older `up`'s) make a
/// unit `up`'s own (#901).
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

/// This join's own identity in an agent folder with no install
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

/// Give the machine at `root` a committed install whose enrollment names `host`, and return
/// the offer of the identity that joined: a settle moved it from the pending join into the
/// agent's folder, and the marker stays, as when the commit went through and the settle's
/// finish did not (#801 L1). A `retired-1` folder an earlier `--start-over` set aside is
/// in the pending join too.
fn committed_with_leftover_join(
    root: &Path,
    host: uuid::Uuid,
) -> infraternal_roster::join_link::HostOffer {
    let owner = nix::unistd::geteuid().as_raw();
    super::install::uninstall::tests::installed(root, owner, host);
    // The base as the installer leaves it (0711, up_install.rs), not the uninstall fixture's
    // 0700: a base an uninstall leaves behind for a kept folder is checked by that mode.
    fs::set_permissions(
        root.join("var/lib/infraternal"),
        fs::Permissions::from_mode(0o711),
    )
    .unwrap();
    let join = root.join("var/lib/infraternal/join");
    let holder = crate::up_link_helper::fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    let offer = holder.offer().clone();
    drop(holder);
    crate::up_link_helper::write_marker(&join, &crate::up_link_helper::settle_digest(&offer));
    fs::rename(
        join.join("node-identity"),
        root.join("var/lib/infraternal/agent/node-identity"),
    )
    .unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(join.join("retired-1/agent"))
        .unwrap();
    offer
}

/// `--start-over` on a device with a finished install is its own refusal, whose way out is
/// printed as commands to paste: a fresh copy, then the uninstall and a fresh `up` through
/// that copy with the server's address (#801 L1). No command names `infraternal` on `PATH`,
/// which the uninstall removes. Nothing is changed, and the person typed it at the real
/// command line.
#[test]
fn start_over_on_an_installed_device_names_the_uninstall() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let host = uuid::Uuid::new_v4();
    super::install::uninstall::tests::installed(&machine.0, nix::unistd::geteuid().as_raw(), host);
    let (listener, server) = quiet_server();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Link(
            crate::up_link::LinkRefusal::InstalledStartOver
        ))
    );
    let printed = up_cli(&machine, &listener, &["up", &server, "--start-over"]);
    // The reason, the next step, and the way out it points at: the fresh copy, then the
    // uninstall and the join through that copy, with the server's address filled in.
    let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    for wanted in [
        "This device already has an infraternal install.",
        "To join it again as a new device, run the commands printed above.",
    ] {
        assert!(
            words(&printed.both()).contains(wanted),
            "{wanted}: {printed}"
        );
    }
    // The commands, on standard error, one per line as printed.
    let address = super::command_address(&server).unwrap();
    let start = printed
        .stderr
        .find("They stop at the first one that fails:")
        .unwrap_or_else(|| panic!("{printed}"));
    let commands = printed.stderr[start..]
        .lines()
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .collect::<Vec<_>>();
    assert_eq!(
        commands.len(),
        super::TRUSTED_COPY_COMMANDS.len() + 2,
        "{printed}"
    );
    assert_eq!(
        commands[commands.len() - 2..],
        [
            r#"  sudo "$copy" uninstall --agent --system &&"#.to_owned(),
            format!(r#"  sudo "$copy" up {address}"#),
        ],
        "{printed}"
    );
    assert!(!printed.both().contains("sudo infraternal "), "{printed}");
    assert!(!printed.both().contains("--rejoin"), "{printed}");
    assert!(!printed.both().contains("Devices"), "{printed}");
    let agent = machine.0.join("var/lib/infraternal/agent");
    assert_eq!(
        crate::remote::local_enrolled_host(&agent, nix::unistd::geteuid().as_raw()).unwrap(),
        host
    );
    assert!(!machine.0.join("var/lib/infraternal/join").exists());
}

/// The way out that refusal names, end to end (#801 L1): `uninstall --agent --system` on a committed
/// install with a leftover pending join (a settle marker beside the install, and a folder an
/// earlier `up` set aside), then a fresh `up`. The uninstall takes the pending join with the
/// install and keeps only the set-aside folder, so `up` finds nothing to recover and goes past
/// its preflight to the server; the new offer has a new installation ID, a new identity key
/// and a new `WireGuard` key.
#[test]
fn uninstall_then_up_joins_again_as_a_new_device() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let owner = nix::unistd::geteuid().as_raw();
    let host = uuid::Uuid::new_v4();
    let old = committed_with_leftover_join(&machine.0, host);
    let join = machine.0.join("var/lib/infraternal/join");
    let left = super::install::uninstall::tests::uninstall_system(&machine.0, owner, host).unwrap();
    assert!(!machine.0.join("var/lib/infraternal/agent").exists());
    assert!(!join.join("settling").exists());
    assert!(
        join.join("retired-1/agent").is_dir(),
        "a set-aside folder is kept"
    );
    assert_eq!(
        fs::read_dir(&join).unwrap().count(),
        1,
        "only the set-aside folder stays"
    );
    assert!(
        left.iter().any(|line| line
            == &format!(
                "Left {} because it keeps folders an earlier up set aside.",
                join.display()
            )),
        "{left:?}"
    );
    // The fresh `up`: no recovery, no start-over, past the preflight to the server.
    let (listener, server) = quiet_server();
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable)
    );
    let lock = crate::up_link_helper::lock_join(&machine.0).unwrap();
    let (recovered, install) =
        super::link_flow::recover_settle(&Machine::this(), false, &lock).unwrap();
    assert_eq!(recovered, crate::up_link_helper::Recovered::Nothing);
    assert_eq!(install, crate::up_link_helper::InstallState::Absent);
    let fresh = crate::up_link_helper::fresh_holder_locked(
        &join,
        "build-01".to_owned(),
        false,
        &lock,
        recovered,
    )
    .unwrap();
    let new = fresh.offer();
    assert_ne!(new.installation_id.0, old.installation_id.0);
    assert_ne!(new.installation_id.0, *host.as_bytes());
    assert_ne!(new.identity_key, old.identity_key);
    #[cfg(feature = "plugin-mesh")]
    {
        assert!(new.wireguard_key.is_some());
        assert_ne!(new.wireguard_key, old.wireguard_key);
    }
    assert!(join.join("retired-1/agent").is_dir());
}

/// `uninstall --agent --system` removes from the pending join only what it proves is this install's
/// (#801 L1): the settle marker, when its installation ID (or, in an older build's marker, its
/// digest) is the agent's identity's, also after the device rotated its keys. A private folder
/// of someone else's, the identity of another pending join and a marker it can't prove are
/// left, and the uninstall names them; a marker never stops the uninstall.
#[test]
fn uninstall_leaves_pending_join_contents_it_cannot_prove() {
    let owner = nix::unistd::geteuid().as_raw();

    // An unrelated private folder beside the proven marker: the marker goes, the folder stays.
    let machine = Substitute::new(true);
    let host = uuid::Uuid::new_v4();
    committed_with_leftover_join(&machine.0, host);
    let join = machine.0.join("var/lib/infraternal/join");
    let unrelated = join.join("someone-elses");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&unrelated)
        .unwrap();
    fs::write(unrelated.join("notes"), "kept\n").unwrap();
    let left = super::install::uninstall::tests::uninstall_system(&machine.0, owner, host).unwrap();
    assert!(!machine.0.join("var/lib/infraternal/agent").exists());
    assert!(!join.join("settling").exists());
    assert_eq!(
        fs::read_to_string(unrelated.join("notes")).unwrap(),
        "kept\n"
    );
    assert!(join.join("retired-1/agent").is_dir());
    assert!(
        left.iter().any(|line| line
            == &format!(
                "Left {} because it holds files this install didn't make.",
                join.display()
            )),
        "{left:?}"
    );

    // Another pending join's identity, with no marker: it stays as it was.
    let machine = Substitute::new(true);
    let host = uuid::Uuid::new_v4();
    super::install::uninstall::tests::installed(&machine.0, owner, host);
    fs::set_permissions(
        machine.0.join("var/lib/infraternal"),
        fs::Permissions::from_mode(0o711),
    )
    .unwrap();
    let join = machine.0.join("var/lib/infraternal/join");
    let pending = crate::up_link_helper::fresh_holder(&join, "build-02".to_owned(), false)
        .unwrap()
        .offer()
        .clone();
    super::install::uninstall::tests::uninstall_system(&machine.0, owner, host).unwrap();
    assert!(!machine.0.join("var/lib/infraternal/agent").exists());
    assert!(join.join("node-identity").is_dir());
    let again = crate::up_link_helper::fresh_holder(&join, "build-02".to_owned(), false)
        .unwrap()
        .offer()
        .clone();
    assert_eq!(again.installation_id.0, pending.installation_id.0);
    assert_eq!(again.identity_key, pending.identity_key);

    // A marker for another identity: the uninstall can't tell whose it is, so it leaves the
    // marker, names it, and removes the install all the same.
    let machine = Substitute::new(true);
    let host = uuid::Uuid::new_v4();
    committed_with_leftover_join(&machine.0, host);
    let join = machine.0.join("var/lib/infraternal/join");
    crate::up_link_helper::write_marker(&join, &[7; 32]);
    let left = super::install::uninstall::tests::uninstall_system(&machine.0, owner, host).unwrap();
    assert!(!machine.0.join("var/lib/infraternal/agent").exists());
    assert_eq!(fs::read(join.join("settling")).unwrap(), [7; 32]);
    assert!(
        left.iter().any(|line| line
            == &format!(
                "Left {} because up can't tell it is this install's join marker.",
                join.join("settling").display()
            )),
        "{left:?}"
    );

    // The device rotated its keys since it settled: the marker's digest is stale, but its
    // installation ID, which rotation never changes, is the identity's. Proven, removed.
    let machine = Substitute::new(true);
    let host = uuid::Uuid::new_v4();
    let settled = committed_with_leftover_join(&machine.0, host);
    let join = machine.0.join("var/lib/infraternal/join");
    crate::up_link_helper::write_marker(
        &join,
        &[[7; 32].as_slice(), settled.installation_id.0.as_slice()].concat(),
    );
    let left = super::install::uninstall::tests::uninstall_system(&machine.0, owner, host).unwrap();
    assert!(!join.join("settling").exists(), "{left:?}");
    assert!(
        !left.iter().any(|line| line.contains("join marker")),
        "{left:?}"
    );
    // A marker naming another installation stays.
    let machine = Substitute::new(true);
    let host = uuid::Uuid::new_v4();
    committed_with_leftover_join(&machine.0, host);
    let join = machine.0.join("var/lib/infraternal/join");
    crate::up_link_helper::write_marker(
        &join,
        &[
            [7; 32].as_slice(),
            uuid::Uuid::new_v4().as_bytes().as_slice(),
        ]
        .concat(),
    );
    super::install::uninstall::tests::uninstall_system(&machine.0, owner, host).unwrap();
    assert!(join.join("settling").exists());
}

/// Files a person keeps in the pending join survive a real `uninstall --agent --system` and the joins
/// after it (#801 L1), one after the other on the same device: a file beside the leftover
/// marker, and a folder at the identity folder's name that holds only notes. The uninstall
/// removes the proven marker and the install, keeps both, and names the folder. The next
/// `up --start-over` keeps the identity folder whole, since it isn't an identity (no key, no
/// mesh), and its offer makes its key beside the notes; the start-over after that removes that
/// key and its mesh folder, keeps the notes, and offers new keys. That join then completes:
/// the install commits, the identity folder moves into the agent's folder whole (notes and
/// all, as the settle's one rename moves it), and the next `up`'s recovery removes the marker
/// the settle's finish left, proven by its installation ID, and keeps the notes beside it and
/// the folder an earlier `up` set aside.
#[test]
fn files_in_the_pending_join_survive_the_uninstall_and_the_next_joins() {
    let owner = nix::unistd::geteuid().as_raw();
    let machine = Substitute::new(true);
    let host = uuid::Uuid::new_v4();
    let old = committed_with_leftover_join(&machine.0, host);
    let join = machine.0.join("var/lib/infraternal/join");
    let identity = join.join("node-identity");
    fs::write(join.join("notes"), "kept\n").unwrap();
    fs::DirBuilder::new().mode(0o700).create(&identity).unwrap();
    fs::write(identity.join("notes"), "kept\n").unwrap();
    let kept = |folder: &Path| {
        assert_eq!(
            fs::read_to_string(folder.join("notes")).unwrap(),
            "kept\n",
            "{}",
            folder.display()
        );
    };
    let left = super::install::uninstall::tests::uninstall_system(&machine.0, owner, host).unwrap();
    assert!(!machine.0.join("var/lib/infraternal/agent").exists());
    assert!(!join.join("settling").exists(), "{left:?}");
    kept(&join);
    kept(&identity);
    assert!(
        left.iter().any(|line| line
            == &format!(
                "Left {} because it holds files this install didn't make.",
                join.display()
            )),
        "{left:?}"
    );

    let lock = crate::up_link_helper::lock_join(&machine.0).unwrap();
    let (recovered, _) = super::link_flow::recover_settle(&Machine::this(), false, &lock).unwrap();
    assert_eq!(recovered, crate::up_link_helper::Recovered::Nothing);
    let first = crate::up_link_helper::fresh_holder_locked(
        &join,
        "build-01".to_owned(),
        true,
        &lock,
        recovered,
    )
    .unwrap()
    .offer()
    .clone();
    kept(&join);
    kept(&identity);
    assert_ne!(first.installation_id.0, old.installation_id.0);
    assert!(identity.join("key").is_file());

    let second = crate::up_link_helper::fresh_holder_locked(
        &join,
        "build-01".to_owned(),
        true,
        &lock,
        recovered,
    )
    .unwrap()
    .offer()
    .clone();
    kept(&join);
    kept(&identity);
    assert_ne!(second.installation_id.0, first.installation_id.0);
    assert_ne!(second.identity_key, first.identity_key);
    assert!(join.join("retired-1/agent").is_dir());

    // The second join completes: the install commits, the settle moves the identity into the
    // agent's folder, and its finish never runs, so its marker stays.
    drop(lock);
    super::install::committed_install(&machine.0, None);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::rename(&identity, agent.join("node-identity")).unwrap();
    let installation = uuid::Uuid::from_bytes(second.installation_id.0);
    crate::up_link_helper::write_marker(
        &join,
        &[
            crate::up_link_helper::settle_digest(&second).as_slice(),
            installation.as_bytes().as_slice(),
        ]
        .concat(),
    );
    let lock = crate::up_link_helper::lock_join(&machine.0).unwrap();
    let (recovered, install) =
        super::link_flow::recover_settle(&Machine::this(), false, &lock).unwrap();
    assert_eq!(recovered, crate::up_link_helper::Recovered::Installed);
    assert_eq!(install, crate::up_link_helper::InstallState::Committed);
    assert!(!join.join("settling").exists());
    kept(&join);
    kept(&agent.join("node-identity"));
    assert_eq!(
        infraternal_agent::node_identity::stored_installation(&agent).unwrap(),
        Some(installation)
    );
    assert!(join.join("retired-1/agent").is_dir());
}

/// How a join can be cut off after the roster commit landed, before anything finished
/// installing (#801 L1): what the device has then.
#[derive(Clone, Copy, Debug)]
enum Interrupted {
    /// The keys in the pending join, no marker: the device stopped before it settled.
    Pending,
    /// A settle marker beside the keys in the pending join: an undo that put them back and
    /// stopped before it removed the marker.
    Marked,
    /// The keys in the pending join beside an install that stopped before it settled or
    /// committed, its unit published, and a folder an earlier `--start-over` set aside. (A
    /// marker beside a half install needs the install's enrollment to reset its mesh folder;
    /// the helper's tests cover that recovery with their own enrollment reader.)
    HalfInstalled,
}

/// Give the machine at `root` a join cut off as `how` says, and return the offer the
/// approver saw: the keys the roster now holds.
fn interrupted(root: &Path, how: Interrupted) -> infraternal_roster::join_link::HostOffer {
    let base = root.join("var/lib/infraternal");
    folders(&base);
    fs::set_permissions(&base, fs::Permissions::from_mode(0o711)).unwrap();
    let join = base.join("join");
    let offer = pending_offer(&join);
    match how {
        Interrupted::Pending => {}
        Interrupted::Marked => crate::up_link_helper::write_marker(
            &join,
            &crate::up_link_helper::settle_digest(&offer),
        ),
        Interrupted::HalfInstalled => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(join.join("retired-1/agent"))
                .unwrap();
            super::install::cut_off_before_commit(root);
            assert!(super::install::has_install_records(root).unwrap());
        }
    }
    offer
}

/// The offer of the keys persisted in the pending join `join`, read without making any: the
/// files under its identity folder are the same before and after the read, and a join with
/// no keys on disk fails the test instead of getting new ones.
fn persisted_offer(join: &Path) -> infraternal_roster::join_link::HostOffer {
    let identity = join.join("node-identity");
    let before = files_under(&identity);
    assert!(!before.is_empty(), "no keys in {}", join.display());
    let installation = infraternal_agent::node_identity::stored_installation(join)
        .unwrap()
        .unwrap_or_else(|| panic!("no installation ID in {}", join.display()));
    let home = infraternal_agent::node_identity::IdentityHome {
        data: join.to_owned(),
        installation,
    };
    let offer = infraternal_agent::host_roster::own_offer(&home, "build-01".to_owned()).unwrap();
    assert_eq!(
        files_under(&identity),
        before,
        "reading the keys changed them"
    );
    offer
}

/// Every file under `folder`, with its contents, in name order; nothing when it is missing.
fn files_under(folder: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(folder) else {
        return files;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if fs::symlink_metadata(&path).unwrap().is_dir() {
            files.extend(files_under(&path));
        } else {
            let contents = fs::read(&path).unwrap();
            files.push((path, contents));
        }
    }
    files.sort();
    files
}

/// The offer of the keys in the pending join `join`, made there first if there are none: the
/// fixtures' way to give a join its keys.
fn pending_offer(join: &Path) -> infraternal_roster::join_link::HostOffer {
    crate::up_link_helper::fresh_holder(join, "build-01".to_owned(), false)
        .unwrap()
        .offer()
        .clone()
}

/// The approver's way out for a device the roster already holds (`anchor_refused`, slice c
/// r3e), on a device whose join was cut off before anything finished installing (#801 L1):
/// the person types `sudo infraternal up <address> --start-over` at the real command line.
/// The root helper retires the old pending join and holds new keys: a new installation ID, a
/// new identity key and a new `WireGuard` key, ready to offer. Nothing asks to remove it in
/// Devices first, and a folder an earlier `--start-over` set aside is kept.
#[test]
fn start_over_on_an_interrupted_device_offers_new_keys() {
    for how in [
        Interrupted::Pending,
        Interrupted::Marked,
        Interrupted::HalfInstalled,
    ] {
        let machine = Substitute::new(true);
        #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
        crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
        machine.service_stopped();
        machine.helper_stops_after_holder();
        let old = interrupted(&machine.0, how);
        let join = machine.0.join("var/lib/infraternal/join");
        let (listener, server) = quiet_server();
        let printed = up_cli(&machine, &listener, &["up", &server, "--start-over"]);
        assert!(
            machine.sudo_runs().contains("__up-system"),
            "{how:?}: the helper ran: {printed}"
        );
        assert!(!printed.both().contains("Devices"), "{how:?}: {printed}");
        assert!(!join.join("settling").exists(), "{how:?}: {printed}");
        let reached = fs::read(machine.holder_checkpoint())
            .unwrap_or_else(|_| panic!("{how:?}: the helper never held new keys: {printed}"));
        let new = persisted_offer(&join);
        assert_eq!(
            reached,
            crate::up_link_helper::settle_digest(&new),
            "{how:?}: the keys on disk are the helper's"
        );
        assert_ne!(
            new.installation_id.0, old.installation_id.0,
            "{how:?}: {printed}"
        );
        assert_ne!(new.identity_key, old.identity_key, "{how:?}");
        #[cfg(feature = "plugin-mesh")]
        {
            assert!(new.wireguard_key.is_some(), "{how:?}");
            assert_ne!(new.wireguard_key, old.wireguard_key, "{how:?}");
        }
        if matches!(how, Interrupted::HalfInstalled) {
            assert!(
                join.join("retired-1/agent").is_dir(),
                "{how:?}: set aside, kept"
            );
        }
    }
}

/// Without `--start-over`, the same cut-off join is offered again with the keys the roster
/// already holds, which the approver refuses: what the way out above is for (#801 L1).
#[test]
fn an_interrupted_join_left_alone_offers_the_same_keys() {
    let machine = Substitute::new(true);
    let old = interrupted(&machine.0, Interrupted::Pending);
    let again = persisted_offer(&machine.0.join("var/lib/infraternal/join"));
    assert_eq!(again.installation_id.0, old.installation_id.0);
    assert_eq!(again.identity_key, old.identity_key);
}

/// Run the commands `up` prints for an install it didn't make under `root` (D545), exactly as
/// printed but without `sudo` (this test's account owns the scratch root) and with the
/// substitute service manager in place of `systemctl`. Each must succeed.
fn follow_manual_steps(root: &Path) {
    let text = super::install::manual_steps_now(root, nix::unistd::geteuid().as_raw())
        .unwrap()
        .unwrap();
    follow_steps(root, &text);
}

/// Run the commands in `text` as [`follow_manual_steps`] does: pasted whole into one shell,
/// as printed (joined by `&&`), with `sudo` dropped and `systemctl` the root's stand-in.
fn follow_steps(root: &Path, text: &str) {
    let systemctl = format!("{} ", root.join("tools/systemctl").display());
    let (_, commands) = text.split_once('\n').unwrap_or_else(|| panic!("{text}"));
    let command = commands
        .replace("sudo ", "")
        .replace("systemctl ", &systemctl);
    let status = std::process::Command::new("sh")
        .args(["-c", &command])
        .status()
        .unwrap();
    assert!(status.success(), "{command}");
}

/// The one folder the printed commands made under `root` for what they moved.
fn kept_folder(root: &Path) -> PathBuf {
    let mut kept = fs::read_dir(root.join("var/lib"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("infraternal-kept-"))
        })
        .collect::<Vec<_>>();
    assert_eq!(kept.len(), 1, "{kept:?}");
    kept.remove(0)
}

/// D545: `--start-over` never moves an agent folder that sits beside
/// install files `up` did not record. It refuses, moves nothing, and prints the commands
/// that move them all aside.
#[test]
fn unrecorded_service_files_refuse_start_over_and_move_nothing() {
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
    assert_eq!(super::named_next(refused, &server), None);
    assert_eq!(refused.text().1, super::MANUAL_STEPS_NEXT);
    let text = super::install::manual_steps_now(&machine.0, nix::unistd::geteuid().as_raw())
        .unwrap()
        .unwrap();
    for file in &files[..2] {
        assert!(text.contains(&file.display().to_string()), "{text}");
    }
    assert!(text.contains(&agent.display().to_string()), "{text}");
}

/// D545: an identity this join did not make is never moved. Both commands
/// are refused as a foreign agent folder and change nothing; the printed commands move it, whole,
/// into a root-only kept folder.
#[test]
fn a_foreign_agent_folder_is_never_moved_by_up() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = marked(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    machine.service_stopped();
    let (listener, server) = quiet_server();
    let foreign = Failure::Link(crate::up_link::LinkRefusal::ForeignAgentFolder);
    for flags in [super::LinkFlags::default(), starting_over()] {
        assert_eq!(up_with_flags(&listener, &server, flags), Err(foreign));
        assert!(agent.join("node-identity").exists());
        assert_eq!(
            fs::read_dir(&join).unwrap().count(),
            1,
            "something was retired"
        );
    }
    assert_eq!(foreign.text().1, super::MANUAL_STEPS_NEXT);
    // `infraternal up <server>` as the person types it: the settle's recovery prints the
    // commands, which say to rerun with --start-over, since once they move the folder the
    // settle marker is all that is left.
    let printed = up_cli(&machine, &listener, &["up", &server]);
    assert!(
        !printed.stdout.contains(super::install::manual::HEADER),
        "{printed}"
    );
    let text = printed_steps(&printed.stderr);
    assert!(
        text.contains("then run the same infraternal up command again with --start-over:"),
        "{text}"
    );
    follow_steps(&machine.0, &text);
    assert!(!agent.exists());
    let kept = kept_folder(&machine.0);
    assert!(root_only(&kept));
    assert!(
        kept.join("var/lib/infraternal/agent/node-identity")
            .exists()
    );
    // The retry, typed: without --start-over it is the start-over refusal (why the text
    // says it), and with it, as printed, `up` goes on past the preflight to the server.
    let printed = up_cli(&machine, &listener, &["up", &server]);
    let (start_over, _) = Failure::Link(crate::up_link::LinkRefusal::StartOver).text();
    assert!(printed.both().contains(start_over), "{printed}");
    let printed = up_cli(&machine, &listener, &["up", &server, "--start-over"]);
    assert!(
        !printed.both().contains(super::install::manual::HEADER),
        "{printed}"
    );
    // Wrapped or not, the server check's refusal names the server.
    assert!(
        printed.both().contains("Couldn't reach") && printed.both().contains(&server),
        "the retry as printed was refused: {printed}"
    );
}

/// JU5 on r10, D545: what another install left with no settle marker and no install journal,
/// the state `server init` calls foreign. A plain `up` is the preflight's refusal with the
/// commands; run exactly as printed, they move the agent folder and its service files into a
/// root-only kept folder, and the same `up` then goes on past the preflight.
#[test]
fn an_unmarked_foreign_install_moves_aside_by_its_printed_commands() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let files = unrecorded_service_files(&machine.0);
    machine.service_stopped();
    let (listener, server) = quiet_server();
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::InstallConflict)
    );
    assert!(agent.join("node-identity").exists());
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_ok()));
    follow_manual_steps(&machine.0);
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
    TEST_SERVER_CHECK.set(None);
    let kept = kept_folder(&machine.0);
    assert!(root_only(&kept));
    assert!(
        kept.join("var/lib/infraternal/agent/node-identity")
            .exists()
    );
    assert_eq!(
        fs::read(kept.join("etc/systemd/system/infraternal-agent.service")).unwrap(),
        own_unit().as_bytes()
    );
    assert!(
        fs::symlink_metadata(
            kept.join("etc/systemd/system/multi-user.target.wants/infraternal-agent.service")
        )
        .is_ok()
    );
    assert!(
        files[..2]
            .iter()
            .all(|file| fs::symlink_metadata(file).is_err())
    );
}

/// D545: only the service files are left, with no
/// `/var/lib/infraternal`. The preflight refuses with the commands, which move them aside, and
/// `up` goes on. With nothing left at all, it goes on at once.
#[test]
fn service_files_without_a_data_folder_move_aside_by_their_commands() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    folders(&machine.0.join("var/lib"));
    machine.service_stopped();
    let (listener, server) = quiet_server();
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable)
    );
    let files = unrecorded_service_files(&machine.0);
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::InstallConflict)
    );
    // The refusal is the one with the commands, from the preflight's first check, and not
    // a later check's that names the unit without them (r13e survivor).
    let Err(refused) = super::install::preflight(&machine.0, nix::unistd::geteuid().as_raw())
    else {
        panic!("the preflight accepted service files up didn't make");
    };
    assert!(
        refused.to_string().starts_with(
            "This device has an infraternal agent install that infraternal up didn't make"
        ),
        "{refused}"
    );
    follow_manual_steps(&machine.0);
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable)
    );
    TEST_SERVER_CHECK.set(None);
    assert!(
        files[..2]
            .iter()
            .all(|file| fs::symlink_metadata(file).is_err())
    );
    assert!(!machine.0.join("var/lib/infraternal").exists());
}

/// Orch on r13c: a `/usr/local/bin/infraternal` that isn't `up`'s own link is infraternal-
/// shaped, so the preflight prints exact commands for it too; followed as printed, they move it
/// into a root-only kept folder and `up` goes on.
#[test]
fn a_command_on_the_path_up_didnt_link_moves_aside_by_its_commands() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    folders(&machine.0.join("var/lib"));
    folders(&machine.0.join("usr/local/bin"));
    let local = machine.0.join("usr/local/bin/infraternal");
    crate::test_executable::write(&local, "#!/bin/sh\n", 0o755);
    machine.service_stopped();
    let (listener, server) = quiet_server();
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::InstallConflict)
    );
    assert!(local.exists());
    follow_manual_steps(&machine.0);
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
    TEST_SERVER_CHECK.set(None);
    assert!(fs::symlink_metadata(&local).is_err());
    let kept = kept_folder(&machine.0);
    assert!(root_only(&kept));
    assert!(kept.join("usr/local/bin/infraternal").exists());
}

/// Orch + JU5 on r13d: on a server device `/usr/local/bin/infraternal` is the server's
/// published CLI, a root link to `RELEASE_CLI_IMAGE`. `up` neither refuses nor moves it: no
/// commands are printed and the preflight passes.
#[test]
fn a_servers_published_command_is_kept() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    folders(&machine.0.join("var/lib"));
    folders(&machine.0.join("usr/local/bin"));
    super::install::place_release_image(&machine.0);
    let local = machine.0.join("usr/local/bin/infraternal");
    std::os::unix::fs::symlink(super::RELEASE_CLI_IMAGE, &local).unwrap();
    machine.service_stopped();
    assert_eq!(
        super::install::manual_steps_now(&machine.0, nix::unistd::geteuid().as_raw()).unwrap(),
        None
    );
    let (listener, server) = quiet_server();
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable),
        "the preflight refused the server's command"
    );
    TEST_SERVER_CHECK.set(None);
    assert_eq!(
        fs::read_link(&local).unwrap(),
        Path::new(super::RELEASE_CLI_IMAGE)
    );
}

/// A set aside checks the agent folder itself first. One that others may
/// change, or a link in its place, is refused, and nothing moves.
#[test]
fn a_set_aside_refuses_an_agent_folder_it_cannot_vouch_for() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = orphaned(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    machine.service_stopped();
    let (listener, server) = quiet_server();
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::LocalState)
    );
    assert!(agent.join("node-identity").exists());
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).unwrap();
    let elsewhere = machine.0.join("elsewhere");
    fs::rename(&agent, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &agent).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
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

/// A set aside names every `retired-<n>` the pending join keeps, so one
/// an earlier run left is never lost from view; the new one is the next number.
#[test]
fn a_set_aside_names_every_place_it_keeps() {
    let machine = Substitute::new(true);
    let join = orphaned(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    machine.service_stopped();
    let earlier = join.join("retired-1");
    fs::DirBuilder::new().mode(0o700).create(&earlier).unwrap();
    fs::write(earlier.join("unit"), "kept").unwrap();
    let owner = nix::unistd::geteuid().as_raw();
    let done =
        super::install::set_aside::set_aside(&machine.0, owner, &machine.0.join("tools/systemctl"))
            .unwrap()
            .unwrap();
    assert_eq!(done.retired, join.join("retired-2"));
    assert_eq!(done.kept, [earlier.clone(), join.join("retired-2")]);
    assert!(join.join("retired-2/agent/node-identity").exists());
    assert!(!agent.exists());
    let text = super::link_flow::kept_text(&done.kept, &done.retired).unwrap();
    assert!(text.contains(&earlier.display().to_string()), "{text}");
    assert!(
        text.contains(&join.join("retired-2").display().to_string()),
        "{text}"
    );
    assert_eq!(
        super::link_flow::kept_text(&done.kept[1..], &done.retired),
        None
    );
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

/// A unit is `up`'s own only when its bytes are exactly a unit `up`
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

/// A drop-in folder for the agent's unit can change what it runs, so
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
        up_without_contact_at(&listener, &server),
        Err(Failure::InstallConflict)
    );
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_ok()));
    assert!(agent.join("node-identity").exists());
    // D545: the printed commands, as printed, then the same `up` goes on.
    follow_manual_steps(&machine.0);
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable)
    );
    TEST_SERVER_CHECK.set(None);
    let kept = kept_folder(&machine.0);
    assert!(
        kept.join("var/lib/infraternal/agent/node-identity")
            .exists()
    );
    assert!(
        kept.join("etc/systemd/system/infraternal-agent.service.d/override.conf")
            .exists()
    );
}

/// A drop-in for the agent's unit, left with no unit file beside it,
/// would apply to the unit `up` is about to write. The preflight refuses it with the commands
/// that move it aside (D545); run as printed, that refusal is gone, and each refusal keeps its
/// file in a kept folder of its own.
#[test]
fn an_orphaned_drop_in_is_refused_before_anything_is_installed() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    folders(&machine.0.join("var/lib"));
    for (number, folder) in [
        "etc/systemd/system",
        "run/systemd/system",
        "usr/lib/systemd/system",
    ]
    .into_iter()
    .enumerate()
    {
        let drop_in = machine.0.join(folder).join("infraternal-agent.service.d");
        folders(&drop_in);
        fs::write(drop_in.join("override.conf"), "[Service]\nUser=nobody\n").unwrap();
        let (listener, server) = quiet_server();
        assert_eq!(
            up_without_contact_at(&listener, &server),
            Err(Failure::InstallConflict),
            "{folder}"
        );
        follow_manual_steps(&machine.0);
        TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
        assert_eq!(
            up_without_contact_at(&listener, &server),
            Err(Failure::Unreachable),
            "{folder}: past the preflight to the server check"
        );
        TEST_SERVER_CHECK.set(None);
        let kept = machine
            .0
            .join(format!("var/lib/infraternal-kept-{}", number + 1));
        assert!(
            kept.join(folder)
                .join("infraternal-agent.service.d/override.conf")
                .exists(),
            "{folder}"
        );
    }
}

/// A set aside refused for something other than a running service says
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

/// An enablement link at the agent's name that points somewhere else is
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
    );
    assert!(
        matches!(&refused, Err(super::install::set_aside::Refused::UnknownUnit(path)) if *path == files[1]),
        "{refused:?}"
    );
    assert!(files.iter().all(|file| fs::symlink_metadata(file).is_ok()));
}

/// Before a recovery reads the pending join or a set aside moves
/// anything, every folder from the root down is checked. An install folder others may write
/// to, or a pending join that is a link to a folder elsewhere, is refused, and nothing moves.
#[test]
fn a_set_aside_refuses_folders_above_it_that_others_could_change() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = orphaned(&machine.0);
    let base = machine.0.join("var/lib/infraternal");
    let agent = base.join("agent");
    machine.service_stopped();
    let (listener, server) = quiet_server();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o771)).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::LocalState)
    );
    assert!(agent.join("node-identity").exists());
    assert!(!join.join("retired-1").exists());
    fs::set_permissions(&base, fs::Permissions::from_mode(0o711)).unwrap();
    let elsewhere = machine.0.join("elsewhere");
    fs::rename(&join, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &join).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::LocalState)
    );
    assert!(agent.join("node-identity").exists());
    assert!(elsewhere.join("settling").exists());
    assert!(!elsewhere.join("retired-1").exists());
}

/// `up --start-over` run as a person. `up` itself moves
/// nothing: it asks sudo once, for the program it was started from, and the root helper does
/// the set aside of this join's own agent folder.
#[test]
fn a_set_aside_asks_sudo_once_and_the_helper_moves_the_install() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = orphaned(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    machine.service_stopped();
    let program = machine.0.join("tools/infraternal");
    let (listener, server) = quiet_server();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Unreachable),
        "the helper stops past its set aside and preflight"
    );
    let runs = machine.sudo_runs();
    assert_eq!(runs.lines().count(), 1, "one sudo: {runs}");
    assert!(
        runs.starts_with(&format!("-- {} __up-system ", program.display())),
        "sudo ran the program up was started from: {runs}"
    );
    assert!(join.join("retired-1/agent/node-identity").exists());
    assert!(!agent.exists());
}

/// `up` asks for administrator access only to run a program
/// that only root or the person can change, on a path only they can change (here the
/// substitute machine's owner and the person are this test's account). A folder above it
/// others may write to, even a sticky one, a
/// link on the way, or a program its group may write are refused, and sudo is never asked.
/// The printed way out is the install command into the person's home folder, never a copy
/// of the refused file; the program it leaves there runs (not
/// `/usr/local/bin`, whose `infraternal` the install's preflight refuses).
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
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    assert_eq!(machine.sudo_runs(), "");
    // The program itself writable by its group: refused the same way.
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    assert_eq!(machine.sudo_runs(), "");
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    // A sticky folder others may write to, as a shared temporary folder is.
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
    // A link on the way.
    let linked = machine.0.join("linked");
    std::os::unix::fs::symlink(&shared, &linked).unwrap();
    super::TEST_EXECUTABLE.set(Some(linked.join("infraternal")));
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
    );
    assert_eq!(machine.sudo_runs(), "");
    // The printed way out is the install commands, joined by `&&`, which save a fresh,
    // verified copy in a new folder only the person can open, and then print its path; never
    // a copy of the refused file, whose path it doesn't print.
    let step = super::fresh_copy_step();
    let mut commands = super::FRESH_COPY_COMMANDS.to_vec();
    commands.push(super::fresh_copy_run(false));
    assert_eq!(
        step,
        format!(
            "Get a fresh copy, which the installer checks, in a new folder only you can open. These commands stop at the first one that fails, and the last one says what to run:\n\n  {}\n",
            commands.join(" &&\n  ")
        )
    );
    assert!(!step.contains(&program.display().to_string()), "{step}");
    assert!(!step.contains("cp "), "{step}");
    // What the install commands leave (this test can't download): a program in a new folder
    // only the person can open, in their home, which `up` then runs.
    let home = machine.0.join("home/person");
    folders(&home);
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let fresh = home.join("infraternal.Ab3dE9");
    folders(&fresh);
    fs::set_permissions(&fresh, fs::Permissions::from_mode(0o700)).unwrap();
    crate::test_executable::write(&fresh.join("infraternal"), "#!/bin/sh\n", 0o755);
    super::TEST_EXECUTABLE.set(Some(fresh.join("infraternal")));
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Unreachable),
        "the helper ran and went on past its preflight"
    );
    let runs = machine.sudo_runs();
    assert_eq!(runs.lines().count(), 1, "{runs}");
    assert!(
        runs.starts_with(&format!(
            "-- {} __up-system ",
            fresh.join("infraternal").display()
        )),
        "{runs}"
    );
}

/// With no test substitute, the program `up` checks before it asks sudo
/// must be the very file this process runs (same device and inode). This test binary, linked
/// under a root-only path, passes; a byte-for-byte copy of it at that path is refused.
#[test]
fn the_program_checked_is_the_one_this_process_runs() {
    // Beside this test binary, so the hard link below stays on one device.
    let running = fs::read_link("/proc/self/exe").unwrap();
    let machine = Substitute::new_in(running.parent().unwrap(), false);
    super::TEST_EXECUTABLE.set(None);
    let local_bin = machine.0.join("usr/local/bin");
    folders(&local_bin);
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

/// Orch on r13 (#901): the program the install script leaves in the person's
/// own home folder is run as root, since only root and the person can change it. A folder
/// on the way owned by a third account, or one its group may write, is refused.
#[test]
fn a_program_in_the_persons_own_folder_is_run() {
    // Beside this test binary, so the hard link below stays on one device.
    let running = fs::read_link("/proc/self/exe").unwrap();
    let machine = Substitute::new_in(running.parent().unwrap(), false);
    super::TEST_EXECUTABLE.set(None);
    let home = machine.0.join("home/person");
    folders(&home);
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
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

/// `server init` names a program in its closing `up` command only when `up` run by that
/// account would take it: the same walk as [`super::trusted_image`], asked ahead of time
/// (#1123). A program a third account's folders hold, or one under a group-writable home,
/// gets no name.
#[cfg(feature = "plugin-server")]
#[test]
fn server_init_names_only_a_program_up_takes() {
    let running = fs::read_link("/proc/self/exe").unwrap();
    let machine = Substitute::new_in(running.parent().unwrap(), false);
    let home = machine.0.join("home/person");
    folders(&home);
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let program = home.join("infraternal");
    fs::hard_link(&running, &program).unwrap();
    let mode = fs::metadata(&program).unwrap().permissions().mode() & 0o7777;
    fs::set_permissions(&program, fs::Permissions::from_mode(mode & !0o022)).unwrap();
    super::TEST_EXECUTABLE.set(Some(program.clone()));
    // Root stands in as an account that owns nothing here, as in the test above.
    let person = nix::unistd::geteuid().as_raw();
    let mut at = machine_at(&machine.0, false);
    at.owner = person.wrapping_add(1);
    TEST_MACHINE.set(Some(at));
    assert_eq!(super::program_for(person), Some(program.clone()));
    assert_eq!(super::program_for(person.wrapping_add(2)), None);
    fs::set_permissions(&home, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(super::program_for(person), None);
    super::TEST_EXECUTABLE.set(None);
}

/// The root helper first checks that it is the very program `up` was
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

/// While one run owns the pending join (a link helper waiting for its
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
            super::link_flow::settle_check(&substitute, "https://mesh.example.org", start_over),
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

/// Case b: an install that committed and left only its settle marker. As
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

/// Leave a committed settle's marker in a private pending join folder under `root`, as a
/// settle whose `finish` never ran leaves it: the install's agent folder holds the identity
/// the settle moved there, and the marker names that identity's installation ID. Recovery
/// removes only a marker it proves is this install's (#801 L1), so the marker is a real one;
/// its digest is stale, as after a key rotation, and the ID alone proves it. A second call
/// reuses the identity already in the agent's folder.
fn leftover_marker(root: &Path) -> PathBuf {
    let join = root.join("var/lib/infraternal/join");
    let agent = root.join("var/lib/infraternal/agent");
    let installation = if let Some(installation) =
        infraternal_agent::node_identity::stored_installation(&agent).unwrap()
    {
        installation
    } else {
        let holder =
            crate::up_link_helper::fresh_holder(&join, "build-01".to_owned(), false).unwrap();
        let installation = uuid::Uuid::from_bytes(holder.offer().installation_id.0);
        drop(holder);
        fs::rename(join.join("node-identity"), agent.join("node-identity")).unwrap();
        installation
    };
    if fs::symlink_metadata(&join).is_err() {
        fs::DirBuilder::new().mode(0o700).create(&join).unwrap();
    }
    crate::up_link_helper::write_marker(
        &join,
        &[[7; 32].as_slice(), installation.as_bytes().as_slice()].concat(),
    );
    join
}

/// A device committed to another server, or with no enrollment, has not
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
/// there is no enrollment.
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
/// link, and the settle check takes the typed server with or without it (#901).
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
            super::link_flow::settle_check(&substitute, typed, false),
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

/// A marker an older build wrote (#801 L1) holds the settle digest alone, 32 bytes, with no
/// installation ID. Beside a committed install whose identity still has that digest,
/// recovery proves it by the digest and clears it, and the device is already joined.
#[test]
fn a_digest_only_marker_beside_a_committed_install_is_cleared() {
    let machine = Substitute::new(true);
    let substitute = Machine::this();
    super::install::committed_install(&machine.0, Some("https://mesh.example.org"));
    let join = machine.0.join("var/lib/infraternal/join");
    let holder = crate::up_link_helper::fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    let digest = crate::up_link_helper::settle_digest(holder.offer());
    drop(holder);
    fs::rename(
        join.join("node-identity"),
        machine.0.join("var/lib/infraternal/agent/node-identity"),
    )
    .unwrap();
    crate::up_link_helper::write_marker(&join, &digest);
    assert_eq!(fs::read(join.join("settling")).unwrap().len(), 32);
    assert_eq!(
        super::link_flow::settle_check(&substitute, "https://mesh.example.org", false),
        Ok(true)
    );
    assert!(!join.exists(), "the digest-only marker stayed");
}

/// The root helper's answer to the settle check names the device joined only to the server
/// it was asked about; the marker goes either way.
#[test]
fn the_settle_check_says_joined_only_for_the_enrolled_server() {
    let machine = Substitute::new(true);
    let substitute = Machine::this();
    super::install::committed_install(&machine.0, Some("https://mesh.example.org"));
    let join = leftover_marker(&machine.0);
    assert_eq!(
        super::link_flow::settle_check(&substitute, "https://other.example.org", false),
        Ok(false)
    );
    assert!(!join.exists());
    leftover_marker(&machine.0);
    assert_eq!(
        super::link_flow::settle_check(&substitute, "https://mesh.example.org", false),
        Ok(true)
    );
}

/// The real service manager on a lane test VM (#901, D545, VM rows): the
/// unit proof, the set aside and the printed commands on `/`, against systemd itself. Every
/// command `up` prints is run exactly as printed by the person who ran sudo (`$SUDO_USER`,
/// through `runuser`), never as root and never by the test's own hand, and then the install's
/// preflight must pass: a step refused again when followed is a red row (orch on r13).
///
/// 1. A unit `up` didn't write: named, never moved; its commands move it; preflight passes.
/// 2. `up`'s own unit with a drop-in that overrides its command: the drop-in is named; the
///    commands move both; preflight passes. Without the drop-in, systemd's own answers pass
///    the proof.
///
///    Row 2b, a drop-in for every service: one that only sets how a stop failure ends passes;
///    one that preloads a library is named as shared (affects every service), never as a file
///    to move.
/// 3. `up`'s own install with its service running: refused as install files, nothing moved;
///    its commands stop the service and move it all; preflight passes.
/// 4. This join's own agent folder with the service running (a transient unit): refused as
///    running; the printed stop, as printed; then the set aside moves the folder.
/// 5. A `/usr/local/bin/infraternal` that isn't `up`'s link (orch on r13c): its commands move
///    it; preflight passes.
/// 6. An agent unit a package would own, in /usr/lib/systemd/system: the preflight names the
///    file and whose call it is, with no command (orch on r13c).
///
/// Run only on a throwaway VM with no infraternal install, as root through sudo from a
/// person's account, with `UP_REAL_SYSTEMD=1` and `--ignored`. It refuses to start if any
/// infraternal file is already there, and removes everything it made, kept folders too.
#[test]
#[ignore = "changes the real /etc/systemd and /var/lib; lane VM only"]
fn real_service_manager_rows() {
    use super::install::set_aside::{Refused, UnitProof, agent_unit_proof, set_aside};
    use crate::up_link::LinkRefusal;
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
            let _ = fs::remove_file("/usr/local/bin/infraternal");
            let _ = fs::remove_file("/usr/lib/systemd/system/infraternal-agent.service");
            for kept in kept_folders() {
                let _ = fs::remove_dir_all(kept);
            }
            let _ = std::process::Command::new(systemctl)
                .arg("daemon-reload")
                .status();
        }
    }
    /// Every `/var/lib/infraternal-kept-<n>` folder.
    fn kept_folders() -> Vec<PathBuf> {
        fs::read_dir("/var/lib").map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.path())
                    .filter(|path| {
                        path.file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| name.starts_with("infraternal-kept-"))
                    })
                    .collect()
            },
        )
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
    let packaged = Path::new("/usr/lib/systemd/system/infraternal-agent.service");
    for path in [
        shared,
        unit,
        wants,
        drop_in,
        base,
        Path::new("/usr/local/bin/infraternal"),
        packaged,
    ] {
        assert!(
            fs::symlink_metadata(path).is_err(),
            "{} is already there; use a VM with no infraternal install",
            path.display()
        );
    }
    assert!(kept_folders().is_empty(), "a kept folder is already there");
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
    // The commands `up` prints for what is there now, each run as printed by the person;
    // then the preflight must pass.
    let follow_printed = |row: &str| {
        let text = super::install::manual_steps_now(Path::new("/"), 0)
            .unwrap()
            .unwrap_or_else(|| panic!("{row}: no commands printed"));
        println!("{row}: {text}");
        // Pasted whole into one shell, as printed.
        let (_, commands) = text.split_once('\n').unwrap();
        as_person(commands);
        super::install::preflight(Path::new("/"), 0)
            .unwrap_or_else(|error| panic!("{row}: refused again after its commands: {error}"));
    };
    let untouched = |path: &Path| {
        assert!(fs::symlink_metadata(path).is_ok(), "{}", path.display());
    };

    // Row 1: a unit up didn't write is named and never moved; its commands move it.
    fs::write(unit, "[Service]\nExecStart=/bin/sleep 600\n").unwrap();
    run(&["daemon-reload"]);
    assert_eq!(
        agent_unit_proof(Path::new("/"), 0, systemctl).unwrap(),
        UnitProof::NotOurs(unit.to_owned())
    );
    let refused = set_aside(Path::new("/"), 0, systemctl);
    assert!(
        matches!(&refused, Err(Refused::UnknownUnit(path)) if path == unit),
        "{refused:?}"
    );
    untouched(unit);
    follow_printed("row 1");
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
    let refused = set_aside(Path::new("/"), 0, systemctl);
    assert!(
        matches!(&refused, Err(Refused::UnknownUnit(path)) if path == drop_in),
        "{refused:?}"
    );
    untouched(unit);
    untouched(drop_in);
    follow_printed("row 2");
    fs::write(unit, super::systemd_unit()).unwrap();
    run(&["daemon-reload"]);
    assert_eq!(
        agent_unit_proof(Path::new("/"), 0, systemctl).unwrap(),
        UnitProof::Ours,
        "systemd's own answers for up's unit pass the proof"
    );

    // Row 2b (#901): a drop-in for every service that only sets how a stop
    // failure ends passes; one that preloads a library into every service is named as
    // shared, never as a file of up's to move (P2-6).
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
    // The exact setting and the variable's name, never its value, whose
    // call it is, and no command (orch on r13c).
    let UnitProof::Shared(text) = &proof else {
        unreachable!()
    };
    assert!(text.contains("Environment set to LD_PRELOAD=…"), "{text}");
    assert!(!text.contains("/opt/x.so"), "{text}");
    super::install::assert_no_command(text);
    let refused = set_aside(Path::new("/"), 0, systemctl);
    assert!(matches!(&refused, Err(Refused::Conflict(_))), "{refused:?}");
    untouched(unit);
    fs::remove_file(shared).unwrap();
    run(&["daemon-reload"]);

    // Row 3: up's own install with its service running is refused, nothing moved; its
    // commands stop the service and move it all aside.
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
    let refused = set_aside(Path::new("/"), 0, systemctl);
    assert!(matches!(refused, Err(Refused::Installed)), "{refused:?}");
    untouched(unit);
    untouched(wants);
    untouched(&base.join("agent"));
    follow_printed("row 3");
    let active = std::process::Command::new(systemctl)
        .args(["is-active", "--quiet", "infraternal-agent.service"])
        .status()
        .unwrap();
    assert!(!active.success(), "the printed stop stopped the service");
    assert!(fs::symlink_metadata(unit).is_err());
    assert!(fs::symlink_metadata(wants).is_err());
    assert!(fs::symlink_metadata(base.join("agent")).is_err());

    // Row 4: this join's own agent folder while the service runs (a transient unit, so no
    // install file is in the way): refused as running; the printed stop, run as printed by
    // the person; then the set aside moves the folder.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(base.join("agent"))
        .unwrap();
    let status = std::process::Command::new("systemd-run")
        .args(["--unit=infraternal-agent.service", "/bin/sleep", "600"])
        .status()
        .unwrap();
    assert!(status.success(), "systemd-run");
    let refused = set_aside(Path::new("/"), 0, systemctl);
    assert!(matches!(refused, Err(Refused::Running)), "{refused:?}");
    untouched(&base.join("agent"));
    let stop = super::link_refusal_text(LinkRefusal::AgentRunning)
        .1
        .split_once("Stop it with ")
        .and_then(|(_, rest)| rest.split_once(", then"))
        .map(|(command, _)| command.to_owned())
        .unwrap();
    assert_eq!(stop, "sudo systemctl stop infraternal-agent.service");
    as_person(&stop);
    let done = set_aside(Path::new("/"), 0, systemctl).unwrap().unwrap();
    assert!(done.retired.join("agent").exists());
    assert!(fs::symlink_metadata(base.join("agent")).is_err());
    fs::remove_dir_all(base).unwrap();

    // Row 5: a command on the PATH that isn't up's link: its commands move it aside.
    let local = Path::new("/usr/local/bin/infraternal");
    crate::test_executable::write(local, "#!/bin/sh\n", 0o755);
    follow_printed("row 5");
    assert!(fs::symlink_metadata(local).is_err());

    // Row 6: an agent unit where a package would put it is named with whose call it is, and
    // no command.
    fs::write(packaged, "[Service]\nExecStart=/bin/sleep 600\n").unwrap();
    run(&["daemon-reload"]);
    let text = super::install::preflight(Path::new("/"), 0)
        .err()
        .unwrap_or_else(|| panic!("row 6: a packaged unit passed the preflight"))
        .to_string();
    println!("row 6: {text}");
    assert!(
        text.contains(&packaged.display().to_string()) && text.contains("your call"),
        "{text}"
    );
    super::install::assert_no_command(&text);
    fs::remove_file(packaged).unwrap();
    run(&["daemon-reload"]);
}

/// VM rows for the program `up` asks sudo to run (orch on r13, #901), run by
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

/// What `server init` for the server at `origin` concludes about the device at `root`, read
/// the way G2 reads it, with the journal owned by this test's account (the real installer
/// wrote it).
#[cfg(feature = "plugin-server")]
fn server_init_state(root: &Path, origin: &str) -> Option<super::server_device::State> {
    let owner = nix::unistd::geteuid().as_raw();
    super::server_device::settle(&super::server_device::read_facts_owned(
        root,
        owner,
        origin,
        || true,
    ))
}

/// How `server init` reads the end of `up <server> --json` that failed with `failure`: the
/// result `up`'s `fail_for` prints, rendered as JSON, without the `ok` and `error` fields
/// that `emit` stamps from the exit code (G2 reads neither on a failure). The process
/// itself is covered by `tests/up_json_for_server_init.rs`, for the no-terminal result.
#[cfg(feature = "plugin-server")]
fn server_init_reads(failure: Failure, server: &str) -> super::server_device::Ended {
    let stdout =
        crate::cli::output::render_json(&super::failure_result(failure, Some(server))).unwrap();
    super::server_device::read_end(false, stdout.as_bytes())
}

/// `--start-over` on a finished install, as `server init` would read `up`'s result for it:
/// its own state, never an unknown end, and its line ends with `up`'s own next step for that
/// server, the one that points at the commands `up` printed above (#901).
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_reads_an_installed_start_over_as_up_names_it() {
    let server = "https://example.org";
    let failure = Failure::Link(crate::up_link::LinkRefusal::InstalledStartOver);
    assert_eq!(
        server_init_reads(failure, server),
        super::server_device::Ended::InstalledStartOver
    );
    assert!(super::printed_steps(failure, server).is_some());
    let line = super::server_device::State::InstalledStartOver.text(Some(server));
    assert!(line.ends_with(super::INSTALLED_STEPS_NEXT), "{line}");
}

/// #901, case a, through the production dispatch: `server init` hands a
/// marked root (this join's own identity left in an agent folder no journal owns) to `up`
/// instead of calling it foreign; the real `up` recovers before its preflight and ends in
/// start over; `server init` reads that as start over, and the marker stays, so a re-run does
/// the same. Then the second command `server init` names, `up --start-over`, retires the
/// folder and gets past the preflight (the stubbed server check is the next step).
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_and_up_take_a_marked_root_to_start_over() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = orphaned(&machine.0);
    let (listener, server) = quiet_server();
    assert_eq!(
        server_init_state(&machine.0, &server),
        None,
        "server init must run up"
    );
    let failure = up_without_contact_at(&listener, &server).unwrap_err();
    assert_eq!(
        failure,
        Failure::Link(crate::up_link::LinkRefusal::StartOver)
    );
    assert_eq!(
        server_init_reads(failure, &server),
        super::server_device::Ended::StartOver
    );
    assert!(join.join("settling").exists());
    assert_eq!(
        server_init_state(&machine.0, &server),
        None,
        "a re-run runs up again"
    );
    // The second command needs proof the old service has stopped (#901).
    machine.service_stopped();
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Unreachable),
        "start over stopped before the server check"
    );
    assert!(!machine.0.join("var/lib/infraternal/agent").exists());
    assert!(root_only(&join.join("retired-1/agent")));
    assert!(join.join("retired-1/agent/node-identity").exists());
    // As root, the ordinary runs ask no one; `--start-over` hands its join to the root helper
    // once, as `up` always does for it (`up_with_flags` puts that helper in `sudo`'s place).
    let runs = machine.sudo_runs();
    assert_eq!(runs.lines().count(), 1, "{runs}");
    assert!(runs.contains("__up-system"), "{runs}");
}

/// #901, case b, through the production dispatch: a committed install (written
/// by the real installer) whose settle marker was left behind. `server init` hands it to
/// `up`; the real `up` ends calmly with success, not the existing-install refusal; and
/// `server init` then reads the device as joined.
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_and_up_take_a_committed_leftover_marker_to_joined() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let (listener, server) = quiet_server();
    super::install::committed_install(&machine.0, Some(&server));
    fs::create_dir_all(machine.0.join("var/lib/infraternal/agent/node-identity")).unwrap();
    let join = leftover_marker(&machine.0);
    assert_eq!(
        server_init_state(&machine.0, &server),
        None,
        "server init must run up"
    );
    assert_eq!(up_without_contact_at(&listener, &server), Ok(()));
    assert!(!join.exists(), "the leftover marker stayed");
    assert_eq!(
        server_init_state(&machine.0, &server),
        Some(super::server_device::State::Joined)
    );
    assert_eq!(machine.sudo_runs(), "");
}

/// #901, G2 side: a committed install is joined only to the server its
/// enrollment names, read through `up`'s own reader. Another server's enrollment is
/// `other_server` and no enrollment is unhealthy, never joined.
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_says_joined_only_for_the_enrolled_server() {
    let here = "https://server.example.org";
    let cases = [
        (Some(here), super::server_device::State::Joined),
        // The roster's canonical form drops a trailing dot, on both sides (#901).
        (
            Some("https://Server.example.org.:443"),
            super::server_device::State::Joined,
        ),
        (
            Some("https://other.example.org"),
            super::server_device::State::OtherServer,
        ),
        (None, super::server_device::State::Unhealthy),
    ];
    for (enrolled, expected) in cases {
        let machine = Substitute::new(true);
        super::install::committed_install(&machine.0, enrolled);
        fs::create_dir_all(machine.0.join("var/lib/infraternal/agent/node-identity")).unwrap();
        assert_eq!(
            server_init_state(&machine.0, here),
            Some(expected),
            "{enrolled:?}"
        );
    }
}

/// A person at `server init`'s terminal who only reads: every line said to them, in order.
#[cfg(feature = "plugin-server")]
struct Reader(Vec<String>);

#[cfg(feature = "plugin-server")]
impl super::server_device::Person for Reader {
    fn enter(&mut self, line: &str) -> bool {
        self.0.push(line.to_owned());
        false
    }

    fn say(&mut self, line: &str) {
        self.0.push(line.to_owned());
    }
}

/// The commands `server init` prints above its foreign line, as setup itself works them out
/// and says them at the terminal (`server_device::opened`, the same read that judged the
/// state), and the line itself: `up`'s own commands for what is there now, then `up` with no
/// flag (D545). Returns the commands' text, exactly as the person was shown it.
#[cfg(feature = "plugin-server")]
fn printed_foreign_steps(root: &Path, server: &str) -> String {
    let mut reader = Reader(Vec::new());
    let state = super::server_device::opened(
        &mut reader,
        root,
        nix::unistd::geteuid().as_raw(),
        server,
        || true,
    );
    assert_eq!(state, Some(super::server_device::State::Foreign));
    let [steps] = <[String; 1]>::try_from(reader.0)
        .expect("setup says up's commands, and only them, above its foreign line");
    // The same commands `up` itself prints for what is there now (D545).
    assert_eq!(
        super::install::manual_steps_now(root, nix::unistd::geteuid().as_raw()).unwrap(),
        Some(steps.clone())
    );
    let line = super::server_device::State::Foreign.text(Some(server));
    assert!(
        line.ends_with(&format!("then run sudo infraternal up {server}.")),
        "{line}"
    );
    assert!(!line.contains("--"), "{line}");
    steps
}

/// #901, D545, through the production dispatch: a marked root whose
/// agent folder this join didn't make goes from `server init` to `up`, whose root recovery
/// refuses, moves nothing and prints its commands, even with `--start-over`; `server init`
/// reads that as foreign, whose line says to run those commands, then `up --start-over`, as
/// the commands `up` printed for it (run without the flag) say (#901). Run as
/// printed, they move the folder, whole, into a root-only kept folder, and `up --start-over`
/// then goes on past the preflight. Only the `--start-over` run asks sudo, for the root helper.
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_and_up_take_a_foreign_agent_folder_through_the_printed_steps() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let join = marked(&machine.0);
    let (listener, server) = quiet_server();
    assert_eq!(server_init_state(&machine.0, &server), None);
    machine.service_stopped();
    for flags in [super::LinkFlags::default(), starting_over()] {
        let failure = up_with_flags(&listener, &server, flags).unwrap_err();
        assert_eq!(
            failure,
            Failure::Link(crate::up_link::LinkRefusal::ForeignAgentFolder)
        );
        assert_eq!(
            server_init_reads(failure, &server),
            super::server_device::Ended::ForeignAgent
        );
    }
    let runs = machine.sudo_runs();
    assert_eq!(runs.lines().count(), 1, "{runs}");
    assert!(runs.contains(" __up-system "), "{runs}");
    let agent = machine.0.join("var/lib/infraternal/agent");
    assert!(agent.join("node-identity").exists());
    assert!(join.join("settling").exists());
    let line = super::server_device::State::ForeignSettle.text(Some(server.as_str()));
    assert!(
        line.ends_with(&format!(
            "then run sudo infraternal up {server} --start-over."
        )),
        "{line}"
    );
    // What `up` prints when `server init` runs it, without --start-over: its settle's
    // recovery prints the commands on standard error, which the person sees above the line.
    let printed = up_cli(&machine, &listener, &["up", &server]);
    let steps = printed_steps(&printed.stderr);
    assert!(steps.contains(&agent.display().to_string()), "{steps}");
    assert!(
        steps.contains("then run the same infraternal up command again with --start-over:"),
        "{steps}"
    );
    follow_steps(&machine.0, &steps);
    assert!(!agent.exists());
    let kept = kept_folder(&machine.0);
    assert!(root_only(&kept));
    assert!(
        kept.join("var/lib/infraternal/agent/node-identity")
            .exists()
    );
    // The line's `up`: without --start-over it is the start-over refusal (why the line names
    // the flag), and as printed it goes on past the preflight.
    assert_eq!(
        up_with_flags(&listener, &server, super::LinkFlags::default()),
        Err(Failure::Link(crate::up_link::LinkRefusal::StartOver))
    );
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, starting_over()),
        Err(Failure::Unreachable),
        "the retry as printed was refused"
    );
    TEST_SERVER_CHECK.set(None);
}

/// #901, D545: what another install left with no marker and no journal, `up`'s
/// own unit included, is foreign to `server init`, which prints `up`'s commands for it and
/// then `up`. Run exactly as printed, the commands move the folder and the service files into
/// a root-only kept folder, setup then hands the computer to `up`, and that `up` goes on
/// past the preflight.
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_and_up_take_an_unmarked_foreign_install_through_the_printed_steps() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let files = unrecorded_service_files(&machine.0);
    let (listener, server) = quiet_server();
    assert_eq!(
        server_init_state(&machine.0, &server),
        Some(super::server_device::State::Foreign)
    );
    let steps = printed_foreign_steps(&machine.0, &server);
    assert!(
        steps.contains("sudo systemctl stop infraternal-agent.service"),
        "{steps}"
    );
    machine.service_stopped();
    follow_manual_steps(&machine.0);
    assert_eq!(
        server_init_state(&machine.0, &server),
        None,
        "setup runs up"
    );
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
    TEST_SERVER_CHECK.set(None);
    assert!(!agent.exists());
    assert!(
        files[..2]
            .iter()
            .all(|file| fs::symlink_metadata(file).is_err())
    );
    let kept = kept_folder(&machine.0);
    assert!(root_only(&kept));
    assert!(
        kept.join("var/lib/infraternal/agent/node-identity")
            .exists()
    );
}

/// #901, D545: an /etc unit `up` didn't write is foreign like the rest; `up`'s
/// commands name it with everything else, and `server init` prints them. Run as printed, they
/// keep its bytes unchanged in the kept folder, and `up` goes on.
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_and_up_take_a_foreign_unit_through_the_printed_steps() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    let files = unrecorded_service_files(&machine.0);
    let theirs = "[Service]\nExecStart=/opt/other/agent\n";
    fs::write(&files[0], theirs).unwrap();
    let (listener, server) = quiet_server();
    assert_eq!(
        server_init_state(&machine.0, &server),
        Some(super::server_device::State::Foreign)
    );
    let steps = printed_foreign_steps(&machine.0, &server);
    assert!(steps.contains(&files[0].display().to_string()), "{steps}");
    machine.service_stopped();
    follow_manual_steps(&machine.0);
    assert_eq!(server_init_state(&machine.0, &server), None);
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
    TEST_SERVER_CHECK.set(None);
    let kept = kept_folder(&machine.0);
    assert_eq!(
        fs::read_to_string(kept.join("etc/systemd/system/infraternal-agent.service")).unwrap(),
        theirs
    );
}

/// #901, D545: a drop-in for the agent's unit makes the install foreign
/// and is moved by `up`'s commands with it. A drop-in for every service (`service.d`) that only
/// sets `TimeoutStopFailureMode`, as some distributions ship, is never named or moved: the
/// commands leave it where it is and `up` goes on. (Under a scratch root `up` reads the files
/// only; what the service manager itself would run is asked on a real root, in slice a's
/// device rows.)
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_moves_a_drop_in_and_leaves_a_shared_one() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    installed(&machine.0);
    let agent = machine.0.join("var/lib/infraternal/agent");
    fs::create_dir(agent.join("node-identity")).unwrap();
    unrecorded_service_files(&machine.0);
    let drop_in = machine
        .0
        .join("etc/systemd/system/infraternal-agent.service.d");
    folders(&drop_in);
    fs::write(
        drop_in.join("override.conf"),
        "[Service]\nExecStart=\nExecStart=/opt/other/agent\n",
    )
    .unwrap();
    let every_service = machine.0.join("etc/systemd/system/service.d");
    folders(&every_service);
    let shared = every_service.join("10-timeout-abort.conf");
    fs::write(&shared, "[Service]\nTimeoutStopFailureMode=abort\n").unwrap();
    let (listener, server) = quiet_server();
    assert_eq!(
        server_init_state(&machine.0, &server),
        Some(super::server_device::State::Foreign)
    );
    let steps = printed_foreign_steps(&machine.0, &server);
    assert!(steps.contains(&drop_in.display().to_string()), "{steps}");
    assert!(!steps.contains("service.d/"), "{steps}");
    assert!(
        !steps.contains(&every_service.display().to_string()),
        "{steps}"
    );
    machine.service_stopped();
    follow_manual_steps(&machine.0);
    assert_eq!(server_init_state(&machine.0, &server), None);
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
    TEST_SERVER_CHECK.set(None);
    let kept = kept_folder(&machine.0);
    assert!(
        kept.join("etc/systemd/system/infraternal-agent.service.d/override.conf")
            .exists()
    );
    assert!(
        shared.exists(),
        "a drop-in for every service is never moved"
    );
}

/// #901, D545: a drop-in for the agent's unit with no unit file beside it is
/// foreign on its own. `server init` prints `up`'s command for it, never "run up" alone (which
/// would only refuse again); run as printed, it is kept and `up` goes on.
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_and_up_take_a_lone_drop_in_through_the_printed_steps() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let drop_in = machine
        .0
        .join("etc/systemd/system/infraternal-agent.service.d");
    folders(&drop_in);
    fs::write(drop_in.join("override.conf"), "[Service]\nUser=nobody\n").unwrap();
    // Every system has /var/lib; the printed commands make the kept folder inside it.
    folders(&machine.0.join("var/lib"));
    let (listener, server) = quiet_server();
    assert_eq!(
        server_init_state(&machine.0, &server),
        Some(super::server_device::State::Foreign)
    );
    machine.service_stopped();
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::InstallConflict)
    );
    let steps = printed_foreign_steps(&machine.0, &server);
    assert!(steps.contains(&drop_in.display().to_string()), "{steps}");
    follow_manual_steps(&machine.0);
    assert_eq!(server_init_state(&machine.0, &server), None);
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
    TEST_SERVER_CHECK.set(None);
    assert!(
        kept_folder(&machine.0)
            .join("etc/systemd/system/infraternal-agent.service.d/override.conf")
            .exists()
    );
}

/// #901: an agent unit a package put in /usr/lib is the package's.
/// With nothing for `up`'s commands to move, `server init` names it with no command, `up`
/// refuses it, and once the package's tool has removed it `server init` hands the computer to
/// `up`, which goes past the preflight.
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_and_up_leave_a_packaged_agent_to_its_tool() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let units = machine.0.join("usr/lib/systemd/system");
    folders(&units);
    let packaged = units.join("infraternal-agent.service");
    fs::write(
        &packaged,
        "[Service]\nExecStart=/usr/bin/infraternal agent run\n",
    )
    .unwrap();
    let (listener, server) = quiet_server();
    let state = super::server_device::State::PackagedAgent;
    assert_eq!(server_init_state(&machine.0, &server), Some(state));
    super::install::assert_no_command(&state.text(Some(server.as_str())));
    machine.service_stopped();
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::InstallConflict)
    );
    assert!(packaged.exists());
    // The package's tool removes its unit; then the printed command runs.
    fs::remove_file(&packaged).unwrap();
    assert_eq!(server_init_state(&machine.0, &server), None);
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_with_flags(&listener, &server, super::LinkFlags::default()),
        Err(Failure::Unreachable),
        "the preflight still refused"
    );
}

/// #901, G2 side: on the computer a system server runs on, the server's data
/// sits in the shared base and `/usr/local/bin/infraternal` is its published CLI, a root link
/// to a proven `RELEASE_CLI_IMAGE`. `server init` sees nothing foreign there and hands the
/// computer to `up`; `up` prints no command, gets past its preflight (the stubbed server check
/// is the next step) and leaves the link exactly as it was.
#[test]
#[cfg(feature = "plugin-server")]
fn server_init_and_up_keep_the_servers_published_command() {
    let machine = Substitute::new(true);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let base = machine.0.join("var/lib/infraternal");
    folders(&base);
    // A system server's shared base is 0711 (docs/operations/deploy.md); `up` never repairs it.
    fs::set_permissions(&base, fs::Permissions::from_mode(0o711)).unwrap();
    fs::create_dir(base.join("server")).unwrap();
    fs::set_permissions(base.join("server"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(base.join("host-firewall-server.json"), b"{}").unwrap();
    fs::set_permissions(
        base.join("host-firewall-server.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    folders(&machine.0.join("usr/local/bin"));
    super::install::place_release_image(&machine.0);
    let local = machine.0.join("usr/local/bin/infraternal");
    std::os::unix::fs::symlink(super::RELEASE_CLI_IMAGE, &local).unwrap();
    let before = fs::symlink_metadata(&local).unwrap();
    machine.service_stopped();
    let (listener, server) = quiet_server();
    assert_eq!(server_init_state(&machine.0, &server), None);
    assert_eq!(
        super::install::manual_steps_now(&machine.0, nix::unistd::geteuid().as_raw()).unwrap(),
        None
    );
    TEST_SERVER_CHECK.set(Some(Err(Failure::Unreachable)));
    assert_eq!(
        up_without_contact_at(&listener, &server),
        Err(Failure::Unreachable),
        "the preflight refused the server's command or base"
    );
    TEST_SERVER_CHECK.set(None);
    let after = fs::symlink_metadata(&local).unwrap();
    assert_eq!(
        fs::read_link(&local).unwrap(),
        Path::new(super::RELEASE_CLI_IMAGE)
    );
    assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
    assert!(base.join("server").is_dir());
}

/// The refusal of a program another account can change prints, exactly: why, the sentence
/// that leads in, a blank line, the fresh-copy commands, and a blank line before whatever
/// `up` prints next (the `✗` result), so the commands stand alone and copy cleanly (#1122).
#[test]
fn the_untrusted_program_refusal_sets_its_commands_apart() {
    let printed = super::untrusted_program(std::path::Path::new("/home/person/infraternal"));
    let mut expected = String::from(
        "infraternal up: /home/person/infraternal can be changed by an account other than root or yours, so up won't ask for administrator access to run it. Get a fresh copy, which the installer checks, in a new folder only you can open. These commands stop at the first one that fails, and the last one says what to run:\n\n",
    );
    for command in super::FRESH_COPY_COMMANDS {
        expected.push_str(&["  ", command, " &&\n"].concat());
    }
    expected.push_str(&["  ", super::fresh_copy_run(false), "\n"].concat());
    // Printed with `eprintln!`, the text's own last line break plus that one's leave exactly
    // one blank line under the commands.
    assert_eq!(printed, expected);
}

/// Every printed recovery command downloads over HTTPS only: each `curl` line in the
/// ways out [`super::fresh_copy_step`], [`super::installed_start_over_steps`] and
/// [`super::installed_preflight_steps`] print must refuse any other scheme and any
/// redirect off HTTPS (#1080).
#[test]
fn every_printed_recovery_curl_forces_https() {
    super::TEST_ARCH.set(Some("x86_64"));
    let installed = Failure::Link(crate::up_link::LinkRefusal::InstalledStartOver);
    let printed = [
        super::fresh_copy_step(),
        super::printed_steps(installed, "https://infra.example.org").unwrap(),
        super::installed_preflight_steps(),
    ];
    super::TEST_ARCH.set(None);
    let mut curls = 0;
    for text in printed {
        for line in text.lines().map(str::trim_start) {
            if line.starts_with("curl ") {
                curls += 1;
                assert!(
                    line.starts_with(concat!(crate::printed_curl::curl_https!(), " ")),
                    "{line}"
                );
            }
        }
    }
    assert_eq!(
        curls, 3,
        "each printed way out must carry its download command"
    );
}
/// Read all bytes written to the slave side of a PTY until it closes (`EOF` or `EIO` on Linux).
fn read_pty_to_end(master: &mut fs::File) -> String {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        match io::Read::read(master, &mut chunk) {
            Ok(0) => break,
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            // Linux returns EIO once the last slave descriptor closes.
            Err(error) if error.raw_os_error() == Some(nix::libc::EIO) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => panic!("reading PTY stderr failed: {error}"),
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Run `infraternal <arguments>` in a child ([`preflight_cli_child`]) with a real PTY on
/// stderr so the privilege explainer prints when `Link::begin` is reached, and with the
/// requested `/remote/agent` preflight answer (`not_ready`, `ready`, or `unreachable`).
fn preflight_cli(
    machine: &Substitute,
    listener: &TcpListener,
    preflight: &str,
    arguments: &[&str],
) -> Printed {
    let tty = nix::pty::openpty(None, None).unwrap();
    let mut master = fs::File::from(tty.master);
    let slave = fs::File::from(tty.slave);
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "up::entry_tests::preflight_cli_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("UP_TEST_CLI_ROOT", &machine.0)
        .env("UP_TEST_PREFLIGHT", preflight)
        .env(
            "UP_TEST_CLI_ARGS",
            ["infraternal"]
                .iter()
                .chain(arguments)
                .copied()
                .collect::<Vec<_>>()
                .join("\n"),
        )
        // A PTY makes stderr a terminal, so the explainer prints, but the child must not
        // style its lines with ANSI escapes: tests assert plain text and JSON on stdout.
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(slave);
    let mut child = command.spawn().unwrap();
    drop(command);
    let stderr_reader = std::thread::spawn(move || read_pty_to_end(&mut master));
    let mut stdout = Vec::new();
    io::Read::read_to_end(&mut child.stdout.take().unwrap(), &mut stdout).unwrap();
    let status = child.wait().unwrap();
    let stderr = stderr_reader.join().unwrap();
    let printed = Printed {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr,
    };
    assert!(status.success(), "{printed}");
    assert!(
        printed.stdout.contains("test result: ok. 1 passed"),
        "{printed}"
    );
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "up contacted the server directly: {printed}"
    );
    printed
}

/// The child [`preflight_cli`] starts: runs `up` through the real command dispatch with a
/// healthy `/healthz`, a stand-in terminal, and the requested `/remote/agent` preflight
/// answer, using `helper-sudo` if `up` reaches `Link::begin`. Run alone it does nothing.
#[test]
#[ignore = "the command-line child of preflight_cli; the parent starts it with its environment"]
fn preflight_cli_child() {
    let (Some(root), Ok(preflight), Ok(arguments)) = (
        std::env::var_os("UP_TEST_CLI_ROOT"),
        std::env::var("UP_TEST_PREFLIGHT"),
        std::env::var("UP_TEST_CLI_ARGS"),
    ) else {
        return;
    };
    let root = PathBuf::from(root);
    super::TEST_EXECUTABLE.set(Some(root.join("tools/infraternal")));
    let mut machine = machine_at(&root, false);
    machine.sudo = vec![root.join("tools/helper-sudo")];
    TEST_MACHINE.set(Some(machine));
    TEST_SERVER_CHECK.set(Some(Ok(())));
    let answer = match preflight.as_str() {
        "not_ready" => Err(Failure::ServerNotReady),
        "ready" => Ok(()),
        "unreachable" => Err(Failure::Unreachable),
        other => panic!("unknown UP_TEST_PREFLIGHT value: {other}"),
    };
    super::link_flow::TEST_DEVICE_PREFLIGHT.set(Some(answer));
    super::link_flow::TEST_TERMINAL.set(Some(
        fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap(),
    ));
    let arguments = arguments.split('\n').collect::<Vec<_>>();
    let registry = crate::cli::actions::registry_for(Some("up")).unwrap();
    let matches = crate::cli::command_tree::build(&registry)
        .try_get_matches_from(arguments.iter().copied())
        .unwrap();
    let selected = crate::cli::command_tree::selected(&matches);
    let json = matches.get_flag("json");
    let _ = crate::dispatch_selected_action(&registry, &selected, json);
    TEST_MACHINE.set(None);
    TEST_SERVER_CHECK.set(None);
    super::link_flow::TEST_DEVICE_PREFLIGHT.set(None);
    super::link_flow::TEST_TERMINAL.set(None);
    super::TEST_EXECUTABLE.set(None);
}

/// #1078: when the server's device connections are not set up yet, `up` stops at the
/// read-only preflight before `Link::begin` prints the privilege explainer, starts `sudo`,
/// or prints "No system service was installed.". Both `--json` (the `server init` own-device
/// prompt path) and plain text show only the not-ready answer.
#[test]
fn server_not_ready_stops_before_sudo_and_explainer() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let (listener, server) = quiet_server();

    let json_run = preflight_cli(&machine, &listener, "not_ready", &["up", &server, "--json"]);
    assert_eq!(machine.sudo_runs(), "", "not-ready must not run sudo");
    for forbidden in [
        "No system service was installed.",
        "This device joins your server",
        "administrator",
        "sudo",
    ] {
        assert!(
            !json_run.stderr.contains(forbidden),
            "forbidden text {forbidden:?} reached stderr:\n{json_run}"
        );
    }
    // With `--nocapture` libtest writes the test name on the same line before the child's
    // JSON, so find the envelope by its own start anywhere in stdout.
    let start = json_run
        .stdout
        .find(r#"{"schema_version""#)
        .unwrap_or_else(|| panic!("no JSON envelope in stdout:\n{json_run}"));
    let json_line = json_run.stdout[start..]
        .lines()
        .next()
        .unwrap_or_else(|| panic!("empty JSON envelope in stdout:\n{json_run}"));
    let envelope: serde_json::Value = serde_json::from_str(json_line).unwrap();
    assert_eq!(envelope["ok"], false, "{json_line}");
    assert_eq!(
        envelope["data"]["device_connections"], "not_ready",
        "{json_line}"
    );
    #[cfg(feature = "plugin-server")]
    assert_eq!(
        super::server_device::read_end(false, json_line.as_bytes()),
        super::server_device::Ended::ServerNotReady
    );

    let text_run = preflight_cli(&machine, &listener, "not_ready", &["up", &server]);
    assert_eq!(machine.sudo_runs(), "", "not-ready must not run sudo");
    assert!(
        text_run.both().contains("isn't ready to add devices"),
        "{text_run}"
    );
    assert!(
        text_run.both().contains("Set up device connections"),
        "{text_run}"
    );
    for forbidden in [
        "No system service was installed.",
        "This device joins your server",
    ] {
        assert!(
            !text_run.stderr.contains(forbidden),
            "forbidden text {forbidden:?} reached stderr:\n{text_run}"
        );
    }
}

/// #1078: once the server's device connections are ready, `up` proceeds to the privilege
/// explainer and `sudo` helper unchanged.
#[test]
fn ready_server_runs_explainer_and_sudo_as_before() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let (listener, server) = quiet_server();

    let run = preflight_cli(&machine, &listener, "ready", &["up", &server, "--json"]);
    let runs = machine.sudo_runs();
    assert!(runs.contains("__up-system"), "sudo was not called: {runs}");
    assert_eq!(runs.lines().count(), 1, "{runs}");
    assert!(
        run.stderr.contains("This device joins your server"),
        "privilege explainer missing from PTY stderr:\n{run}"
    );
}

/// #1078: when `/remote/agent` is unreachable during preflight, `up` stops before `sudo`
/// and prints the existing unreachable error unchanged.
#[test]
fn unreachable_preflight_stops_before_sudo_with_existing_error() {
    let machine = Substitute::new(false);
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    crate::test_executable::write(&machine.0.join("tools/nft"), "#!/bin/sh\n", 0o700);
    let (listener, server) = quiet_server();

    let run = preflight_cli(&machine, &listener, "unreachable", &["up", &server]);
    assert_eq!(machine.sudo_runs(), "", "unreachable must not run sudo");
    assert!(
        run.both()
            .contains(&format!("Couldn't reach {server} over HTTPS.")),
        "{run}"
    );
    for forbidden in [
        "No system service was installed.",
        "This device joins your server",
    ] {
        assert!(
            !run.stderr.contains(forbidden),
            "forbidden text {forbidden:?} reached stderr:\n{run}"
        );
    }
}
