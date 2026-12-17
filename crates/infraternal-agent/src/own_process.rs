//! Run one unit test again in a child process of its own.
//!
//! Some state in this crate is set once per process and never cleared: the server's relay-only
//! flag ([`crate::plugins::set_relay_only`]), the identity home
//! (`node_identity::set_identity_home`) and the installed host roles (`host_roles::install`).
//! A test that sets it in the shared test process would change every other test in the binary,
//! and could not test a restart. Such a test calls [`child_phase`] first. In the parent run it
//! gets `None`, and it calls [`run_alone`] once for each phase it wants (for example a first
//! start and then a restart on the same folders). In each child run it gets the phase name, and
//! does the real work there.

/// The variable that marks a child run and names its phase.
const CHILD: &str = "INFRATERNAL_OWN_PROCESS_PHASE";

/// The phase this run was started for by [`run_alone`], or `None` in the parent run.
pub(crate) fn child_phase() -> Option<String> {
    std::env::var(CHILD).ok()
}

/// Run the test at `path` again in a new child process of this test binary, with the phase
/// `phase` and the extra variables `envs`, and fail unless exactly that one test ran and passed.
///
/// `path` is the test's full path in this crate's test binary, as libtest prints it (for example
/// `plugins::secrets_registry_tests::some_test`). A path that matches no test runs zero tests and
/// still exits 0, so the summary count is checked as well as the exit status. The child's output
/// is printed in the failure message.
pub(crate) fn run_alone(path: &str, phase: &str, envs: &[(&str, &std::path::Path)]) {
    let mut command = std::process::Command::new(std::env::current_exe().expect("test binary"));
    command
        .args(["--exact", path, "--nocapture", "--test-threads=1"])
        .env(CHILD, phase);
    for (name, value) in envs {
        command.env(name, value);
    }
    let output = command.output().expect("start the child test run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "child run of {path} ({phase}) did not pass exactly one test:\n{stdout}{stderr}"
    );
}
