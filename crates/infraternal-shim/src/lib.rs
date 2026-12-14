//! Long-lived local PTY sessions with frozen v1 resume semantics [13][17].
//!
//! Unsafe code is confined to the audited PTY/process, filesystem, parent-bound child, readiness,
//! clock and Ghostty FFI boundaries;
//! data modules forbid it. Each boundary documents descriptor, pointer and fork invariants.
#![deny(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod child;
#[cfg(any(all(feature = "host-login", target_os = "linux"), target_os = "macos"))]
mod cleanup;
#[cfg(all(feature = "host-diagnostics", target_os = "linux"))]
mod host_trace;
// All arguments disappear from normal builds, including timestamp calls.
#[cfg(any(target_os = "linux", target_os = "macos"))]
macro_rules! trace_host {
    ($stage:ident, $session:expr, $fd:expr, $offset:expr, $bytes:expr) => {
        trace_host!($stage, $session, $fd, $offset, $bytes, 0);
    };
    ($stage:ident, $session:expr, $fd:expr, $offset:expr, $bytes:expr, $extra:expr) => {
        #[cfg(feature = "host-diagnostics")]
        crate::host_trace::record(
            crate::host_trace::Stage::$stage,
            $session,
            $fd,
            $offset,
            $bytes,
            $extra,
        );
    };
}
/// The kernel's read-only clock synchronization sample for roster writes.
#[cfg(all(feature = "ca-handoff", target_os = "linux"))]
pub mod clock_sync;
pub mod ended;
pub mod frame;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod locale;
#[cfg(all(feature = "host-login", target_os = "linux"))]
pub mod login;
#[cfg(all(feature = "host-login", target_os = "linux"))]
pub mod login_handoff;
/// Observe cleared synthetic HTTP and TLS bytes in Linux integration tests.
#[cfg(all(target_os = "linux", feature = "plaintext-probe"))]
pub mod plaintext_probe;
/// A macOS process's parent and start-up environment record, for the relayed-session check
/// of `infraternal up` (#801 L1, #901 review r5 P1-1, #876).
#[cfg(target_os = "macos")]
pub mod process_ancestry;
#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Short foreground process and directory reports (D236).
mod process_label;
/// Bounded OSC 7501 report parsing and retained records (#209).
pub mod program_status;
#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Streaming recognition of OSC 7501 on live PTY output.
mod status_scanner;
// The macOS record codec stays for the agent's Linux login code paths; its
// receive refuses there, because host-login workers are Linux-only (D247).
/// Code-signing identity for Mac refresh verification and desktop helper admission.
#[cfg(all(
    any(feature = "desktop-user", feature = "macos-refresh"),
    target_os = "macos"
))]
pub use infraternal_code_identity as code_identity;
/// Private macOS entry that starts the desktop helper as the console user (D203 C2, #146).
#[cfg(all(feature = "desktop-user", target_os = "macos"))]
pub mod desktop_user;
/// Durable pre-PTY launch proof for rootless macOS revocation.
#[cfg(target_os = "macos")]
pub mod launch_proof;
/// Listening sockets passed in by the service manager at start, adopted and
/// checked before the server binds anything itself (D436, #892).
#[cfg(unix)]
pub mod listen_fds;
#[cfg(any(feature = "host-login", target_os = "macos"))]
pub mod login_ready;
/// The open-file limit of the server and the infraternal agent, and the shells that must not inherit a raised one (#562).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod open_files;
/// A terminal no other process of the account can open, for the password
/// of a root upgrade (#399, D274).
#[cfg(target_os = "linux")]
pub mod private_pty;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pty;
/// Thread quality-of-service classes on macOS, a no-op elsewhere (#554).
pub mod qos;
#[cfg(feature = "async-fd")]
pub mod readiness;
pub mod ring;
/// The private per-user runtime directory shared by a rootless agent and its shims.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod runtime_dir;
/// Private macOS entry that places and drops privileges for each PTY child (D335).
#[cfg(target_os = "macos")]
pub mod session_shell;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod shell_startup;
pub mod startup;

// The PTY/session engine runs on Linux and macOS (#328). Host-login workers
// (systemd/PAM units, D247), pidfds and the per-user reactor stay Linux-only;
// on macOS the D335 login-session placement replaces the host-login worker.

/// Resolve locale variables for a scrubbed login shell [#161].
///
/// The host locale files and installed locale list are read once per caller
/// process, so a long-lived session launcher does not repeat discovery per PTY.
#[must_use]
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn session_locale_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    locale::environment()
}

/// Restore default child signal policy and allow only standard handles at exec.
/// Register any explicit descriptor handoffs afterwards. The parent retains its own handles.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn prepare_child(command: &mut std::process::Command) {
    pty::prepare_helper_child(command);
}

/// Remember the transparent-huge-page (THP) policy this process was started
/// with, so every program it starts through [`prepare_child`] (shims, and
/// through them people's shells) gets that policy back (#522).
///
/// Call first thing in `main`, before anything turns THP off for the process.
/// The mesh engine does that for the whole infraternal agent when `GotaTun`
/// starts, and the kernel would otherwise hand the opt-out to every program
/// started afterwards. Only the first call records. Returns the recorded
/// `PR_GET_THP_DISABLE` value.
/// # Errors
/// Returns the kernel's refusal; kernels before 3.15 have no such flag, and
/// children then inherit the current policy as before.
#[cfg(target_os = "linux")]
pub fn record_launcher_thp() -> std::io::Result<i32> {
    pty::record_launcher_thp()
}

/// Turn transparent huge pages (THP) off for this whole process, after
/// recording the launcher's policy with [`record_launcher_thp`] (#522).
///
/// Static builds call this first thing in `main`: with mimalloc as the global
/// allocator, a THP=`always` host would otherwise back its arenas with 2 MiB
/// pages. The programs this process starts still get the launcher's policy
/// through [`prepare_child`], and an in-place restart through
/// [`with_launcher_thp`]. Returns the recorded launcher policy.
/// # Errors
/// Returns the kernel's refusal; kernels before 3.15 have no such flag.
#[cfg(target_os = "linux")]
pub fn disable_process_thp() -> std::io::Result<i32> {
    pty::disable_process_thp()
}

/// Run `exec`, a call that replaces this process's image (an in-place
/// restart), with the launcher's THP policy recorded by
/// [`record_launcher_thp`] in place, so the new image records that policy and
/// not this process's opt-out (#522). If `exec` returns, this process's own
/// policy is restored before its result is returned.
#[cfg(target_os = "linux")]
pub fn with_launcher_thp<T>(exec: impl FnOnce() -> T) -> T {
    pty::with_launcher_thp(exec)
}

/// Publish a staged install directory without replacing a pre-existing path (#338).
///
/// The caller records the staging inode durably before calling this boundary.
/// Success moves that same inode; even an empty occupied destination is preserved.
/// # Errors
/// Returns invalid path bytes or the kernel publication error, including `AlreadyExists`.
#[cfg(all(feature = "session-image", target_os = "linux"))]
pub fn publish_install_directory(
    staging: &std::path::Path,
    destination: &std::path::Path,
) -> std::io::Result<()> {
    pty::publish_install_directory(staging, destination)
}

/// Whether atomic replacement would drop extended attributes, including access-control lists.
/// # Errors
/// Returns the kernel metadata-query error. Callers refuse replacement when present.
#[cfg(target_os = "linux")]
pub fn startup_file_has_attributes(file: &std::fs::File) -> std::io::Result<bool> {
    pty::file_has_attributes(file)
}
/// # Errors
/// Always `Unsupported` on macOS: replacing startup files is a Linux restart path.
#[cfg(target_os = "macos")]
pub fn startup_file_has_attributes(_file: &std::fs::File) -> std::io::Result<bool> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Transfer a pinned process directory through an owned child descriptor.
/// Return its child-local path, avoiding cross-process inspection of a
/// nondumpable parent and collisions with Command's private exec-error pipe.
/// # Errors
/// Refuses an invalid pin or descriptor duplication failure.
#[cfg(all(feature = "host-login", target_os = "linux"))]
pub fn inherit_login_process(
    command: &mut std::process::Command,
    process: &std::fs::File,
) -> std::io::Result<std::path::PathBuf> {
    pty::inherit_login_process(command, process)
}

/// Keep the inherited process pin private to this shim and explicit proxy execs.
/// # Errors
/// Returns a descriptor-policy error when reserved descriptor 5 is absent.
#[cfg(all(feature = "host-login", target_os = "linux"))]
pub fn protect_login_process() -> std::io::Result<()> {
    pty::protect_login_process()
}

/// Keep a dynamic inherited process pin private to the shim after startup.
/// External controller-held paths require no child descriptor-policy change.
/// # Errors
/// Rejects malformed child-local descriptor paths or descriptor-policy errors.
#[cfg(all(feature = "host-login", target_os = "linux"))]
pub fn protect_login_process_at(path: &std::path::Path) -> std::io::Result<()> {
    pty::protect_login_process_at(path)
}

/// Admit one handle into the child and return its descriptor number for the child's arguments.
/// The reserved copy stays close-on-exec in the parent. Drop the command after spawn to release it.
/// Register after [`prepare_child`], which would otherwise close it at exec.
/// # Errors
/// Returns descriptor duplication failures.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn inherit_child_descriptor(
    command: &mut std::process::Command,
    descriptor: &dyn std::os::fd::AsFd,
) -> std::io::Result<i32> {
    pty::inherit_descriptor(command, descriptor)
}

/// Keep an inherited private handle out of any programs started by the receiving process.
/// # Errors
/// Rejects standard handles and returns failures from setting close-on-exec.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn protect_inherited_child_descriptor(descriptor: i32) -> std::io::Result<()> {
    if descriptor < 3 {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    pty::set_cloexec(descriptor)
}

/// Hold the inherited lifeline for the life of this shim and mark it close-on-exec, so no program
/// the shim starts, the user's shell included, ever holds it.
/// # Errors
/// Fails closed when the descriptor is absent, a standard handle or not a pipe.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn hold_lifeline(descriptor: i32) -> std::io::Result<()> {
    pty::hold_lifeline(descriptor)
}

/// Allow only standard handles for a caller that sets its own child signal policy.
/// The post-fork hook can be followed by explicit descriptor handoffs.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn inherit_only_standard_descriptors(command: &mut std::process::Command) {
    pty::only_standard_descriptors(command);
}

/// Ensure a Linux child exits if its infraternal owner exits before the child.
///
/// The pre-exec boundary installs the parent-death signal before checking the
/// parent identity, closing the fork-to-exec race within the audited shim.
#[cfg(target_os = "linux")]
pub fn prepare_parent_bound_child(command: &mut std::process::Command) {
    pty::prepare_parent_bound_child(command);
}

/// Allocate a proxy child slot, held open in the parent so spawn's private pipes cannot use it.
/// Keep the returned file alive through spawn and use its fd as both mapping source and target.
/// # Errors
/// Refuses a minimum below 64 and returns descriptor-allocation errors.
#[cfg(target_os = "linux")]
pub fn reserve_proxy_descriptor(
    file: &std::fs::File,
    minimum: i32,
) -> std::io::Result<std::fs::File> {
    pty::reserve_proxy_descriptor(file, minimum)
}

/// Prepare a proxy child with descriptor-only access and a dedicated rootful identity.
///
/// Callers must own every destination slot until spawn returns, using
/// [`reserve_proxy_descriptor`] on Linux, so Command cannot allocate a private pipe there.
/// Only standard input, output, error and the mapped descriptors survive exec. This hook
/// marks all other descriptors CLOEXEC before mapping, preserving the private spawn-error pipe.
/// It resets the signal policy before arming the signal that binds the child to its parent.
/// Overlapping mappings are copied through temporary slots above every destination before
/// credentials are dropped. Sources already at their targets have CLOEXEC cleared. The working
/// directory is entered before remapping, while its pinned descriptor is intact and the parent
/// still has permission to traverse its path.
/// With `cgroup_procs` (an open, write-only `cgroup.procs` of the child's own leaf), the child
/// moves itself into that cgroup first, before it can exec or fork, so nothing it starts is
/// ever outside the leaf. The caller keeps the file open until spawn returns.
/// # Errors
/// Rejects invalid descriptor mappings; operating-system setup errors are returned by spawn.
#[cfg(target_os = "linux")]
pub fn prepare_proxy_child(
    command: &mut std::process::Command,
    working_directory: &std::fs::File,
    descriptors: &[(std::os::fd::RawFd, std::os::fd::RawFd)],
    identity: Option<(u32, u32)>,
    cgroup_procs: Option<&std::fs::File>,
) -> std::io::Result<()> {
    pty::prepare_proxy_child(
        command,
        working_directory,
        descriptors,
        identity,
        cgroup_procs,
    )
}
/// Darwin has no audited descriptor and identity boundary for the proxy child
/// yet, so the proxy cannot start one there. This fails at spawn setup instead
/// of starting a child with the parent's descriptors and credentials.
/// # Errors
/// Always `Unsupported`.
#[cfg(target_os = "macos")]
pub fn prepare_proxy_child(
    _command: &mut std::process::Command,
    _working_directory: &std::fs::File,
    _descriptors: &[(std::os::fd::RawFd, std::os::fd::RawFd)],
    _identity: Option<(u32, u32)>,
    _cgroup_procs: Option<&std::fs::File>,
) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Apply the same default child signal policy to a POSIX spawn launcher.
/// # Errors
/// Returns errors while configuring the spawn attributes, before spawning.
pub fn prepare_spawn(attributes: &mut nix::spawn::PosixSpawnAttr) -> nix::Result<()> {
    attributes.set_sigmask(&nix::sys::signal::SigSet::empty())?;
    attributes.set_sigdefault(&nix::sys::signal::SigSet::all())?;
    attributes.set_flags(
        attributes.flags()?
            | nix::spawn::PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK
            | nix::spawn::PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF,
    )
}

/// Establish a controller-owned child's independent session before fresh exec.
/// Standard handles must be configured by the caller; no parent-death signal
/// is installed. Only async-signal-safe syscalls run between fork and exec.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn prepare_independent_session(command: &mut std::process::Command) {
    pty::prepare_independent_session(command);
}

/// Double-fork and setsid startup for hosts without an init scope.
/// Call only during single-threaded startup, before threads or PTYs exist.
/// # Errors
/// Returns syscall failures during detachment.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn detach() -> std::io::Result<bool> {
    pty::detach()
}
/// Width in columns of the terminal on standard output, or `None` when it is not a terminal.
/// The CLI sizes its tables from this before it falls back to `$COLUMNS`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[must_use]
pub fn stdout_columns() -> Option<u16> {
    pty::stdout_columns()
}
/// Make SIGINT write `notice` to standard output, restore the default SIGINT action and re-raise
/// the signal (the CLI's one-envelope contract in JSON mode, D305/#239).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn exit_on_interrupt(notice: Vec<u8>) {
    pty::exit_on_interrupt(notice);
}

/// End by the original terminating signal after the caller finishes cleanup.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn exit_by_signal(signal: nix::sys::signal::Signal) -> ! {
    pty::exit_by_signal(signal);
}

/// Restore SIGTERM's default action and re-raise it, after a process handled
/// SIGTERM to finish its shutdown steps (#221).
#[cfg(target_os = "linux")]
pub fn terminate_by_default() -> ! {
    pty::terminate_by_default()
}

/// Tell the SIGINT handler that the final JSON result is about to be written.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn begin_final_output() {
    pty::begin_final_output();
}

/// Tell the SIGINT handler that the final JSON result has finished writing.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn finish_final_output() {
    pty::finish_final_output();
}
/// Shadow of the terminal engine's parser that finds the snapshot carry (#561).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod carry;
#[cfg(all(test, feature = "process-per-user"))]
#[path = "../tests/unit/heap_accounting.rs"]
mod heap_accounting;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod session;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod terminal;
#[cfg(all(feature = "process-per-user", target_os = "linux"))]
mod terminal_limits;
#[cfg(all(feature = "process-per-user", target_os = "linux"))]
mod terminal_memory;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod terminal_native;
/// Fuzz entry point for the VT stream and its snapshots (tests and `parser-checks` only).
#[cfg(all(
    any(test, feature = "parser-checks"),
    any(target_os = "linux", target_os = "macos")
))]
#[doc(hidden)]
pub mod vt_checks;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use session::{Config, run, run_with_retention};
#[cfg(all(feature = "host-login", target_os = "linux"))]
pub use session::{run_with_login_group, run_with_prestarted_login};

#[cfg(all(feature = "locked-bytes", target_os = "linux"))]
pub mod locked_bytes;
#[cfg(all(feature = "ca-handoff", not(target_os = "linux")))]
#[path = "locked_bytes_refused.rs"]
/// Key memory for the CA handoff: refused off Linux, where no reviewed dump exclusion exists (D244).
pub mod locked_bytes;

#[cfg(all(test, feature = "host-login", target_os = "linux"))]
#[path = "../tests/unit/login_lifecycle.rs"]
mod login_lifecycle;
/// Open the kernel lifetime descriptor for an authenticated Linux shim [D81].
/// No signals or ptrace permissions are requested. The caller owns registration
/// and must revalidate process identity to exclude PID reuse during opening.
/// # Errors
/// Returns invalid PID, unsupported-kernel, permission or descriptor-limit errors.
#[cfg(target_os = "linux")]
pub fn process_exit_descriptor(pid: u32) -> std::io::Result<std::os::fd::OwnedFd> {
    pty::process_exit_descriptor(pid)
}
/// Signal the process behind a descriptor from [`process_exit_descriptor`].
/// A PID reused after the named process exited is never signalled.
/// # Errors
/// Returns `ESRCH` once the process has exited, or a permission error.
#[cfg(target_os = "linux")]
pub fn signal_process_descriptor(
    process: std::os::fd::BorrowedFd<'_>,
    signal: nix::sys::signal::Signal,
) -> std::io::Result<()> {
    pty::signal_process_descriptor(process, signal)
}
/// The start time (microseconds since the epoch) that identifies one lifetime
/// of a macOS process; `Ok(None)` for a zombie [D81, #328].
/// # Errors
/// Returns `NotFound` for an absent process, or the kernel query error.
#[cfg(target_os = "macos")]
pub fn process_start(pid: u32) -> std::io::Result<Option<u64>> {
    pty::process_start(pid)
}
#[cfg(feature = "ca-handoff")]
pub mod openssl_secure;

#[cfg(all(feature = "process-per-user", target_os = "linux"))]
pub use session::user_host::{run_host, run_host_accounted};

#[cfg(all(feature = "process-per-user", target_os = "linux"))]
pub use pty::handoff::{receive_masters, send_masters};

#[cfg(all(test, feature = "process-per-user", target_os = "linux"))]
#[path = "../tests/unit/fixture_state.rs"]
mod fixture_state;
