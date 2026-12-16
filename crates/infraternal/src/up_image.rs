//! Whether `up` may ask sudo to run the program it was started from (#901, #1123).
//!
//! [`trusted_image`] is `up`'s check before it asks sudo for anything, with its printed
//! refusal; [`program_for`] is the same check, asked ahead of time by `server init`, so the
//! `up` command it prints names a program `up` will accept.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
#[cfg(all(feature = "plugin-server", target_os = "linux"))]
use std::path::PathBuf;

use infraternal_plugin_remote::enrollment::JoinRefusalReason;

#[cfg(all(test, target_os = "linux"))]
use super::TEST_EXECUTABLE;
#[cfg(all(feature = "plugin-server", target_os = "linux"))]
use super::own_executable;
use super::{Failure, Machine, pinned, running_image, untrusted_program};

/// Refuse to ask sudo to run `executable` as root unless only root or `person` (the account
/// running `up`, which asks sudo) can change it or any folder on the way to it (#901).
/// The walk starts at the machine's root and goes down one held folder at a
/// time ([`pinned::walk_owned`], never following a link), so no folder can be swapped between
/// two checks; every folder and the program must be root's or the person's and not writable
/// by group or others, and the program a regular file. Last, the file must be the one this
/// process runs (same device and inode); the helper checks that again from its side, as a
/// consistency check only.
///
/// sudo finds the file again by its path when it runs it. Only root or the person could
/// change it in between, and that is no new power: anything running as the person can
/// already change what their `sudo` runs (their shell, its startup files, their `PATH`). So a
/// program in the person's own folders, where the install script puts it, is run. One that
/// any other account could change is refused, with [`super::fresh_copy_step`] as the way out.
///
/// # Errors
/// [`JoinRefusalReason::LocalExecutable`], with the path and the way out printed.
pub(super) fn trusted_image(
    machine: &Machine,
    executable: &Path,
    person: u32,
) -> Result<(), Failure> {
    match image_check(machine, executable, person) {
        Ok(()) => Ok(()),
        Err(ImageProblem::Untrusted) => {
            eprintln!("{}", untrusted_program(executable));
            Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
        }
        Err(ImageProblem::Changed) => {
            eprintln!(
                "infraternal up: {} changed since infraternal up started. Nothing was changed. Run infraternal up again.",
                executable.display()
            );
            Err(Failure::Refused(JoinRefusalReason::LocalExecutable))
        }
    }
}

/// Why [`image_check`] would not let `up` ask sudo to run a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImageProblem {
    /// An account other than root or the person can change the program or a folder above it,
    /// or it can't be inspected.
    Untrusted,
    /// The file at the path is no longer the one this process runs.
    Changed,
}

/// [`trusted_image`]'s check without its printed refusal, so `server init` can tell ahead of
/// time whether `up` would take this program ([`program_for`]).
///
/// # Errors
/// [`ImageProblem`] says which check failed.
fn image_check(machine: &Machine, executable: &Path, person: u32) -> Result<(), ImageProblem> {
    // A Mac's install has no scratch root: its paths are the system's.
    #[cfg(target_os = "linux")]
    let machine_root = machine.root.as_path();
    #[cfg(target_os = "macos")]
    let machine_root = Path::new("/");
    let relative = executable
        .strip_prefix(machine_root)
        .map_err(|_| ImageProblem::Untrusted)?;
    let (Some(name), Some(folders)) = (
        relative.file_name().and_then(std::ffi::OsStr::to_str),
        relative.parent().and_then(Path::to_str),
    ) else {
        return Err(ImageProblem::Untrusted);
    };
    let owners = [machine.owner, person];
    let root =
        pinned::open_root_owned(machine_root, &owners).map_err(|_| ImageProblem::Untrusted)?;
    let folder = if folders.is_empty() {
        root
    } else {
        pinned::walk_owned(&root, folders, &owners)
            .ok()
            .flatten()
            .ok_or(ImageProblem::Untrusted)?
    };
    let program = pinned::stat_at(&folder, name)
        .ok()
        .flatten()
        .ok_or(ImageProblem::Untrusted)?;
    if !pinned::is(&program, nix::libc::S_IFREG)
        || !owners.contains(&program.st_uid)
        || program.st_mode & 0o022 != 0
    {
        return Err(ImageProblem::Untrusted);
    }
    // The file checked must be the one this process runs, whose device and inode go to the
    // helper in `image_frame`; otherwise the path was changed since `up` started.
    #[cfg(all(test, target_os = "linux"))]
    let substituted = TEST_EXECUTABLE.with_borrow(Option::is_some);
    #[cfg(not(all(test, target_os = "linux")))]
    let substituted = false;
    if !substituted {
        let running = running_image().map_err(|_| ImageProblem::Untrusted)?;
        if (running.dev(), running.ino()) != pinned::identity(&program) {
            return Err(ImageProblem::Changed);
        }
    }
    Ok(())
}

/// The program this process runs, when `up` started from it by the account `person` would
/// ask sudo to run it: the check [`trusted_image`] makes, on this machine (#1123). `server
/// init` asks this before it names a program in its closing `up` command, so it never points
/// at one `up` then refuses. `None` when the program can't be found or `up` would refuse it.
#[cfg(all(feature = "plugin-server", target_os = "linux"))]
pub(crate) fn program_for(person: u32) -> Option<PathBuf> {
    let executable = own_executable().ok()?;
    image_check(&Machine::this(), &executable, person)
        .is_ok()
        .then_some(executable)
}
