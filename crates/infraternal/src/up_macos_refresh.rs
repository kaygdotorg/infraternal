//! Refreshes a root-owned Mac install as one verified release set (#615).
//!
//! The caller runs the signed `up --system` image through the existing sudo
//! handoff. This module validates the installed receipt, stages every release
//! piece beside its final path, stops launchd, swaps the set, and restores the
//! previous files if the service cannot come back.

use super::{MACHINE_BASE, MACHINE_BINARY, existing};
use crate::install_check;
use infraternal_plugin_mesh::macos_service::{self, MachineLock};
use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Wait for launchd to report the refreshed system service as running.
const START_WAIT: Duration = Duration::from_secs(15);

/// One staged member of the root-owned release set.
struct Replacement {
    /// Final path next to the installed CLI.
    destination: PathBuf,
    /// Verified candidate on the same volume.
    staging: PathBuf,
    /// Previous version, retained until launchd starts the new set.
    backup: PathBuf,
    /// Whether a previous path was moved to `backup`.
    had_previous: bool,
    /// Whether the staged path was moved into place.
    installed: bool,
}

impl Replacement {
    /// Give the old path a unique hidden name on the same volume.
    fn new(destination: PathBuf, staging: PathBuf) -> Self {
        let backup = destination.with_file_name(format!(
            ".infraternal-update-{}.previous",
            uuid::Uuid::new_v4().simple()
        ));
        Self {
            destination,
            staging,
            backup,
            had_previous: false,
            installed: false,
        }
    }
}

/// Whether a machine-mode install has claimed its fixed base directory.
pub(super) fn system_install_exists() -> io::Result<bool> {
    existing(Path::new(MACHINE_BASE)).map(|path| path.is_some())
}

/// Refresh the system install and preserve its enrollment, or return `false` if absent.
pub(super) fn refresh_existing_as_root(source: &Path) -> io::Result<bool> {
    if !system_install_exists()? {
        return Ok(false);
    }
    if !nix::unistd::Uid::effective().is_root() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Refreshing the system install needs root.",
        ));
    }
    let lock = MachineLock::acquire()?;
    ours_or_steps(validate_installation, super::preflight)?;
    // Every system refresh must come from code whose signature we can verify.
    // An unsigned development build may install a fresh system service, but it
    // must not replace an existing service without checking the release signer.
    let cli_requirement = infraternal_shim::code_identity::own_signer()
        .map(|signer| infraternal_shim::code_identity::signed_by(&signer))
        .map_err(|_| {
            io::Error::new(
                ErrorKind::PermissionDenied,
                "Refreshing a system install requires a signed Mac release.",
            )
        })?;
    super::verify_signature(source, &cli_requirement)?;
    let binary = Path::new(MACHINE_BINARY);
    let bin = binary
        .parent()
        .ok_or_else(|| io::Error::other("missing system binary directory"))?;
    super::super::check_directory(&fs::symlink_metadata(bin)?, 0)?;

    #[cfg(feature = "desktop")]
    let artifacts = super::desktop_artifacts(source)?;

    #[cfg(feature = "desktop")]
    let desktop_current = {
        let helper = bin.join(super::DESKTOP_HELPER);
        let app = bin.join(super::CAPTURE_APP);
        match &artifacts {
            // The bytes, and the type, owner and modes this refresh would install (#615).
            Some(artifacts) => {
                install_check::installed_executable(&helper, 0)
                    && install_check::same_bytes(&helper, &artifacts.helper)
                    && install_check::same_tree(&app, &artifacts.app, 0)
            }
            None => existing(&helper)?.is_none() && existing(&app)?.is_none(),
        }
    };
    #[cfg(not(feature = "desktop"))]
    let desktop_current = true;
    #[cfg(feature = "desktop")]
    if artifacts.is_none()
        && (existing(&bin.join(super::DESKTOP_HELPER))?.is_some()
            || existing(&bin.join(super::CAPTURE_APP))?.is_some())
    {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Use the matching signed Mac release to update this app-window install.",
        ));
    }

    let status = macos_service::control("status", false, binary, false)?.unwrap_or_default();
    if install_check::installed_executable(binary, 0)
        && install_check::same_bytes(binary, source)
        && desktop_current
    {
        if !status.running {
            lock.set_service("up", binary)?;
            wait_until_running()?;
        }
        return Ok(true);
    }

    let mut replacements = Vec::new();
    let staged = (|| {
        replacements.push(stage_binary(source, binary, &cli_requirement)?);

        #[cfg(feature = "desktop")]
        if let Some(artifacts) = &artifacts {
            use infraternal_shim::code_identity;

            let helper = bin.join(super::DESKTOP_HELPER);
            let helper_requirement =
                code_identity::requirement(super::DESKTOP_HELPER, &artifacts.signer)?;
            replacements.push(stage_binary(
                &artifacts.helper,
                &helper,
                &helper_requirement,
            )?);

            let app = bin.join(super::CAPTURE_APP);
            let staging = bin.join(format!(
                ".capture-update-{}.app",
                uuid::Uuid::new_v4().simple()
            ));
            let app_requirement =
                code_identity::requirement("com.infraternal.desktop.helper", &artifacts.signer)?;
            super::copy_capture_app(&artifacts.app, &staging, &app_requirement, true)?;
            replacements.push(Replacement::new(app, staging));
        }
        Ok(())
    })();
    if let Err(error) = staged {
        cleanup_staging(&replacements);
        return Err(error);
    }
    replace_set(&lock, bin, replacements)?;
    Ok(true)
}

/// Confirm that the receipt and launchd plist belong to one real system install.
fn validate_installation() -> io::Result<()> {
    let receipt = Path::new(MACHINE_BASE).join(macos_service::MACHINE_OWNER);
    let metadata = fs::symlink_metadata(&receipt)?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "The system install receipt is not a private root-owned file.",
        ));
    }
    let receipt_text = fs::read_to_string(receipt)?;
    let mut fields = receipt_text.split_whitespace();
    let host = fields.next().ok_or(ErrorKind::InvalidData)?;
    let alias = fields.next().ok_or(ErrorKind::InvalidData)?;
    if fields.next().is_some() || !matches!(alias, "0" | "1") {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "The system install receipt is malformed.",
        ));
    }
    macos_service::validate_installation(host)?;
    super::super::check_directory(&fs::symlink_metadata(Path::new(MACHINE_BASE))?, 0)
}

/// Stage and verify one executable before any installed path is changed.
fn stage_binary(source: &Path, destination: &Path, requirement: &str) -> io::Result<Replacement> {
    let staging = destination.with_file_name(format!(
        ".infraternal-update-{}.pending",
        uuid::Uuid::new_v4().simple()
    ));
    let result = (|| {
        let mut input = fs::File::open(source)?;
        if !input.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The signed release image is not a regular file.",
            ));
        }
        let output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&staging)?;
        super::stage_binary(&mut input, output, &staging)?;
        super::verify_signature(&staging, requirement)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&staging);
        return Err(error);
    }
    Ok(Replacement::new(destination.to_owned(), staging))
}

/// Replace all paths while launchd is stopped, and recover the previous set on failure.
fn replace_set(
    lock: &MachineLock,
    bin: &Path,
    mut replacements: Vec<Replacement>,
) -> io::Result<()> {
    let binary = Path::new(MACHINE_BINARY);
    let result = (|| {
        lock.set_service("down", binary)?;
        for replacement in &mut replacements {
            if existing(&replacement.destination)?.is_some() {
                fs::rename(&replacement.destination, &replacement.backup)?;
                replacement.had_previous = true;
            }
        }
        for replacement in &mut replacements {
            fs::rename(&replacement.staging, &replacement.destination)?;
            replacement.installed = true;
        }
        fs::File::open(bin)?.sync_all()?;
        lock.set_service("up", binary)?;
        wait_until_running()
    })();
    if let Err(error) = result {
        let mut rollback_errors = Vec::new();
        match lock.set_service("down", binary) {
            Ok(()) => {
                if let Err(restore_error) = restore_set(&mut replacements) {
                    rollback_errors.push(format!(
                        "could not restore every previous release file ({:?})",
                        restore_error.kind()
                    ));
                }
                if let Err(sync_error) =
                    fs::File::open(bin).and_then(|directory| directory.sync_all())
                {
                    rollback_errors.push(format!(
                        "could not sync the restored release directory ({:?})",
                        sync_error.kind()
                    ));
                }
            }
            Err(stop_error) => rollback_errors.push(format!(
                "could not stop the new service before restoring files ({:?})",
                stop_error.kind()
            )),
        }
        if rollback_errors.is_empty() {
            if let Err(restart_error) = lock.set_service("up", binary) {
                rollback_errors.push(format!(
                    "could not restart the previous system service ({:?})",
                    restart_error.kind()
                ));
            } else if let Err(wait_error) = wait_until_running() {
                rollback_errors.push(format!(
                    "the previous system service did not become ready ({:?})",
                    wait_error.kind()
                ));
            }
        }
        cleanup_staging(&replacements);
        if rollback_errors.is_empty() {
            return Err(error);
        }
        let note = rollback_errors.join("; ");
        eprintln!("infraternal: update rollback needs attention: {note}.");
        return Err(io::Error::new(
            error.kind(),
            format!("{error}; update rollback needs attention: {note}"),
        ));
    }
    for replacement in &replacements {
        if replacement.had_previous
            && let Err(error) = remove_path(&replacement.backup)
        {
            eprintln!(
                "infraternal: old release copy {} remains after a successful restart ({:?}).",
                replacement.backup.display(),
                error.kind()
            );
        }
    }
    Ok(())
}

/// Restore every old file after an unsuccessful system service restart.
fn restore_set(replacements: &mut [Replacement]) -> io::Result<()> {
    let mut first_error = None;
    for replacement in replacements.iter_mut().rev() {
        if replacement.installed {
            match remove_path(&replacement.destination) {
                Ok(()) => replacement.installed = false,
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            }
        }
        if replacement.had_previous {
            match fs::rename(&replacement.backup, &replacement.destination) {
                Ok(()) => replacement.had_previous = false,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Remove only an unpublished staging file or the backup named by this update.
fn cleanup_staging(replacements: &[Replacement]) {
    for replacement in replacements {
        let _ = remove_path(&replacement.staging);
    }
}

/// Refresh only an install `up` itself made (#876, D545): `validate` proves it by its
/// private root receipt for a valid host, the trusted program and a property list with the
/// exact bytes `up` renders. Any other install folder reaches the preflight's refusal
/// instead (`steps`), which prints the commands that move it aside, or names what `up`
/// can't install beside, and nothing changes. Refresh's own error follows if the preflight
/// found nothing to say.
///
/// # Errors
/// What `steps` refused with, else `validate`'s error.
fn ours_or_steps(
    validate: impl FnOnce() -> io::Result<()>,
    steps: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let Err(error) = validate() else {
        return Ok(());
    };
    steps()?;
    Err(error)
}

/// Remove one path without following its final component.
fn remove_path(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Wait until launchd reports the system agent back in the running state.
fn wait_until_running() -> io::Result<()> {
    let deadline = Instant::now() + START_WAIT;
    loop {
        if macos_service::control("status", false, Path::new(MACHINE_BINARY), false)?
            .is_some_and(|status| status.running)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(
                "launchd did not report the system agent as running after the update.",
            ));
        }
        // launchd exposes service readiness through polling.
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The refresh's ownership gate, tested without root.
#[cfg(test)]
mod tests {
    //! The refresh's ownership gate (#876, D545), without root or launchd.
    #![allow(
        clippy::unwrap_used,
        reason = "a test fails loudly on an unexpected result"
    )]

    use std::cell::Cell;
    use std::io;

    /// An install `up` made is refreshed and the preflight isn't asked. Any other gets the
    /// preflight's refusal, with its printed commands, never a refresh; with nothing for the
    /// preflight to say, the refresh's own error stands.
    #[test]
    fn only_an_install_up_made_is_refreshed() {
        let asked = Cell::new(false);
        let steps = || {
            asked.set(true);
            Err(io::Error::other("the commands that move it aside"))
        };
        assert!(super::ours_or_steps(|| Ok(()), steps).is_ok());
        assert!(!asked.get());

        let refused = super::ours_or_steps(
            || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            steps,
        )
        .unwrap_err();
        assert!(asked.get());
        assert_eq!(refused.to_string(), "the commands that move it aside");

        let refused = super::ours_or_steps(
            || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            || Ok(()),
        )
        .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    }
}
