//! Installs the Mac system service after the server approves a fresh machine (#483).
//!
//! The enrollment, running image and launchd job are separate publications.
//! Each path created by this attempt is tracked by inode until launchd runs
//! the job. An interrupted install can only roll back its own paths.
//!
//! That rollback lives in memory. A join link's install also keeps a durable
//! journal of every path it creates, in the pending join beside the settle
//! marker (`up_link_helper::mac_install`), so the next `up` can stop and remove
//! exactly what a crash or a power loss left ([`hold_for_recovery`],
//! [`remove_half_install`]; #876, #801 L1, #901).
//!
//! A build with app windows also publishes the per-user desktop helper and
//! the signed capture app beside the service binary, root-owned, when the
//! release folder `up` runs from holds them. Both must be signed by the same
//! signer as this binary (the root service admits only such a helper), and
//! the copies carry no set-id bit or access-control list. The root service
//! starts that helper as the console user (D203 C2, #146); root ownership
//! keeps the person from swapping either one.
use super::{hash_stream, termination};
use crate::up_link_helper::InstallState;
use crate::up_link_helper::mac_install::{self, Journal, Kind, Writer};
/// Data passed to the enrollment client before the system daemon starts.
pub(super) use infraternal_plugin_mesh::macos_service::MACHINE_DATA as SERVICE_DATA;
use infraternal_plugin_mesh::macos_service::{self, MACHINE_BASE, MACHINE_BINARY, MACHINE_STATE};
use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Replaces the installed machine service with a validated release set.
#[path = "up_macos_refresh.rs"]
mod refresh;

/// Setting aside this join's own agent data no journal records, from pinned folders, with
/// launchd shown stopped first (#876, #901 on the Mac).
#[path = "up_macos_set_aside.rs"]
pub(super) mod set_aside;

/// The commands `up` prints for a system install it didn't make, and the names of launchd jobs
/// it can't install beside (D545, #876).
#[path = "up_macos_manual.rs"]
pub(super) mod manual;

/// Whether the fixed machine install path exists, for routing `up --system` to refresh.
pub(super) fn system_install_exists() -> io::Result<bool> {
    refresh::system_install_exists()
}

/// Refresh an existing root install from a signed release, or report that it is absent.
pub(super) fn refresh_existing_as_root(source: &Path) -> io::Result<bool> {
    refresh::refresh_existing_as_root(source)
}

/// The launchd job `up` installs; also reported by `up --json` as `service`.
pub(super) const SERVICE_NAME: &str = macos_service::LABEL;
/// The literal target of the `infra` alias `cli_alias::install` makes: the file name of the
/// binary it sits beside, `infraternal`, both in the PATH folder and beside the service binary.
const ALIAS_TARGET: &str = "infraternal";
/// The launchd property list `macos_service` writes for that job.
const PLIST: &str = macos_service::PLIST;
/// How long `up` waits for launchd to report the started service as running.
const START_WAIT: Duration = Duration::from_secs(15);
/// The desktop helper's file name, in the release folder and beside the service.
#[cfg(feature = "desktop")]
pub(super) const DESKTOP_HELPER: &str = "infraternal-desktop-helper";
/// The signed capture app's folder name, in the release folder and beside the service.
#[cfg(feature = "desktop")]
pub(super) const CAPTURE_APP: &str = "InfraternalCaptureHelper.app";

/// The verified helper and capture app shipped beside one signed CLI image.
#[cfg(feature = "desktop")]
pub(super) struct DesktopArtifacts {
    /// Signed one-shot helper, identified by the agent's peer requirement.
    pub(super) helper: PathBuf,
    /// Signed capture app bundle, with the same signer as the CLI.
    pub(super) app: PathBuf,
    /// The signer the root service will require from its peer helper.
    pub(super) signer: infraternal_shim::code_identity::Signer,
}

/// Validate the three signed macOS release pieces before enrollment or publication.
///
/// An unsigned development image keeps the existing terminal-only install path.
/// Once the running CLI has a certificate, both companions are required and must
/// satisfy the same strict signature checks used by the root service.
#[cfg(feature = "desktop")]
pub(super) fn desktop_artifacts(source: &Path) -> io::Result<Option<DesktopArtifacts>> {
    use infraternal_shim::code_identity;

    let Ok(signer) = code_identity::own_signer() else {
        return Ok(None);
    };
    verify_signature(source, &code_identity::signed_by(&signer))?;

    let release = source.parent().unwrap_or_else(|| Path::new("/"));
    let helper = release.join(DESKTOP_HELPER);
    let app = release.join(CAPTURE_APP);
    if !existing(&helper)?
        .is_some_and(|metadata| metadata.is_file() && metadata.mode() & 0o100 != 0)
    {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("A signed Mac build needs an executable {DESKTOP_HELPER} beside infraternal."),
        ));
    }
    if !existing(&app)?.is_some_and(|metadata| metadata.is_dir()) {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("A signed Mac build needs {CAPTURE_APP} beside infraternal."),
        ));
    }
    let app_executable = app.join("Contents/MacOS/InfraternalCaptureHelper");
    if !existing(&app_executable)?
        .is_some_and(|metadata| metadata.is_file() && metadata.mode() & 0o100 != 0)
    {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("{CAPTURE_APP} is missing its executable."),
        ));
    }
    verify_signature(
        &helper,
        &code_identity::requirement(DESKTOP_HELPER, &signer)?,
    )?;
    verify_signature(
        &app,
        &code_identity::requirement("com.infraternal.desktop.helper", &signer)?,
    )?;
    Ok(Some(DesktopArtifacts {
        helper,
        app,
        signer,
    }))
}

/// Check signed release inputs before `up` asks for approval or writes anything.
#[cfg(feature = "desktop")]
pub(super) fn validate_desktop_source(source: &Path) -> io::Result<()> {
    desktop_artifacts(source).map(|_| ())
}

/// Keep the terminal-only path available in builds compiled without the desktop feature.
/// It cannot fail there; the `Result` keeps one signature for callers.
#[cfg(not(feature = "desktop"))]
#[allow(clippy::unnecessary_wraps)]
pub(super) fn validate_desktop_source(_source: &Path) -> io::Result<()> {
    Ok(())
}

/// Explain a local refusal in words a person can act on, with no private input.
fn refused(message: String) -> io::Error {
    io::Error::new(ErrorKind::AlreadyExists, message)
}

/// Inspect a path itself (a dangling link counts as present) without following it.
fn existing(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Refuse a Mac that already has any part of a machine install.
///
/// Runs twice: once as the person before the approval is requested, so a
/// conflict never wastes a passkey approval, and again as root before the
/// first write. Existing installations are managed by their own service.
///
/// What is left of an install `up` didn't make stops everything first, with the exact
/// commands that move it aside, or the launchd jobs it can't install beside named
/// (`manual`, D545). launchd is asked whether the job is loaded, so the commands unload it
/// only then; an answer that can't be read counts as loaded.
pub(super) fn preflight() -> io::Result<()> {
    let loaded = match job_status() {
        Ok(status) => status.loaded,
        Err(_) => true,
    };
    let found = manual::manual(
        Path::new("/"),
        &manual::Launchd {
            label: macos_service::LABEL,
            leave: &[infraternal_plugin_mesh::macos_user_mode::HELPER_LABEL],
            ours: macos_service::is_written_machine_plist,
            loaded,
            owner: 0,
        },
        super::own_image()
            .and_then(set_aside::held_path)
            .ok()
            .as_deref(),
        manual::Rerun::Same,
    )?;
    if let Some(manual::Manual::Steps(text) | manual::Manual::Other(text)) = found {
        return Err(refused(text));
    }
    for path in [
        MACHINE_BASE,
        PLIST,
        // An install of a build before the move to `kayg.infraternal` (#580) is still an install.
        infraternal_plugin_mesh::macos_user_mode::legacy::DAEMON_PLIST,
        super::PATH_BINARY,
        "/var/lib/infraternal/agent",
        "/var/lib/infraternal/state",
    ] {
        if existing(Path::new(path))?.is_some() {
            return Err(refused(format!(
                "{path} already exists. Manage the existing installation before running infraternal up again."
            )));
        }
    }
    if infraternal_plugin_mesh::macos_helper::registered_uid()?.is_some() {
        return Err(refused(
            "This Mac has a user-mode mesh helper. Remove the user-mode installation before installing the system service.".to_owned(),
        ));
    }
    if nix::unistd::Uid::effective().is_root()
        && macos_service::control("status", false, Path::new(MACHINE_BINARY), false)?
            .is_some_and(|status| status.loaded)
    {
        return Err(refused(
            "The infraternal launchd job is already loaded.".to_owned(),
        ));
    }
    Ok(())
}

/// One path this run created, and how rollback removes it.
struct Created {
    /// The path as published.
    path: PathBuf,
    /// Its own inode, so a replacement at the same name is never removed.
    identity: (u64, u64),
    /// Directories that later receive files we do not track one by one (the
    /// enrolment, the mesh state) are removed with their contents.
    recursive: bool,
}

/// A fresh install owned by this run until the service is confirmed running.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent lifecycle facts of one install, each read on its own by rollback"
)]
pub(super) struct Install {
    /// Hold the system lock through activation and any rollback in Drop.
    lock: macos_service::MachineLock,
    /// Paths created by this run, oldest first.
    created: Vec<Created>,
    /// Set once the service install was attempted, so rollback stops it.
    service: bool,
    /// The PATH alias belongs to this install only if it created the link.
    alias_created: bool,
    /// Set after launchd reports the service running; rollback is then skipped.
    committed: bool,
    /// Set when [`Install::quiesce`] could not show the job stopped: rollback then changes
    /// nothing and the journal stays, so the next `up` recovers once the job is stopped.
    held: bool,
    /// Raised by the helper's signal scope; checked between steps.
    interrupted: Option<Arc<AtomicBool>>,
    /// A join link's durable journal (`up_link_helper::mac_install`); `None` for an install without a link.
    journal: Option<Writer>,
}

impl Install {
    /// Repeat the preflight as root, then create the private directories the join writes into.
    ///
    /// With `journal` (a join link's pending join folder and the digest of the offer its
    /// settle marks), the install journals every path it creates there, starting with the
    /// paths the preflight just proved absent, before the first create (`up_link_helper::mac_install`).
    ///
    /// The node's state folder is made here too, not by the launchd install later, so that it
    /// is this install's own by inode before a join's key moves into it
    /// (`Settle::with_mesh_state`) and before any first start writes to it.
    pub(super) fn begin(journal: Option<(&Path, [u8; 32])>) -> io::Result<Self> {
        if !nix::unistd::Uid::effective().is_root() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "This step needs root. Run infraternal up again and approve the sudo prompt.",
            ));
        }
        let lock = macos_service::MachineLock::acquire()?;
        preflight()?;
        let journal = journal
            .map(|(join, offer)| {
                let claims = [MACHINE_BASE, PLIST, super::PATH_BINARY].map(Path::new);
                Writer::begin(join, offer, &claims)
            })
            .transpose()?;
        let mut install = Self {
            lock,
            created: Vec::new(),
            service: false,
            alias_created: false,
            committed: false,
            held: false,
            interrupted: None,
            journal,
        };
        super::check_directory(&fs::symlink_metadata("/Library/Application Support")?, 0)?;
        install.create_directory(Path::new(MACHINE_BASE), 0o711, Kind::Dir)?;
        install.directory(Path::new(SERVICE_DATA), 0o700, Kind::Tree)?;
        install.directory(
            Path::new(MACHINE_BASE).join("bin").as_path(),
            0o755,
            Kind::Dir,
        )?;
        install.directory(Path::new(MACHINE_STATE), 0o700, Kind::State)?;
        Ok(install)
    }

    /// Attach the root helper's signal flag before enrolment can yield.
    #[must_use]
    pub(super) fn interrupt_on(mut self, interrupted: Arc<AtomicBool>) -> Self {
        self.interrupted = Some(interrupted);
        self
    }

    /// Stop between steps when a termination signal arrived.
    fn check_interruption(&self) -> io::Result<()> {
        if self
            .interrupted
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err(termination::interrupted());
        }
        Ok(())
    }

    /// Remember a new path by inode for rollback and, with a journal, record it as `kind`
    /// there too. A [`Kind::Tree`] or [`Kind::State`] folder is removed whole.
    fn record(&mut self, path: &Path, kind: Kind) -> io::Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if let Some(journal) = &mut self.journal {
            journal.created(kind, &metadata, path)?;
        }
        self.remember(&metadata, path, matches!(kind, Kind::Tree | Kind::State));
        Ok(())
    }

    /// Remember a published object by inode for rollback only: a staged file or bundle was
    /// journaled before it was published ([`Self::journal_staged`]).
    fn remember_published(&mut self, path: &Path, recursive: bool) -> io::Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        self.remember(&metadata, path, recursive);
        Ok(())
    }

    /// Add `path`, whose metadata is `metadata`, to the in-memory rollback list.
    fn remember(&mut self, metadata: &fs::Metadata, path: &Path, recursive: bool) {
        self.created.push(Created {
            path: path.to_owned(),
            identity: (metadata.dev(), metadata.ino()),
            recursive,
        });
    }

    /// With a journal, record that `path` is about to be created as `kind` (it must be absent).
    fn intent(&mut self, kind: Kind, proof: Option<&[u8]>, path: &Path) -> io::Result<()> {
        match &mut self.journal {
            Some(journal) => journal.intent(kind, proof, path),
            None => Ok(()),
        }
    }

    /// With a journal, record the staged object `staged` (a file or a bundle) as `kind` under
    /// the name `destination` it is about to be published as.
    fn journal_staged(&mut self, kind: Kind, staged: &Path, destination: &Path) -> io::Result<()> {
        match &mut self.journal {
            Some(journal) => journal.created(kind, &fs::symlink_metadata(staged)?, destination),
            None => Ok(()),
        }
    }

    /// Create a missing directory with `mode`. An existing one must be root's and not writable by others.
    fn directory(&mut self, path: &Path, mode: u32, kind: Kind) -> io::Result<()> {
        if let Some(metadata) = existing(path)? {
            return super::check_directory(&metadata, 0);
        }
        self.create_directory(path, mode, kind)
    }

    /// Claim a fresh directory privately, then publish its intended traversal permissions.
    /// A [`Kind::Tree`] or [`Kind::State`] folder later receives files this install does not
    /// track one by one (the enrolment, the mesh state), so rollback removes it whole.
    ///
    /// Sudo can preserve a restrictive umask. After recording the new inode,
    /// explicitly allow traversal where the CLI link needs it. Enrollment stays private.
    fn create_directory(&mut self, path: &Path, mode: u32, kind: Kind) -> io::Result<()> {
        self.intent(kind, None, path)?;
        fs::DirBuilder::new().mode(0o700).create(path)?;
        self.record(path, kind)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    /// Copy the running image, the file `source` names whose device and inode are `image`, to
    /// the service binary path, verified and never over an existing file.
    fn binary(&mut self, source: &Path, image: (u64, u64)) -> io::Result<()> {
        let input = open_image(source, image)?;
        self.publish_from(input, Path::new(MACHINE_BINARY))
    }

    /// Copy one executable to `destination`, verified and never over an existing file.
    #[cfg(feature = "desktop")]
    fn publish(&mut self, source: &Path, destination: &Path) -> io::Result<()> {
        let input = fs::File::open(source)?;
        if !input.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The running image is not a regular file. Run infraternal up from the downloaded binary.",
            ));
        }
        self.publish_from(input, destination)
    }

    /// Copy the open regular file `input` to `destination`, verified and never over an
    /// existing file.
    fn publish_from(&mut self, mut input: fs::File, destination: &Path) -> io::Result<()> {
        let staging =
            destination.with_file_name(format!(".infraternal-up-{}.pending", uuid::Uuid::new_v4()));
        self.intent(Kind::Staging, None, &staging)?;
        let output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&staging)?;
        // As `publish_binary`, with the staged inode journaled before the hard link publishes it.
        let result = stage_binary(&mut input, output, &staging)
            .and_then(|()| self.journal_staged(Kind::File, &staging, destination))
            .and_then(|()| fs::hard_link(&staging, destination));
        let _ = fs::remove_file(&staging);
        result?;
        self.remember_published(destination, false)
    }

    /// Publish both signed app-window companions beside the service binary.
    /// Unsigned development builds remain terminal-only.
    #[cfg(feature = "desktop")]
    fn desktop(&mut self, artifacts: Option<DesktopArtifacts>) -> io::Result<()> {
        let bin = Path::new(MACHINE_BINARY)
            .parent()
            .ok_or_else(|| io::Error::other("missing service folder"))?;
        let Some(artifacts) = artifacts else {
            eprintln!(
                "infraternal: app windows skipped; this infraternal build is not signed with a certificate."
            );
            return Ok(());
        };
        let destination = bin.join(DESKTOP_HELPER);
        self.publish(&artifacts.helper, &destination)?;
        // Checked on the root-owned copy, which nobody else can change; a
        // failure rolls the published file back with the rest of the install.
        verify_signature(
            &destination,
            &infraternal_shim::code_identity::requirement(DESKTOP_HELPER, &artifacts.signer)?,
        )?;
        self.check_interruption()?;
        self.capture_app(
            &artifacts.app,
            &bin.join(CAPTURE_APP),
            &infraternal_shim::code_identity::requirement(
                "com.infraternal.desktop.helper",
                &artifacts.signer,
            )?,
        )
    }

    /// Copy the capture app bundle with its signature intact, make it root's
    /// with no group or other write bit, no set-id bit and no access-control
    /// list, check that it is signed by `requirement` (this binary's own
    /// signer), then publish it under its final name, never over an existing
    /// path.
    #[cfg(feature = "desktop")]
    fn capture_app(
        &mut self,
        source: &Path,
        destination: &Path,
        requirement: &str,
    ) -> io::Result<()> {
        copy_capture_app_journaled(
            source,
            destination,
            requirement,
            true,
            self.journal.as_mut(),
        )?;
        self.remember_published(destination, true)
    }

    /// Add `/usr/local/bin/infraternal` (and `infra` beside it) pointing at the service binary.
    fn command_links(&mut self) -> io::Result<()> {
        let path = Path::new(super::PATH_BINARY);
        let directory = path
            .parent()
            .ok_or_else(|| io::Error::other("missing PATH directory"))?;
        // A fresh Mac does not always have /usr/local or /usr/local/bin.
        if existing(directory)?.is_none()
            && let Some(parent) = directory.parent()
            && existing(parent)?.is_none()
        {
            self.directory(parent, 0o755, Kind::Dir)?;
        }
        self.directory(directory, 0o755, Kind::Dir)?;
        self.intent(Kind::Link, Some(MACHINE_BINARY.as_bytes()), path)?;
        std::os::unix::fs::symlink(MACHINE_BINARY, path)?;
        self.record(path, Kind::Link)?;
        let alias = path.with_file_name("infra");
        let alias_present = existing(&alias)?.is_some();
        if !alias_present {
            self.intent(Kind::Link, Some(ALIAS_TARGET.as_bytes()), &alias)?;
        }
        if infraternal_plugin_api::cli_alias::install(path, 0)? {
            if !alias_present {
                self.record(&alias, Kind::Link)?;
                self.alias_created = true;
            }
        } else {
            eprintln!("infraternal: skipped infra; an existing path belongs to another command.");
        }
        Ok(())
    }

    /// Publish the binary and links, start the `LaunchDaemon`, and commit once launchd runs it.
    ///
    /// It borrows the install rather than consuming it: after a failed start the rollback runs
    /// only when the caller drops the install, so the caller can first move back what it put
    /// into the agent's folder. A join link's key does this (`up_link_helper::activate_settled`,
    /// #801 L1, #876); a consumed install would remove the folder, and the key in it, before
    /// the caller could act.
    ///
    /// `source` names the program to install and `image` is its device and inode: the file the
    /// root helper runs (`up::own_image`, checked against `up`'s start frame). The signed
    /// companions are read beside `source`, then `source` must still name that file, and the
    /// copy reads only from a handle whose device and inode are `image` ([`open_image`]). So a
    /// file swapped in at `source` in between is refused, never installed (#876, #901).
    pub(super) fn activate(
        &mut self,
        source: &Path,
        image: (u64, u64),
        host: uuid::Uuid,
    ) -> io::Result<()> {
        #[cfg(feature = "desktop")]
        let artifacts = desktop_artifacts(source)?;
        drop(open_image(source, image)?);
        self.check_interruption()?;
        self.binary(source, image)?;
        #[cfg(feature = "desktop")]
        if let Some(artifacts) = &artifacts {
            verify_signature(
                Path::new(MACHINE_BINARY),
                &infraternal_shim::code_identity::signed_by(&artifacts.signer),
            )?;
        }
        self.check_interruption()?;
        #[cfg(feature = "desktop")]
        self.desktop(artifacts)?;
        self.check_interruption()?;
        self.command_links()?;
        self.check_interruption()?;
        // The ownership receipt is published before the first start on purpose, though it is not
        // the commit point: launchd can deliver a removal request (uninstall, D522) as soon as
        // the job runs, and those validate the receipt before they remove anything, so a running
        // job must never be without one. With a journal, the commit point is its `committed`
        // record below, and a receipt without it means an unfinished install
        // (agreed with the orchestrator and JL1-UP on #876).
        let receipt = Path::new(MACHINE_BASE).join(macos_service::MACHINE_OWNER);
        let host = host.simple().to_string();
        let contents = format!("{host} {}\n", u8::from(self.alias_created));
        self.intent(
            Kind::Receipt,
            Some(openssl::sha::sha256(contents.as_bytes()).as_slice()),
            &receipt,
        )?;
        let recorded = macos_service::record_installation(&host, self.alias_created);
        if existing(&receipt)?.is_some() {
            self.record(&receipt, Kind::Receipt)?;
        }
        recorded?;
        let binary = Path::new(MACHINE_BINARY);
        let alias = binary.with_file_name("infra");
        let alias_existed = existing(&alias)?.is_some();
        if !alias_existed {
            self.intent(Kind::Link, Some(ALIAS_TARGET.as_bytes()), &alias)?;
        }
        // `write_plist` writes aside under this name in this process, then renames.
        let plist_staging =
            Path::new(PLIST).with_file_name(format!("{SERVICE_NAME}.{}.tmp", std::process::id()));
        self.intent(Kind::Staging, None, &plist_staging)?;
        self.intent(Kind::Plist, None, Path::new(PLIST))?;
        self.service = true;
        // `mesh up --system-service`'s own install: checks the image, writes the
        // plist and kickstarts the job. The state directory is already this install's.
        let installed = self.lock.set_service("up", binary);
        if !alias_existed && existing(&alias)?.is_some() {
            self.record(&alias, Kind::Link)?;
        }
        if existing(Path::new(PLIST))?.is_some() {
            self.record(Path::new(PLIST), Kind::Plist)?;
        }
        installed?;
        let deadline = Instant::now() + START_WAIT;
        loop {
            self.check_interruption()?;
            if macos_service::control("status", false, binary, false)?
                .is_some_and(|status| status.running)
            {
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "launchd did not report the host service as running",
                ));
            }
            // sleep: launchd exposes job readiness through polling.
            std::thread::sleep(Duration::from_millis(200));
        }
        // The commit point: from here the next `up` finds an installed device.
        if let Some(journal) = &mut self.journal {
            journal.committed()?;
        }
        self.committed = true;
        Ok(())
    }

    /// After a failed activation, before a join's undo moves its key and identity back out of
    /// the folders the job reads: stop the job this run asked launchd to start and prove it
    /// stopped (#901 on the Mac). A failure after the job was loaded, such as an
    /// interruption, a start that was never reported or a journal error, can leave it running,
    /// and the undo must not move the identity or the key under it. Nothing to do when the job
    /// was never asked to start or the install committed.
    ///
    /// # Errors
    /// [`ServiceStillRunning`] when the stop failed or launchd still shows the job. The
    /// installer is then held: its rollback changes nothing and keeps the journal.
    pub(super) fn quiesce(&mut self) -> io::Result<()> {
        if self.committed || !self.service {
            return Ok(());
        }
        let lock = &self.lock;
        stop_job(|| lock.stop_service(), job_status).map_err(|error| {
            self.held = true;
            still_running(error)
        })
    }

    /// Keep everything this install wrote, its journal included, for the next `up`: its
    /// rollback then changes nothing. `up_link_helper::activate_settled` calls this when the
    /// join's undo after a failed start refused to change anything (#801 L1, #876): the
    /// identity is still in the agent's folder and the key in the machine state folder, both
    /// of which the rollback would remove whole, following a mount inside them. The next `up`
    /// recovers the join under the journal's lock, and its own checks refuse the same folders
    /// until they are put right.
    pub(super) fn hold(&mut self) {
        self.held = true;
    }

    /// Stop the service if this run started it, then remove only this run's own paths. A held
    /// install ([`Install::quiesce`]) changes nothing.
    fn rollback(&mut self) {
        if self.held {
            eprintln!(
                "The system service could not be shown stopped, so its installation files and this device's keys were kept. Run infraternal up again; it checks them first."
            );
            return;
        }
        let mut removed = true;
        if self.service {
            // Bootout and disable; a job that never loaded is already stopped.
            removed = self
                .lock
                .set_service("down", Path::new(MACHINE_BINARY))
                .is_ok();
            if !removed {
                eprintln!(
                    "Could not stop the system service. Its installation files were kept for uninstall."
                );
                return;
            }
        }
        let (entries_removed, left) =
            rollback_entries(std::mem::take(&mut self.created), Path::new(PLIST), || {
                own_plist().unwrap_or(false)
            });
        removed &= entries_removed;
        if removed {
            // Everything the journal lists is gone; a journal left after a failure lets the
            // next `up` finish the removal.
            if let Some(journal) = self.journal.take()
                && let Err(error) = journal.remove()
            {
                eprintln!("infraternal up: the install journal stayed: {error}");
            }
            if left.is_empty() {
                eprintln!("Removed the unfinished system installation.");
            } else {
                for line in &left {
                    eprintln!("{line}");
                }
            }
        } else {
            for line in &left {
                eprintln!("{line}");
            }
            eprintln!(
                "Some system installation files remain. Remove the unfinished installation before retrying."
            );
        }
    }
}

/// Remove `created` paths newest first, keeping replaced paths and non-empty folders (#1075).
///
/// Returns `(all_removed, left)`:
/// - `Ok(None)` (`NotFound`) is already gone.
/// - `Err(error)` from `existing()` sets `all_removed = false` so the journal stays and
///   records `Couldn't check <path> (<error>), so up kept it and the install journal.`.
/// - An inode mismatch keeps the path, records `Left <path> because it belongs to another
///   installation.`, and when the path is `plist_path` also sets `all_removed = false` and
///   appends `→ Move <path> aside, then run infraternal up again.`.
/// - A same-inode `plist_path` failing `plist_is_ours` keeps the plist and journal and
///   records the same `Left <path>` line with the `→ Move <path> aside` next step.
/// - `DirectoryNotEmpty` keeps the folder and records `Left <path> because it contains other
///   files.`.
fn rollback_entries(
    created: Vec<Created>,
    plist_path: &Path,
    plist_is_ours: impl Fn() -> bool,
) -> (bool, Vec<String>) {
    let mut removed = true;
    let mut left = Vec::new();
    for entry in created.into_iter().rev() {
        let metadata = match existing(&entry.path) {
            Ok(Some(metadata)) => metadata,
            Ok(None) => continue,
            Err(error) => {
                removed = false;
                left.push(format!(
                    "Couldn't check {} ({error}), so up kept it and the install journal.",
                    entry.path.display()
                ));
                continue;
            }
        };
        if (metadata.dev(), metadata.ino()) != entry.identity {
            if entry.path == plist_path {
                removed = false;
                left.push(format!(
                    "Left {} because it belongs to another installation.\n→ Move {} aside, then run infraternal up again.",
                    entry.path.display(),
                    entry.path.display(),
                ));
            } else {
                left.push(format!(
                    "Left {} because it belongs to another installation.",
                    entry.path.display()
                ));
            }
            continue;
        }
        // Linux systemd unit ownership lives in `up_install.rs` / `up_set_aside.rs`
        // (Linux-only); macOS LaunchDaemon rollback enforces the same bytes, owner,
        // mode and link-count proof before deleting the plist (#1075).
        if entry.path == plist_path && !plist_is_ours() {
            removed = false;
            left.push(format!(
                "Left {} because it belongs to another installation.\n→ Move {} aside, then run infraternal up again.",
                entry.path.display(),
                entry.path.display(),
            ));
            continue;
        }
        let result = if metadata.is_dir() && entry.recursive {
            fs::remove_dir_all(&entry.path)
        } else if metadata.is_dir() {
            // A created folder may hold a foreign file rollback left in place; a non-empty
            // folder is expected and must not be emptied by deleting the foreign file.
            match fs::remove_dir(&entry.path) {
                Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {
                    left.push(format!(
                        "Left {} because it contains other files.",
                        entry.path.display()
                    ));
                    Ok(())
                }
                result => result,
            }
        } else {
            fs::remove_file(&entry.path)
        };
        removed &= result.is_ok();
    }
    (removed, left)
}

/// Check that the code at `path` has a valid, strict signature that meets
/// `requirement` (code requirement language), through `codesign`. Every build has it, so
/// that a caller holding a requirement always checks it.
pub(super) fn verify_signature(path: &Path, requirement: &str) -> io::Result<()> {
    run_tool(
        "/usr/bin/codesign",
        &[
            "--verify".as_ref(),
            "--strict".as_ref(),
            "-R".as_ref(),
            format!("={requirement}").as_ref(),
            path.as_os_str(),
        ],
    )
}

/// Copy a signed capture bundle without ACLs, then verify it before publication.
///
/// System installs become root-owned so the logged-in person cannot replace the
/// app; user installs keep their owner and live under the private user-mode bin.
#[cfg(feature = "desktop")]
pub(super) fn copy_capture_app(
    source: &Path,
    destination: &Path,
    requirement: &str,
    root_owned: bool,
) -> io::Result<()> {
    copy_capture_app_journaled(source, destination, requirement, root_owned, None)
}

/// [`copy_capture_app`], recording the staging bundle in `journal` before it is made and its
/// identity before the rename publishes it (`up_link_helper::mac_install`).
#[cfg(feature = "desktop")]
fn copy_capture_app_journaled(
    source: &Path,
    destination: &Path,
    requirement: &str,
    root_owned: bool,
    mut journal: Option<&mut Writer>,
) -> io::Result<()> {
    if existing(destination)?.is_some() {
        return Err(refused(format!(
            "{} already exists.",
            destination.display()
        )));
    }
    let staging =
        destination.with_file_name(format!(".capture-{}.app", uuid::Uuid::new_v4().simple()));
    if let Some(journal) = journal.as_deref_mut() {
        journal.intent(Kind::Staging, None, &staging)?;
    }
    let result = (|| {
        run_tool(
            "/usr/bin/ditto",
            &["--noacl".as_ref(), source.as_os_str(), staging.as_os_str()],
        )?;
        if root_owned {
            run_tool(
                "/usr/sbin/chown",
                &[
                    "-R".as_ref(),
                    "-h".as_ref(),
                    "root:wheel".as_ref(),
                    staging.as_os_str(),
                ],
            )?;
        }
        // Signatures do not seal file modes. Neither install may publish a
        // bundle with a set-id bit or group/other write access.
        run_tool(
            "/bin/chmod",
            &["-R".as_ref(), "go-w,ug-s".as_ref(), staging.as_os_str()],
        )?;
        verify_signature(&staging, requirement)?;
        if let Some(journal) = journal.as_deref_mut() {
            journal.created(Kind::Tree, &fs::symlink_metadata(&staging)?, destination)?;
        }
        fs::rename(&staging, destination)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

/// Run a system tool by absolute path with an empty environment and no
/// output; any failure, including a non-zero exit, is an error.
fn run_tool(program: &str, arguments: &[&std::ffi::OsStr]) -> io::Result<()> {
    let status = std::process::Command::new(program)
        .args(arguments)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{program} failed while installing"
        )))
    }
}

/// Open `source` for the copy only while it is still the program the root helper runs: a
/// regular file whose device and inode are `image`. The handle is checked, not the path, so
/// what the copy reads is that file whatever `source` names a moment later.
///
/// # Errors
/// `source` can't be opened, or it now names another file than `image`.
pub(super) fn open_image(source: &Path, image: (u64, u64)) -> io::Result<fs::File> {
    let input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(source)?;
    let metadata = input.metadata()?;
    if !metadata.is_file() || (metadata.dev(), metadata.ino()) != image {
        return Err(io::Error::other(format!(
            "{} changed while infraternal up was installing it, so nothing was installed from it. Run infraternal up again.",
            source.display()
        )));
    }
    Ok(input)
}

/// Fill the private staging file, check it, and link it to `destination` without replacing anything.
///
/// The copy is hashed on the way in and read back, so a short write or a
/// changed file fails here rather than at the first service start.
pub(super) fn publish_binary(
    input: &mut fs::File,
    output: fs::File,
    staging: &Path,
    destination: &Path,
) -> io::Result<()> {
    stage_binary(input, output, staging)?;
    // A hard link publishes without replacing: it fails if the name exists.
    fs::hard_link(staging, destination)
}

/// Copy `input` into the open `output` at `staging`, make it 0755, and check it.
///
/// The staged copy is hashed again from disk and must match what was read, and it must pass
/// the dyld check that a launchd job needs. Callers then publish `staging` under its final
/// name: a first install by hard link, a user-mode refresh by rename (#146).
/// # Errors
/// Reports a failed copy, a changed image, or a dyld check failure.
pub(super) fn stage_binary(
    input: &mut fs::File,
    mut output: fs::File,
    staging: &Path,
) -> io::Result<()> {
    let read = hash_stream(input, Some(&mut output))?;
    output.set_permissions(fs::Permissions::from_mode(0o755))?;
    output.sync_all()?;
    drop(output);
    if hash_stream(&mut fs::File::open(staging)?, None)? != read {
        return Err(io::Error::other(
            "installed binary differs from the running image",
        ));
    }
    // The LaunchDaemon refuses an image that could make dyld load a user's library.
    infraternal_plugin_mesh::macos_image::check_file(staging)
}

/// [`Install::quiesce`]'s error: a failed start left the launchd job in place, so nothing of
/// the join moved.
#[derive(Debug)]
pub(super) struct ServiceStillRunning(io::Error);

impl std::fmt::Display for ServiceStillRunning {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the failed start left this device's service in place: {}",
            self.0
        )
    }
}

impl std::error::Error for ServiceStillRunning {}

/// `error`, why a job could not be shown stopped, as a [`ServiceStillRunning`]: the system
/// and the user-mode install's quiesce both return it.
pub(super) fn still_running(error: io::Error) -> io::Error {
    io::Error::other(ServiceStillRunning(error))
}

/// Whether `error` is [`Install::quiesce`]'s [`ServiceStillRunning`].
pub(super) fn service_still_running(error: &io::Error) -> bool {
    matches!(error.get_ref(), Some(inner) if inner.is::<ServiceStillRunning>())
}

/// launchd's answer for this build's system job.
///
/// # Errors
/// launchd can't be read or gave no status.
fn job_status() -> io::Result<macos_service::Status> {
    macos_service::control("status", false, Path::new(MACHINE_BINARY), false)?
        .ok_or_else(|| io::Error::other("launchd gave no status"))
}

/// Run `stop`, then require `status` to show the job not loaded, not running and with no
/// process. A stop that fails is the error; a status that can't be read is never taken for
/// stopped. The stop and the status are given so tests run it without root.
///
/// # Errors
/// The stop failed, launchd can't be read, or it still shows the job.
pub(super) fn stop_job(
    stop: impl FnOnce() -> io::Result<()>,
    status: impl FnOnce() -> io::Result<macos_service::Status>,
) -> io::Result<()> {
    stop()?;
    shown_stopped(&status()?)
}

/// Whether launchd's `status` shows the job gone: not loaded, not running, no process.
///
/// # Errors
/// `ResourceBusy` naming the job when any of the three says otherwise.
fn shown_stopped(status: &macos_service::Status) -> io::Result<()> {
    if status.loaded || status.running || status.pid.is_some() {
        return Err(io::Error::new(
            ErrorKind::ResourceBusy,
            "the infraternal launchd job is still loaded",
        ));
    }
    Ok(())
}

/// The lifecycle lock held while a join settle is recovered, and what the install journal in
/// the pending join says (#876, #801 L1). Drop it once the recovery is done, before an install
/// takes the lock again.
pub(super) struct RecoveryHold {
    /// Held so no install or uninstall changes anything during the recovery. Only its drop
    /// matters: the lock is released when the hold goes.
    #[expect(
        dead_code,
        reason = "held for its drop, which releases the lifecycle lock"
    )]
    lock: macos_service::MachineLock,
    /// The readable journal, if there is one.
    journal: Option<Journal>,
    /// What the journal says about the install.
    state: InstallState,
}

impl RecoveryHold {
    /// What the journal says about the install: [`InstallState::Absent`] when there is none or
    /// it cannot be read.
    pub(super) const fn state(&self) -> InstallState {
        self.state
    }

    /// The readable journal, if there is one.
    pub(super) const fn journal(&self) -> Option<&Journal> {
        self.journal.as_ref()
    }
}

/// Take the lifecycle lock for a recovery, read the journal in the pending join `join`, and
/// stop the job an unfinished install left loaded (#901 on the Mac).
///
/// The lock is only tried: one someone holds means an install or uninstall is running, and
/// recovery changes nothing under it. A journal that can't be read counts as no journal (the
/// recovery then removes nothing), but launchd must still show no job loaded.
///
/// # Errors
/// The lock is held, launchd can't be read or still shows the job, the stop failed, or a
/// filesystem error. The caller then keeps the marker and changes nothing.
pub(super) fn hold_for_recovery(join: &Path) -> io::Result<RecoveryHold> {
    let lock = macos_service::MachineLock::try_acquire().map_err(|error| {
        if error.kind() == ErrorKind::WouldBlock {
            io::Error::new(
                ErrorKind::WouldBlock,
                "another infraternal install or removal is running on this device. Run infraternal up again once it ends.",
            )
        } else {
            error
        }
    })?;
    let journal = match mac_install::read(join, 0) {
        Ok(journal) => journal,
        Err(error) if error.kind() == ErrorKind::InvalidData => {
            eprintln!("infraternal up: {error}");
            None
        }
        Err(error) => return Err(error),
    };
    let state = settle_hold(
        journal.as_ref(),
        own_plist,
        || lock.stop_service(),
        job_status,
    )?;
    Ok(RecoveryHold {
        lock,
        journal,
        state,
    })
}

/// The decision of [`hold_for_recovery`], with the plist check, the stop and launchd's status
/// given, so tests can run it without root.
///
/// A committed journal is the device's install and is left alone. Otherwise, when the journal
/// recorded the plist and the plist there is this build's own, the job is stopped; then launchd
/// must show it not loaded, not running and with no process, whatever the journal says.
///
/// # Errors
/// The plist can't be read, the stop failed, launchd can't be read or still shows the job.
/// A job shown loaded that no journal records as this build's is [`UnrecordedJob`].
pub(super) fn settle_hold(
    journal: Option<&Journal>,
    plist_is_ours: impl FnOnce() -> io::Result<bool>,
    stop: impl FnOnce() -> io::Result<()>,
    status: impl FnOnce() -> io::Result<macos_service::Status>,
) -> io::Result<InstallState> {
    if journal.is_some_and(Journal::committed) {
        return Ok(InstallState::Committed);
    }
    let ours = journal.is_some_and(|journal| journal.records(Path::new(PLIST))) && plist_is_ours()?;
    if ours {
        stop()?;
    }
    let status = status()?;
    if status.loaded || status.running || status.pid.is_some() {
        // A job no journal records as this build's own was not stopped here, and never is:
        // the person stops it, and `up` prints how (`macos::manual`, D545).
        if !ours {
            return Err(io::Error::new(ErrorKind::ResourceBusy, UnrecordedJob));
        }
        return Err(io::Error::new(
            ErrorKind::ResourceBusy,
            "the infraternal launchd job of an unfinished install is still loaded, so up changed nothing. Run infraternal up again; if this repeats, the device needs a look before it can finish joining.",
        ));
    }
    Ok(if journal.is_some() {
        InstallState::Unfinished
    } else {
        InstallState::Absent
    })
}

/// A loaded infraternal launchd job that no install journal records as this build's own
/// (#901 on the Mac, #876). `up` never stops a job it has no record of starting,
/// so recovery stops here and `up` prints the commands that stop it and move its install
/// aside (`macos::manual`, D545), or `LinkRefusal::AgentRunning` when nothing of an install is
/// left to move.
#[derive(Debug)]
pub(super) struct UnrecordedJob;

impl std::fmt::Display for UnrecordedJob {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "the infraternal launchd job is loaded and no install up started records it, so up won't stop it",
        )
    }
}

impl std::error::Error for UnrecordedJob {}

/// Whether `error` is [`settle_hold`]'s [`UnrecordedJob`].
pub(super) fn unrecorded_job(error: &io::Error) -> bool {
    matches!(error.get_ref(), Some(inner) if inner.is::<UnrecordedJob>())
}

/// Whether launchd shows this build's system job stopped: not loaded, not running, no
/// process. This is the proof `up --start-over` needs before an agent
/// folder no journal records is set aside (#901 on the Mac). Nothing is stopped
/// here, since no record says `up` started the job.
///
/// # Errors
/// launchd can't be read; an answer that can't be read is never taken for stopped.
pub(super) fn agent_job_stopped() -> io::Result<bool> {
    Ok(shown_stopped(&job_status()?).is_ok())
}

/// Whether the launchd property list is there and is the one this build writes: root's, a
/// regular file with one link, never followed through a link and never waited on (a FIFO in
/// its place reads as not ours).
fn own_plist() -> io::Result<bool> {
    use std::io::Read as _;
    let file = match mac_install::open_nonblocking(Path::new(PLIST)) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
    {
        return Ok(false);
    }
    let mut contents = Vec::new();
    file.take(64 * 1024).read_to_end(&mut contents)?;
    macos_service::is_machine_plist(&contents)
}

/// Remove what the unfinished install the journal in `join` lists left behind, then the
/// journal ([`mac_install::remove_half_install`] with this Mac's checks: root's paths, this
/// build's plist, a state folder's key read by the mesh crate). `keys_may_go` is for a device
/// starting over. Call it under the [`RecoveryHold`], after the join's key and identity are
/// back in the pending join.
///
/// # Errors
/// A path failed its checks or could not be removed (the error names it), or a filesystem
/// error; the journal then stays.
pub(super) fn remove_half_install(
    join: &Path,
    journal: &Journal,
    keys_may_go: bool,
) -> io::Result<()> {
    let plist = |contents: &[u8]| macos_service::is_machine_plist(contents).unwrap_or(false);
    let holds_key = |folder: &Path| {
        infraternal_plugin_mesh::macos_key::public_key(folder).map(|key| key.is_some())
    };
    mac_install::remove_half_install(
        journal,
        &mac_install::Checks {
            owner: 0,
            plist: &plist,
            holds_key: &holds_key,
            keys_may_go,
        },
    )?;
    mac_install::remove(join)
}

impl Drop for Install {
    /// An install dropped before commit (error, signal, panic) undoes itself.
    fn drop(&mut self) {
        if !self.committed {
            self.rollback();
        }
    }
}

/// The recovery hold's and the failed start's launchd decisions, run without root.
#[cfg(test)]
#[path = "up_macos_tests.rs"]
mod tests;
