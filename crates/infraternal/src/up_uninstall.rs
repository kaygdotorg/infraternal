//! Use the Linux join journal to remove the installation it actually published.

use super::{
    existing,
    journal::{self, Journal, Snapshot},
    refused,
};
use crate::up::{
    HOST_FIREWALL_SERVICE, SERVICE_BINARY, SERVICE_DATA, SERVICE_NAME, SYSTEMCTL_CANDIDATES,
    run_systemctl,
};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

/// Fixed installation paths relative to the trusted system root.
const BASE: &str = "var/lib/infraternal";
/// The unit's public location, also inspected by the service status command.
const UNIT: &str = "etc/systemd/system/infraternal-agent.service";
/// The private policy published before the optional boot unit is started.
const FIREWALL_POLICY: &str = "var/lib/infraternal/host-firewall-agent.json";
/// Shared loader, checked against the join journal before either stop or unlink.
const FIREWALL_UNIT: &str = "etc/systemd/system/infraternal-firewall.service";
/// The pending join of a link join (`up_link_helper::JOIN_DATA`): `up`'s own folder, so the
/// uninstall removes it, keeping only folders an earlier `up` set aside (#801 L1).
const JOIN: &str = "var/lib/infraternal/join";
/// Loader enablement may predate this installation and must then survive.
const FIREWALL_WANTS: &str =
    "etc/systemd/system/network-pre.target.wants/infraternal-firewall.service";

/// A read-only preview whose journal also binds the administrator handoff.
pub(crate) struct Review {
    /// The host ID is private until the administrator repeats the review.
    pub host: Option<Uuid>,
    /// The committed journal, kept until the last cleanup step.
    pub anchor: PathBuf,
    /// Paths of the reviewed installation.
    pub paths: Vec<PathBuf>,
    /// Existing paths whose exact inode the privileged step needs to check.
    pub conditional: Vec<PathBuf>,
    /// The journal already records this removal, so it continues where it stopped.
    pub resuming: bool,
    /// The journal reserves the removal for a local `--keep` request.
    pub(super) keeping: bool,
}

/// Select a committed Linux join or an unfinished removal of that join.
pub(crate) fn review(caller: u32) -> io::Result<Review> {
    review_at(Path::new("/"), 0, caller)
}

/// Whether review should list a journaled unit path: only a unit the delete will actually
/// remove, so the review matches what removal leaves behind (#1075).
fn unit_in_uninstall_review(
    path: &Path,
    state: &Snapshot,
    owner: u32,
    unit: super::set_aside::ManagedUnit,
) -> bool {
    super::set_aside::safe_to_delete(path, &state.created, owner, unit)
}

/// Keep fixture discovery on the same path as the production review.
pub(super) fn review_at(root: &Path, owner: u32, caller: u32) -> io::Result<Review> {
    let state = journal::inspect(root, owner)?;
    let anchor = root.join(journal::NAME);
    let mut paths = vec![anchor.clone()];
    if state.needs_root && caller != owner {
        let unit = root.join(UNIT);
        if existing(&unit)?.is_some() {
            let text = infraternal_plugin_remote::uninstall::read_service_unit(&unit, owner)?;
            if !text.lines().any(|line| {
                line == format!("ExecStart={SERVICE_BINARY} agent run --data {SERVICE_DATA}")
            }) {
                return Err(io::ErrorKind::NotFound.into());
            }
        }
        let mut conditional = Vec::new();
        for name in [
            UNIT,
            FIREWALL_UNIT,
            FIREWALL_WANTS,
            FIREWALL_POLICY,
            BASE,
            "etc/systemd/system/multi-user.target.wants/infraternal-agent.service",
            "usr/local/bin/infraternal",
            "usr/local/bin/infra",
            JOIN,
        ] {
            let path = root.join(name);
            match existing(&path) {
                Ok(Some(_)) => conditional.push(path),
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    conditional.push(path);
                }
                Ok(None) => {}
                Err(error) => return Err(error),
            }
        }
        return Ok(Review {
            host: None,
            anchor,
            paths,
            conditional,
            resuming: false,
            keeping: false,
        });
    }
    let host = host(root, owner, &state)?;
    for entry in &state.created {
        let is_ours = if entry.path == root.join(UNIT) {
            unit_in_uninstall_review(
                &entry.path,
                &state,
                owner,
                super::set_aside::ManagedUnit::Agent,
            )
        } else if entry.path == root.join(FIREWALL_UNIT) {
            unit_in_uninstall_review(
                &entry.path,
                &state,
                owner,
                super::set_aside::ManagedUnit::Firewall,
            )
        } else {
            state.recorded_inode(&entry.path)
        };
        if is_ours && entry.path != root.join(SERVICE_DATA.trim_start_matches('/')) {
            paths.push(entry.path.clone());
        }
    }
    if journaled_policy(root, &state, owner)?.is_some() {
        paths.push(root.join(FIREWALL_POLICY));
    }
    // The pending join is up's own folder, removed with the install (#801 L1, D545).
    if existing(&root.join(JOIN))?.is_some() {
        paths.push(root.join(JOIN));
    }
    paths.sort_unstable();
    paths.dedup();
    Ok(Review {
        host: Some(host),
        anchor,
        paths,
        conditional: Vec::new(),
        resuming: state.uninstalling.is_some(),
        keeping: state.keeps_data(),
    })
}

/// Read the still-owned enrollment or the host journaled before removal started.
pub(super) fn host(root: &Path, owner: u32, state: &Snapshot) -> io::Result<Uuid> {
    if !state.committed {
        return Err(io::ErrorKind::NotFound.into());
    }
    let data = root.join(SERVICE_DATA.trim_start_matches('/'));
    let unit = root.join(UNIT);
    check_ancestors(root, &data, owner)?;
    check_ancestors(root, &unit, owner)?;
    let unit_ours = super::set_aside::owns_unit(&unit, owner, super::set_aside::ManagedUnit::Agent);
    if existing(&unit)?.is_some() && !unit_ours {
        return Err(refused(format!(
            "{} is not the infraternal-agent.service unit infraternal up recorded, so up did not touch the installation's files.\n→ Move {} aside to a folder you keep, then run infraternal uninstall --agent --system again.",
            unit.display(),
            unit.display(),
        )));
    }
    if existing(&data)?.is_some() && !state.recorded_inode(&data) {
        return Err(refused(format!(
            "{} changed after infraternal up recorded it, so up did not touch the installation's data.\n→ Move the replacement aside and put the folder infraternal up recorded back at {}, then run infraternal uninstall --agent --system again.",
            data.display(),
            data.display(),
        )));
    }
    match state.uninstalling {
        Some(host) => Ok(host),
        None if state.recorded_inode(&data) => crate::remote::local_enrolled_host(&data, owner),
        None => Err(refused(format!(
            "The Linux installation receipt is incomplete, so up did not remove anything.\n→ Restore the recorded data folder at {}, then run infraternal uninstall --agent --system again.",
            data.display(),
        ))),
    }
}

/// Require real, protected directories before accessing a path below a journaled ancestor.
fn check_ancestors(root: &Path, path: &Path, owner: u32) -> io::Result<()> {
    let relative = path.strip_prefix(root).map_err(io::Error::other)?;
    let mut ancestor = root.to_path_buf();
    super::super::check_directory(&fs::symlink_metadata(root)?, owner)?;
    for component in relative
        .parent()
        .ok_or(io::ErrorKind::InvalidInput)?
        .components()
    {
        ancestor.push(component);
        let Some(metadata) = existing(&ancestor)? else {
            break;
        };
        super::super::check_directory(&metadata, owner)?;
    }
    Ok(())
}

/// Run the systemd and kernel steps with the journal held through deletion.
pub(crate) fn remove(expected: Uuid, keep: bool, anchor: &str) -> io::Result<Vec<String>> {
    let root = Path::new("/");
    let manager = crate::trusted_program::trusted_program(&SYSTEMCTL_CANDIDATES, 0)
        .map_err(|_| refused("Could not resolve the system service manager."))?;
    remove_system_with_stop_check(
        root,
        0,
        expected,
        keep,
        anchor,
        |args| run_systemctl(&manager, args, None),
        || super::service_stopped(&manager),
        |filesystem, snapshot| {
            let runtime = infraternal_agent::sessions::state_path(None)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(infraternal_plugin_remote::uninstall::retire_sessions(
                    &runtime, 0,
                ))?;
            let reports = (infraternal_agent::plugins::KERNEL.retire)(&runtime)?;
            infraternal_plugin_api::mesh_ssh_files::remove_client_files(filesystem)?;
            let shared = clear_firewall(filesystem, snapshot)?;
            Ok((
                reports
                    .into_iter()
                    .map(infraternal_plugin_remote::uninstall::left_line)
                    .collect(),
                shared,
            ))
        },
    )
}

/// The whole system uninstall with an explicit service-stopped check: journaled removal,
/// then the unit that a server's Remove may have set up (#715). That unit goes last, once
/// nothing is left for it to resume. When the agent unit fails the ownership proof and is
/// not stopped, uninstall refuses to delete the binary or data until the service is shown
/// stopped (#1075).
pub(super) fn remove_system_with_stop_check(
    root: &Path,
    owner: u32,
    expected: Uuid,
    keep: bool,
    anchor: &str,
    manager: impl Fn(&[&str]) -> io::Result<()>,
    service_stopped: impl FnOnce() -> io::Result<bool>,
    retire: impl FnOnce(&Path, &Snapshot) -> io::Result<(Vec<String>, bool)>,
) -> io::Result<Vec<String>> {
    let left = remove_at_with_stop_check(
        root,
        owner,
        expected,
        keep,
        anchor,
        &manager,
        service_stopped,
        retire,
    )?;
    super::remote_uninstall::remove_unit(root, &manager)?;
    Ok(left)
}

/// Remove the reviewed join in restartable order. Callbacks keep fixtures off the real systemd and kernel.
/// The explicit `service_stopped` check refuses to delete the binary or data while the
/// agent unit fails the ownership proof and the service is not shown stopped (#1075).
pub(super) fn remove_at_with_stop_check(
    root: &Path,
    owner: u32,
    expected: Uuid,
    keep: bool,
    anchor: &str,
    manager: impl Fn(&[&str]) -> io::Result<()>,
    service_stopped: impl FnOnce() -> io::Result<bool>,
    retire: impl FnOnce(&Path, &Snapshot) -> io::Result<(Vec<String>, bool)>,
) -> io::Result<Vec<String>> {
    // A pending join left beside the install goes too (#801 L1), under its own lock, which is
    // taken before the install journal's, in the order `up` takes them (#901).
    // Without a pending join nothing is locked, so no lock file is made here.
    let join = root.join(JOIN);
    let join_lock = match existing(&join)? {
        Some(_) => Some(crate::up_link_helper::lock_join(root)?),
        None => None,
    };
    let (mut journal, state) = Journal::open_removal(root, owner)?;
    let current = fs::symlink_metadata(root.join(journal::NAME))?;
    if format!("{}:{}", current.dev(), current.ino()) != anchor
        || host(root, owner, &state)? != expected
    {
        return Err(refused(
            "The Linux installation changed after the uninstall review, so up removed nothing.\n→ Run infraternal uninstall --agent --system again to review the installation.",
        ));
    }
    let base = root.join(BASE);
    let data = root.join(SERVICE_DATA.trim_start_matches('/'));
    let backup =
        infraternal_plugin_api::uninstall_state::destination(&base, &expected.simple().to_string());
    if keep {
        infraternal_plugin_api::uninstall_state::check_destination(&data, &backup, owner)?;
    }
    // Whether the pending join's marker is this install's, proven against the identity in the
    // agent's folder while that folder is still there. A marker never stops the uninstall: one
    // that can't be proven is left in place and named.
    let marker = match join_lock {
        Some(_) => {
            check_ancestors(root, &join, owner)?;
            crate::up_link_helper::proven_settle_marker(&join, &data)?
        }
        None => crate::up_link_helper::MarkerProof::Absent,
    };
    journal.ensure_removal(expected, &state, keep)?;
    // Clear the pending join first, before the agent's folder is kept aside or removed: a
    // retry after a crash past this point finds the proven marker gone and has nothing to
    // prove again; one before it finds the folder the proof reads as it was. Only what is
    // proven to be this install's goes (`clear_pending_join`).
    let (marker, cleared) = match join_lock {
        Some(_) => crate::up_link_helper::clear_pending_join(&join, marker)?,
        None => (marker, crate::up_link_helper::Cleared::Nothing),
    };
    if keep {
        // A helper that owns the lock makes the open above fail without
        // stopping the unit. Once keep owns the lock, the helper cannot
        // enter removal, and the synced choice fences it after a crash.
        super::remote_uninstall::retire_unit(root, &manager)?;
    }
    let agent_unit = root.join(UNIT);
    if super::set_aside::owns_unit(&agent_unit, owner, super::set_aside::ManagedUnit::Agent) {
        manager(&["stop", SERVICE_NAME])?;
    } else if !service_stopped()? {
        return Err(refused(format!(
            "{} is missing or not up's own unit, and {SERVICE_NAME} is still running, so up kept the binary and data.\n→ Stop it with sudo systemctl stop {SERVICE_NAME}, then run infraternal uninstall --agent --system again.",
            agent_unit.display(),
        )));
    }
    let (mut left, shared_loader) = retire(root, &state)?;
    let firewall_unit = root.join(FIREWALL_UNIT);
    if !shared_loader
        && super::set_aside::owns_unit(
            &firewall_unit,
            owner,
            super::set_aside::ManagedUnit::Firewall,
        )
    {
        manager(&["stop", HOST_FIREWALL_SERVICE])?;
    }
    if keep {
        infraternal_plugin_api::uninstall_state::preserve(&data, &backup, owner)?;
    }
    // Delete manager paths and reload before removing the running image. A
    // retry still has an executable even if activation cleanup fails.
    let unit_dir = root.join("etc/systemd/system");
    let firewall_wants = root.join(FIREWALL_WANTS);
    for entry in state
        .created
        .iter()
        .rev()
        .filter(|entry| entry.path.starts_with(&unit_dir))
    {
        if shared_loader && (entry.path == firewall_unit || entry.path == firewall_wants) {
            continue;
        }
        remove_entry(root, owner, &state.created, entry, &mut left)?;
    }
    manager(&["daemon-reload"])?;
    left.extend(crate::up_link_helper::left_lines(&join, marker, cleared));
    drop(join_lock);
    // Do not take the PATH link away until all other substantive cleanup is done.
    let command = root.join("usr/local/bin/infraternal");
    let image = root.join(SERVICE_BINARY.trim_start_matches('/'));
    for entry in state.created.iter().rev().filter(|entry| {
        !entry.path.starts_with(&unit_dir)
            && entry.path != command
            && entry.path != image
            && !image.starts_with(&entry.path)
            && !command.starts_with(&entry.path)
    }) {
        remove_entry(root, owner, &state.created, entry, &mut left)?;
    }
    for entry in state.created.iter().rev().filter(|entry| {
        entry.path == command
            || entry.path == image
            || image.starts_with(&entry.path)
            || command.starts_with(&entry.path)
    }) {
        remove_entry(root, owner, &state.created, entry, &mut left)?;
    }
    journal.finish_removal(owner)?;
    Ok(left)
}

/// A foreign replacement remains untouched, and only the private enrollment owns descendants.
fn remove_entry(
    root: &Path,
    owner: u32,
    created: &[super::Created],
    entry: &super::Created,
    left: &mut Vec<String>,
) -> io::Result<()> {
    check_ancestors(root, &entry.path, owner)?;
    let Some(metadata) = existing(&entry.path)? else {
        return Ok(());
    };
    let foreign_unit = if entry.path == root.join(UNIT) {
        !super::set_aside::safe_to_delete(
            &entry.path,
            created,
            owner,
            super::set_aside::ManagedUnit::Agent,
        )
    } else if entry.path == root.join(FIREWALL_UNIT) {
        !super::set_aside::safe_to_delete(
            &entry.path,
            created,
            owner,
            super::set_aside::ManagedUnit::Firewall,
        )
    } else {
        false
    };
    if entry.identity != (metadata.dev(), metadata.ino()) || metadata.uid() != owner || foreign_unit
    {
        left.push(format!(
            "Left {} because it belongs to another installation.",
            entry.path.display()
        ));
        return Ok(());
    }
    if entry.enrollment {
        fs::remove_dir_all(&entry.path)?;
    } else if metadata.is_dir() {
        if let Err(error) = fs::remove_dir(&entry.path) {
            if error.kind() != io::ErrorKind::DirectoryNotEmpty {
                return Err(error);
            }
            left.push(format!(
                "Left {} because it contains other files.",
                entry.path.display()
            ));
            return Ok(());
        }
    } else {
        fs::remove_file(&entry.path)?;
    }
    // The journal is the last durable deletion, even when /var and /etc have separate filesystems.
    fs::File::open(entry.path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

/// Retire the owned agent rules and leave the loader if another role needs it.
fn clear_firewall(root: &Path, state: &Snapshot) -> io::Result<bool> {
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    {
        use infraternal_plugin_mesh::host_firewall::{self, HostFirewallPaths};
        let paths = HostFirewallPaths::under(root);
        if journaled_policy(root, state, 0)?.is_some() {
            host_firewall::clear_installed_agent_rules_at(&paths, None)
                .map_err(io::Error::other)?;
            fs::File::open(root.join(BASE))?.sync_all()?;
        }
        Ok(existing(paths.server_policy_path())?.is_some()
            || existing(paths.agent_policy_path())?.is_some())
    }
    #[cfg(not(any(feature = "plugin-mesh", feature = "plugin-server")))]
    if journaled_policy(root, state, 0)?.is_some() {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Use a build with Mesh support to remove the installed host firewall.",
        ))
    } else {
        Ok(false)
    }
}

/// The live agent atomically rewrites its reserved policy when the Mesh UDP
/// listener changes. Verify that marked file against the original publication,
/// even if the current inode differs.
fn journaled_policy(root: &Path, state: &Snapshot, owner: u32) -> io::Result<Option<PathBuf>> {
    let path = root.join(FIREWALL_POLICY);
    if !state.created.iter().any(|entry| entry.path == path) || existing(&path)?.is_none() {
        return Ok(None);
    }
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    infraternal_plugin_mesh::host_firewall::read_policy_file_for_owner(&path, owner)
        .map_err(io::Error::other)?;
    #[cfg(not(any(feature = "plugin-mesh", feature = "plugin-server")))]
    let _ = owner;
    Ok(Some(path))
}

#[cfg(test)]
pub(in crate::up) mod tests {
    //! Exercise actual journal and filesystem transitions with an isolated service manager.
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::{
        cell::Cell,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
    };

    /// Seed the same committed journal and public layout that a Linux join leaves.
    pub(in crate::up) fn installed(root: &Path, owner: u32, host: Uuid) {
        let (mut journal, _) = Journal::open(root, owner).unwrap();
        journal.begin().unwrap();
        for (name, dir, enrollment) in [
            (BASE, true, false),
            ("var/lib/infraternal/agent", true, true),
            ("var/lib/infraternal/bin", true, false),
            ("var/lib/infraternal/bin/infraternal", false, false),
            (UNIT, false, false),
            (FIREWALL_UNIT, false, false),
            (FIREWALL_WANTS, false, false),
            (FIREWALL_POLICY, false, false),
            ("usr/local/bin/infraternal", false, false),
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            if dir {
                fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            } else if name == "usr/local/bin/infraternal" {
                std::os::unix::fs::symlink(SERVICE_BINARY, &path).unwrap();
            } else if name == UNIT {
                fs::write(&path, super::super::super::systemd_unit()).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            } else if name == FIREWALL_UNIT {
                fs::write(&path, super::super::set_aside::current_firewall_unit()).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            } else {
                fs::write(&path, b"fixture").unwrap();
            }
            #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
            if name == FIREWALL_POLICY {
                use infraternal_plugin_mesh::host_firewall;
                fs::write(
                    &path,
                    host_firewall::serialize_policy_file(&host_firewall::Policy::default())
                        .unwrap(),
                )
                .unwrap();
            }
            journal
                .record(&path, &fs::symlink_metadata(&path).unwrap(), enrollment)
                .unwrap();
        }
        let identity = root.join("var/lib/infraternal/agent/identity.json");
        fs::write(
            &identity,
            serde_json::to_vec(&serde_json::json!({
                "host_id": host, "execution_uid": owner, "server_name": "local",
                "public_origin": "https://local",
                "ca_der": "", "certificate_der": "", "key_der": ""
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(identity, fs::Permissions::from_mode(0o600)).unwrap();
        journal.commit().unwrap();
    }

    /// `uninstall --agent --system` of the install [`installed`] seeded under `root`, as the
    /// administrator runs it after the review, with stand-ins for the service manager and the
    /// kernel cleanup. It returns the lines the uninstall prints about what it left.
    pub(in crate::up) fn uninstall_system(
        root: &Path,
        owner: u32,
        host: Uuid,
    ) -> io::Result<Vec<String>> {
        let anchor = fs::symlink_metadata(root.join(journal::NAME))?;
        remove_system_with_stop_check(
            root,
            owner,
            host,
            false,
            &format!("{}:{}", anchor.dev(), anchor.ino()),
            |_| Ok(()),
            || Ok(true),
            |_, _| Ok((Vec::new(), false)),
        )
    }

    /// The uninstall's pending join is the one the link helper keeps (#801 L1).
    #[test]
    fn the_pending_join_is_the_link_helpers() {
        assert_eq!(
            Path::new("/").join(JOIN),
            Path::new(crate::up_link_helper::JOIN_DATA)
        );
    }

    /// The same Linux join resumes after stops, kernel cleanup, a backup, and unit unlink.
    #[test]
    fn linux_up_uninstall_resumes_through_published_boundaries() {
        let root = std::env::temp_dir().join(format!("lu-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        for failing_step in ["agent-stop", "kernel", "firewall-stop", "manager-reload"] {
            let trial = root.join(failing_step);
            fs::create_dir(&trial).unwrap();
            let host = Uuid::new_v4();
            installed(&trial, owner, host);
            let foreign = trial.join("usr/local/bin/infra");
            fs::write(&foreign, b"foreign command").unwrap();
            let before = review_at(&trial, owner, owner).unwrap();
            assert_eq!(before.host, Some(host));
            assert!(before.paths.contains(&trial.join(FIREWALL_WANTS)));
            let metadata = fs::symlink_metadata(before.anchor).unwrap();
            let anchor = format!("{}:{}", metadata.dev(), metadata.ino());
            let fired = Cell::new(false);
            let cut = |step| {
                if step == failing_step && !fired.replace(true) {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            };
            let interrupted = remove_at_with_stop_check(
                &trial,
                owner,
                host,
                true,
                &anchor,
                |args| match args {
                    ["stop", SERVICE_NAME] => cut("agent-stop"),
                    ["stop", HOST_FIREWALL_SERVICE] => cut("firewall-stop"),
                    ["daemon-reload"] => cut("manager-reload"),
                    _ => panic!("unexpected service action {args:?}"),
                },
                || Ok(true),
                |_, _| cut("kernel").map(|()| (Vec::new(), false)),
            )
            .unwrap_err();
            assert_eq!(interrupted.kind(), io::ErrorKind::Interrupted);
            assert_eq!(review_at(&trial, owner, owner).unwrap().host, Some(host));
            let base = trial.join(BASE);
            let backup = infraternal_plugin_api::uninstall_state::destination(
                &base,
                &host.simple().to_string(),
            );
            if failing_step == "manager-reload" {
                assert!(!trial.join(UNIT).exists());
                assert!(backup.join("enrollment/identity.json").is_file());
            }
            remove_at_with_stop_check(
                &trial,
                owner,
                host,
                true,
                &anchor,
                |_| Ok(()),
                || Ok(true),
                |_, _| Ok((Vec::new(), false)),
            )
            .unwrap();
            assert!(!base.exists());
            assert!(backup.join("enrollment/identity.json").is_file());
            assert!(!trial.join(journal::NAME).exists());
            assert!(!trial.join(UNIT).exists());
            assert!(!trial.join(FIREWALL_UNIT).exists());
            assert!(!trial.join(FIREWALL_POLICY).exists());
            assert!(!trial.join("usr/local/bin/infraternal").is_symlink());
            assert_eq!(fs::read(foreign).unwrap(), b"foreign command");
        }
        fs::remove_dir_all(root).unwrap();
    }

    /// An atomic listener update keeps the agent's policy owned without trusting an arbitrary file.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    #[test]
    fn linux_up_review_includes_a_rewritten_agent_firewall_policy() {
        let root = std::env::temp_dir().join(format!("lu-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        installed(&root, owner, Uuid::new_v4());
        let path = root.join(FIREWALL_POLICY);
        let previous = path.with_extension("old");
        fs::rename(&path, &previous).unwrap();
        fs::copy(&previous, &path).unwrap();
        let state = journal::inspect(&root, owner).unwrap();
        assert!(!state.recorded_inode(&path));
        assert_eq!(
            journaled_policy(&root, &state, owner).unwrap(),
            Some(path.clone())
        );
        assert!(
            review_at(&root, owner, owner)
                .unwrap()
                .paths
                .contains(&path)
        );
        fs::write(&path, b"foreign policy").unwrap();
        assert!(journaled_policy(&root, &state, owner).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    /// Uninstall must neither stop nor delete a foreign firewall unit that kept the
    /// recorded inode, and must refuse when the agent unit itself fails the ownership proof (#1075).
    #[test]
    fn linux_up_uninstall_leaves_foreign_units_in_recorded_inodes() {
        let root = std::env::temp_dir().join(format!("lu-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        let host = Uuid::new_v4();
        installed(&root, owner, host);

        let firewall_unit = root.join(FIREWALL_UNIT);
        let before = fs::symlink_metadata(&firewall_unit).unwrap();
        fs::write(&firewall_unit, b"[Service]\n").unwrap();
        let after = fs::symlink_metadata(&firewall_unit).unwrap();
        assert_eq!(
            (before.dev(), before.ino()),
            (after.dev(), after.ino()),
            "the replacement did not keep the recorded inode"
        );

        let metadata = fs::symlink_metadata(root.join(journal::NAME)).unwrap();
        let anchor = format!("{}:{}", metadata.dev(), metadata.ino());
        let calls = std::cell::RefCell::new(Vec::<String>::new());
        let left = remove_at_with_stop_check(
            &root,
            owner,
            host,
            false,
            &anchor,
            |args| {
                calls.borrow_mut().push(args.join(" "));
                Ok(())
            },
            || Ok(true),
            |_, _| Ok((Vec::new(), false)),
        )
        .unwrap();

        let calls = calls.into_inner();
        assert!(
            !calls
                .iter()
                .any(|call| call == &format!("stop {HOST_FIREWALL_SERVICE}")),
            "uninstall stopped a foreign firewall unit: {calls:?}"
        );
        assert_eq!(fs::read(&firewall_unit).unwrap(), b"[Service]\n");
        assert!(
            left.iter()
                .any(|line| line.contains(&firewall_unit.display().to_string())),
            "missing left note for foreign firewall unit: {left:?}"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
