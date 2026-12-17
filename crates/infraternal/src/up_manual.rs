//! The exact commands `up` prints when it finds an infraternal agent install it didn't make
//! (D545). In this release `up` never moves such an install itself: it stops, changes
//! nothing, and prints one command per step, joined by `&&` so the list stops at the first
//! command that fails. The person runs them as printed (the moves with
//! sudo), then runs `up` again as the text says, which goes on. Every step is tested as
//! printed, by a person who isn't root, on a real device (the vm-row program and install
//! rows).
//!
//! Only the files an agent install makes are ever given a command, each by its fixed name:
//! the agent's unit and its enablement link, the agent unit's own drop-in folder, a
//! `/usr/local/bin/infraternal` that isn't one `up` keeps, and the data folder's `agent`,
//! `bin` and `host-firewall-agent.json`. No name read from a folder listing ever goes into a
//! command. Before any command is worked out, the root and every folder on
//! the way to each of those files must be a real folder (no link), root's, and closed to
//! other accounts' writes; otherwise nobody but root decides what a path names by the time the
//! person runs the command, and `up` names the folder and why, with no command.
//!
//! What `up` names with no command (the other-software rule, `inspect::OTHER_SOFTWARE`):
//! - a folder on the way that fails that check;
//! - anything else in the data folder that no agent or server install makes, its name
//!   escaped (`inspect::shown`);
//! - the drop-in folder for every unit whose name starts `infraternal-`
//!   (`infraternal-.service.d`), which a server's units share, and one for
//!   the firewall loader's unit (`infraternal-firewall.service.d`), which a server's install
//!   may own.
//!
//! The steps, in order:
//! 1. When the program running `up` is among the files to move (the PATH command, or the
//!    data folder's `bin` it links to), the commands that save a fresh, verified copy into a
//!    new folder only the person can open (`FRESH_COPY_COMMANDS`, no sudo); the last command
//!    of all prints that copy's path and what to run (`fresh_copy_run`), so a failed
//!    download leaves nothing moved and nothing to run.
//!    Never a copy of the file found on disk.
//! 2. `sudo systemctl stop infraternal-agent.service`, when its unit file is in /etc or the
//!    service manager shows it running (a transient unit has no file), so
//!    nothing runs from the files about to move.
//! 3. `sudo mkdir -m 0700 <kept>`: a new folder only root can read, for the keys and any
//!    Secrets. `<kept>` is `/var/lib/infraternal-kept-<n>`, the first `n` from 1 with no
//!    such entry when `up` prints it, so nothing kept earlier is ever in the way or replaced.
//! 4. One `sudo mkdir -p <kept>/<parent> && sudo mv <path> <kept>/<parent>/` per path: every
//!    file keeps its place under `<kept>`, so no two can collide (the unit and its link share
//!    a name). `up`'s own `/usr/local/bin/infraternal` link moves too when the `bin` it points
//!    into moves, so no command is left pointing at nothing. One entry
//!    reached by two paths (`/lib` and `/usr/lib` on a merged `/usr`) moves once (P2-6);
//!    two hard links are two entries and each moves.
//! 5. `sudo systemctl daemon-reload` when a service file or drop-in moved, or the service
//!    manager still has the agent's unit loaded from a file that is gone (a person stopped after the moves).
//! 6. `sudo systemctl reset-failed infraternal-agent.service` when the manager shows a unit
//!    with no file failed: it stays known after its file is gone, which the preflight refuses.
//!
//! The service manager is asked only on the real root ([`manager_steps`]); steps 2, 5 and 6
//! come from it only for a unit with no file on disk, so a packaged unit never gets one.
//! 7. `sudo chmod 0711 /var/lib/infraternal` when the data folder is root's with another
//!    mode: the mode an install gives it, which the preflight requires.
//!
//! Paths an unfinished install of `up`'s own records are left to its recovery and never
//! named, and so is what a server keeps in the data folder: the installer's own list,
//! [`SERVER_BASE_ENTRIES`](super::SERVER_BASE_ENTRIES), so the two can't drift (#1060).

use super::{
    BASE_DATA, PATH_BINARY, SERVICE_NAME, existing, journal, owns_recovery_path, remaining,
};
use std::{collections::BTreeSet, ffi::OsStr, fs, io, os::unix::fs::MetadataExt, path::Path};

/// The agent's unit and its enablement link, relative to the root, in the order they move.
const SERVICE_FILES: [&str; 2] = [
    "etc/systemd/system/infraternal-agent.service",
    "etc/systemd/system/multi-user.target.wants/infraternal-agent.service",
];

/// The data folder entries an agent install makes: the only ones a command moves.
const AGENT_ENTRIES: [&str; 3] = ["agent", "bin", "host-firewall-agent.json"];

/// The agent unit's own drop-in folder: an install's, so it moves.
const AGENT_DROP_IN: &str = "infraternal-agent.service.d";

/// Drop-in folders `up` names but never moves: the one for every `infraternal-` unit,
/// shared with a server's, and the firewall loader's, which a server's install may own.
const SHARED_DROP_INS: [&str; 2] = ["infraternal-.service.d", "infraternal-firewall.service.d"];

/// The folders whose files the service manager reads, relative to the root: moving anything
/// from them needs a reload.
const MANAGER_FOLDERS: [&str; 4] = [
    "etc/systemd/",
    "run/systemd/",
    "usr/lib/systemd/",
    "lib/systemd/",
];

/// How the person runs `up` once the commands are done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::up) enum Rerun {
    /// The same command again.
    Same,
    /// The same command with `--start-over`: a join settle's recovery whose agent folder the
    /// commands move can only start over.
    StartOver,
}

/// What [`foreign_paths`] found that `up` didn't make.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Found {
    /// The paths to move, relative to the root, in the order the steps move them; empty when
    /// there is nothing.
    Move(Vec<String>),
    /// Something `up` names with no command, and why, as the sentence the text prints.
    Name(String),
}

/// Why the folder at `path` can't be named in a command run as root, if it can't: a link,
/// not a folder, not `owner`'s, or open to other accounts' writes. `None` for a folder that
/// passes, or none there.
///
/// # Errors
/// The folder can't be inspected.
fn untrusted(path: &Path, owner: u32) -> io::Result<Option<&'static str>> {
    let Some(metadata) = existing(path)? else {
        return Ok(None);
    };
    Ok(if metadata.file_type().is_symlink() {
        Some("is a link")
    } else if !metadata.is_dir() {
        Some("isn't a folder")
    } else if metadata.uid() != owner {
        Some("isn't root's")
    } else if metadata.mode() & 0o022 != 0 {
        Some("can be changed by accounts other than root")
    } else {
        None
    })
}

/// The first folder from `root` down to the parent of `relative` that fails [`untrusted`],
/// as the sentence `up` prints, or `None` when they all pass. The root itself is checked too.
///
/// # Errors
/// A folder can't be inspected.
fn untrusted_on_the_way(root: &Path, relative: &str, owner: u32) -> io::Result<Option<String>> {
    let mut folder = root.to_path_buf();
    let parents = Path::new(relative)
        .parent()
        .into_iter()
        .flat_map(Path::components);
    for next in std::iter::once(None).chain(parents.map(Some)) {
        if let Some(next) = next {
            folder.push(next);
        }
        if let Some(reason) = untrusted(&folder, owner)? {
            return Ok(Some(format!(
                "{} {reason}, so up won't print commands that run as root there.",
                super::inspect::shown(&folder.to_string_lossy())
            )));
        }
    }
    Ok(None)
}

/// Everything under `root` an infraternal agent install `up` didn't make left
/// ([`Found::Move`], relative to `root`, in the order the steps move them: the unit and its
/// link, the command on the PATH, the agent unit's drop-ins, then the data folder's agent
/// entries), or the first thing `up` names with no command ([`Found::Name`]); see the module
/// docs.
///
/// # Errors
/// A path can't be inspected.
pub(super) fn foreign_paths(
    root: &Path,
    owner: u32,
    recovery: &journal::Snapshot,
) -> io::Result<Found> {
    let mut paths = Vec::new();
    for relative in SERVICE_FILES {
        let candidate = root.join(relative);
        let is_ours = if relative == SERVICE_FILES[0] {
            recovery.owns_unit(root, owner, super::set_aside::ManagedUnit::Agent)
        } else {
            recovery.owns(&candidate)
        };
        if !is_ours && existing(&candidate)?.is_some() {
            paths.push(relative.to_owned());
        }
    }
    // The command on the PATH, unless it is one `up` keeps (its own link, or a server's
    // published CLI; `known_path_link`).
    let local = PATH_BINARY.trim_start_matches('/');
    let path_link = remaining(&root.join(local), recovery)?;
    if let Some(metadata) = &path_link
        && !super::known_path_link(root, &root.join(local), metadata, owner)?
    {
        paths.push(local.to_owned());
    }
    for folder in super::set_aside::DROP_IN_FOLDERS {
        for name in SHARED_DROP_INS {
            let path = root.join(folder).join(name);
            if remaining(&path, recovery)?.is_some() {
                return Ok(Found::Name(shared_drop_in_text(&path, name)));
            }
        }
        let relative = format!("{folder}/{AGENT_DROP_IN}");
        if remaining(&root.join(&relative), recovery)?.is_some() {
            paths.push(relative);
        }
    }
    let base = root.join(BASE_DATA);
    if let Some(sentence) = untrusted_on_the_way(root, &format!("{BASE_DATA}/agent"), owner)? {
        // The data folder or one above it: nothing in it can be named in a command.
        if existing(&base)?.is_some() {
            return Ok(Found::Name(sentence));
        }
    }
    let mut unknown = BTreeSet::new();
    match fs::read_dir(&base) {
        Ok(entries) => {
            // Only to name what no install makes; never a name for a command.
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                // What a server and a pending join keep there is never an agent install's and
                // never named: the installer's own list, so the two can't differ (#1060).
                if owns_recovery_path(root, recovery, &entry.path())
                    || super::SERVER_BASE_ENTRIES
                        .iter()
                        .chain(&AGENT_ENTRIES)
                        .any(|known| name.as_os_str() == OsStr::new(known))
                {
                    continue;
                }
                unknown.insert(super::inspect::shown(&name.to_string_lossy()).into_owned());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        // An ordinary account can pass through the 0711 data folder but not list it; the
        // root pass that follows lists it.
        Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied
                && nix::unistd::geteuid().as_raw() != owner => {}
        Err(error) => return Err(error),
    }
    if !unknown.is_empty() {
        let names: Vec<String> = unknown.into_iter().collect();
        return Ok(Found::Name(format!(
            "{} holds {}, which no infraternal install makes.",
            super::inspect::shown(&base.to_string_lossy()),
            names.join(", ")
        )));
    }
    for name in AGENT_ENTRIES {
        if remaining(&base.join(name), recovery)?.is_some() {
            paths.push(format!("{BASE_DATA}/{name}"));
        }
    }
    // `up`'s own PATH link points into `bin`: when `bin` moves, the link moves with it.
    let bin = format!("{BASE_DATA}/bin");
    if paths.contains(&bin)
        && !paths.iter().any(|path| path == local)
        && path_link.is_some()
        && fs::read_link(root.join(local))
            .is_ok_and(|target| target == Path::new(super::super::SERVICE_BINARY))
    {
        let at = paths
            .iter()
            .position(|path| path.starts_with(BASE_DATA))
            .unwrap_or(paths.len());
        paths.insert(at, local.to_owned());
    }
    // One entry reached by two paths moves once: the first path, in the order above. Two
    // paths name one entry when their folders are one folder (after links) and the names
    // match, as `/lib` and `/usr/lib` do on a merged `/usr`. Never by the entry's own inode:
    // a hard link is a second name in its folder, which needs its own command, or it stays
    // behind and the next run refuses again.
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for relative in paths {
        let path = root.join(&relative);
        let identity = match (existing(&path)?, path.parent(), path.file_name()) {
            (Some(_), Some(parent), Some(name)) => {
                let folder = fs::metadata(parent)?;
                Some((folder.dev(), folder.ino(), name.to_owned()))
            }
            _ => None,
        };
        if identity.is_none_or(|identity| seen.insert(identity)) {
            unique.push(relative);
        }
    }
    // The kept folder the steps make sits in /var/lib too.
    let kept = (!unique.is_empty()).then_some("var/lib/infraternal-kept-1");
    for relative in unique.iter().map(String::as_str).chain(kept) {
        if let Some(sentence) = untrusted_on_the_way(root, relative, owner)? {
            return Ok(Found::Name(sentence));
        }
    }
    Ok(Found::Move(unique))
}

/// The sentence naming a drop-in folder `up` never moves (see [`SHARED_DROP_INS`]).
fn shared_drop_in_text(path: &Path, name: &str) -> String {
    let path = super::inspect::shown(&path.to_string_lossy()).into_owned();
    if name == SHARED_DROP_INS[0] {
        format!(
            "{path} changes every service whose name starts with infraternal-, a server's too, so up won't give a command that moves it."
        )
    } else {
        format!(
            "{path} changes infraternal-firewall.service, which a server's install may own, so up won't give a command that moves it."
        )
    }
}

/// What the service manager says about the agent's unit, as steps: (stop it, reload, reset
/// its failed state). From `systemctl show` lines for `LoadState`, `ActiveState` and
/// `FragmentPath`; `exists` says whether a file is there. Only a unit with no file on disk
/// gets a step: one loaded from a file that is gone (moved, with no reload after), a
/// transient one, or one the manager still lists after its file went. A unit with a file is
/// the preflight's to name: its own text, never a command for a packaged service. Anything
/// this can't read asks for nothing, and the preflight that follows refuses on its own.
fn manager_steps(answer: &str, exists: impl Fn(&Path) -> bool) -> (bool, bool, bool) {
    let property = |name: &str| super::inspect::property(answer, name);
    let fragment = property("FragmentPath=").unwrap_or("");
    let gone = !fragment.is_empty() && !exists(Path::new(fragment));
    let off_disk = fragment.is_empty() || gone || fragment.starts_with("/run/systemd/transient/");
    let active = property("ActiveState=");
    // Anything but stopped or failed still runs, or is about to.
    let stop = off_disk && active.is_some_and(|state| !matches!(state, "inactive" | "failed"));
    let reload = gone && property("LoadState=") == Some("loaded");
    let reset = off_disk && active == Some("failed");
    (stop, reload, reset)
}

/// Ask the device's trusted service manager about the agent's unit ([`manager_steps`]). Only
/// on the real root, and never while an unfinished install of `up`'s own records the unit:
/// its recovery deals with that one. Nothing when there is no trusted manager or it can't
/// answer.
fn manager_state(root: &Path, recovery: &journal::Snapshot) -> (bool, bool, bool) {
    if root != Path::new("/") || recovery.owns_unit(root, 0, super::set_aside::ManagedUnit::Agent) {
        return (false, false, false);
    }
    let Ok(systemctl) = super::super::trusted_tool(
        &super::super::SYSTEMCTL_CANDIDATES,
        super::super::Failure::NoSystemd,
    ) else {
        return (false, false, false);
    };
    let arguments = [
        "show",
        "--no-pager",
        "--property=LoadState",
        "--property=ActiveState",
        "--property=FragmentPath",
        SERVICE_NAME,
    ]
    .map(OsStr::new);
    match super::inspect::manager(&systemctl, &arguments) {
        Ok(answer) => manager_steps(&answer, |path| {
            existing(path).is_ok_and(|found| found.is_some())
        }),
        Err(_) => (false, false, false),
    }
}

/// The refusal text with the steps for what [`foreign_paths`] found under `root`, or `None`
/// when it found nothing. See the module docs for the steps and their order; `rerun` is how
/// the text says to run `up` once they are done.
///
/// # Errors
/// As [`foreign_paths`].
pub(super) fn manual_steps(
    root: &Path,
    owner: u32,
    recovery: &journal::Snapshot,
    rerun: Rerun,
) -> io::Result<Option<String>> {
    steps_text(
        root,
        owner,
        recovery,
        rerun,
        running_program(),
        manager_state(root, recovery),
    )
}

/// [`manual_steps`] for what one [`foreign_paths`] call already `found`, so a caller that
/// needs the typed finding too (`server init`, #901 G2) scans once and gets the same text.
///
/// # Errors
/// A path can't be read.
#[cfg(all(feature = "plugin-server", target_os = "linux"))]
pub(super) fn manual_steps_found(
    root: &Path,
    owner: u32,
    recovery: &journal::Snapshot,
    rerun: Rerun,
    found: Found,
) -> io::Result<Option<String>> {
    steps_for(
        found,
        root,
        owner,
        rerun,
        running_program(),
        manager_state(root, recovery),
    )
}

/// The device and inode of the program this process runs, or `None` when it can't be read.
fn running_program() -> Option<(u64, u64)> {
    fs::metadata("/proc/self/exe")
        .ok()
        .map(|program| (program.dev(), program.ino()))
}

/// The first sentence of every text here.
pub(in crate::up) const HEADER: &str = "This device has an infraternal agent install that infraternal up didn't make, so up stops here and changes nothing.";

/// [`manual_steps`] with the running program's device and inode and the manager's answer
/// ([`manager_steps`]) given, so a test can make a scratch file the running one.
fn steps_text(
    root: &Path,
    owner: u32,
    recovery: &journal::Snapshot,
    rerun: Rerun,
    running: Option<(u64, u64)>,
    manager: (bool, bool, bool),
) -> io::Result<Option<String>> {
    steps_for(
        foreign_paths(root, owner, recovery)?,
        root,
        owner,
        rerun,
        running,
        manager,
    )
}

/// The text [`steps_text`] gives for what [`foreign_paths`] `found`.
fn steps_for(
    found: Found,
    root: &Path,
    owner: u32,
    rerun: Rerun,
    running: Option<(u64, u64)>,
    (stop, reload, reset): (bool, bool, bool),
) -> io::Result<Option<String>> {
    let paths = match found {
        Found::Name(sentence) => {
            return Ok(Some(format!(
                "{HEADER} {sentence} {}",
                super::inspect::OTHER_SOFTWARE
            )));
        }
        Found::Move(paths) => paths,
    };
    if paths.is_empty() && !stop && !reload && !reset {
        return Ok(None);
    }
    let mut steps = Vec::new();
    // The program running `up` is about to move: the person downloads a fresh copy first.
    let moves = |relative: &str| paths.iter().any(|path| path == relative);
    let is_running = |relative: &str| {
        fs::metadata(root.join(relative))
            .is_ok_and(|program| Some((program.dev(), program.ino())) == running)
    };
    let local = PATH_BINARY.trim_start_matches('/');
    let program = super::super::SERVICE_BINARY.trim_start_matches('/');
    let moving = (moves(local) && is_running(local))
        || (moves(&format!("{BASE_DATA}/bin")) && is_running(program));
    // Where the installer gives no fresh copy (x86-64 Linux only), the steps move the install
    // aside all the same and the person adds the device from the app afterwards.
    let copy = if moving {
        super::super::fresh_copy_commands()
    } else {
        None
    };
    let fresh = copy.is_some();
    if let Some(copy) = copy {
        steps.extend(copy.map(str::to_owned));
    }
    if stop || moves(SERVICE_FILES[0]) {
        steps.push(format!("sudo systemctl stop {SERVICE_NAME}"));
    }
    let kept = if paths.is_empty() {
        None
    } else {
        let mut number = 1_u32;
        let kept = loop {
            let kept = root.join(format!("var/lib/infraternal-kept-{number}"));
            if existing(&kept)?.is_none() {
                break kept;
            }
            number = number
                .checked_add(1)
                .ok_or_else(|| io::Error::other("no free name for the kept folder"))?;
        };
        steps.push(format!("sudo mkdir -m 0700 {}", word(&kept)));
        for relative in &paths {
            let into = Path::new(relative)
                .parent()
                .map_or_else(|| kept.clone(), |parent| kept.join(parent));
            steps.push(format!(
                "sudo mkdir -p {into} && sudo mv {from} {into}/",
                into = word(&into),
                from = word(&root.join(relative)),
            ));
        }
        Some(kept)
    };
    if reload
        || paths.iter().any(|path| {
            MANAGER_FOLDERS
                .iter()
                .any(|folder| path.starts_with(folder))
        })
    {
        steps.push("sudo systemctl daemon-reload".to_owned());
    }
    if reset {
        steps.push(format!("sudo systemctl reset-failed {SERVICE_NAME}"));
    }
    let base = root.join(BASE_DATA);
    if !paths.is_empty()
        && let Some(metadata) = existing(&base)?
        && metadata.is_dir()
        && metadata.uid() == owner
        && metadata.mode() & 0o7777 != 0o711
    {
        steps.push(format!("sudo chmod 0711 {}", word(&base)));
    }
    if fresh {
        steps.push(super::super::fresh_copy_run(rerun == Rerun::StartOver).to_owned());
    }
    let again = match (moving, fresh, rerun) {
        (true, true, _) => {
            "then run the fresh copy as the last one says (this program moves too, so the first commands get a fresh copy, which the installer checks)"
        }
        (true, false, _) => {
            "then add this device from Devices in the app, which installs the build for this device (this program moves too, and up can get a fresh copy of infraternal only on x86-64 Linux)"
        }
        (false, _, Rerun::Same) => "then run the same infraternal up command again",
        (false, _, Rerun::StartOver) => {
            "then run the same infraternal up command again with --start-over"
        }
    };
    let mut text = match &kept {
        Some(kept) => format!(
            "{HEADER} To keep its keys and any Secrets and go on, run these commands, which move it into {} and stop at the first one that fails, {again}:",
            super::inspect::shown(&kept.to_string_lossy())
        ),
        None => format!(
            "{HEADER} The service manager still has its service. To go on, run these commands, which stop at the first one that fails, {again}:"
        ),
    };
    text.push('\n');
    text.push_str(&super::super::chained(&steps));
    Ok(Some(text))
}

/// `path` as one shell word: as it is when it has only characters a shell leaves alone,
/// else in single quotes. Every path here is a fixed name under the root `up` was given.
fn word(path: &Path) -> String {
    let text = path.display().to_string();
    if !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-+:@".contains(&byte))
    {
        text
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    //! The steps text for a scratch root: the order, the kept folder, the quoting, and every
    //! case where a command must not be printed.
    use super::{Found, Rerun};
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _},
        path::{Path, PathBuf},
    };

    /// No answer from the service manager (a scratch root is never asked).
    const QUIET: (bool, bool, bool) = (false, false, false);

    /// A scratch root, mode 0755 like `/`, whatever this process's umask.
    fn scratch() -> PathBuf {
        let root = std::env::temp_dir().join(format!("manual-{}", uuid::Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o755).create(&root).unwrap();
        root
    }

    /// Make `relative` and every folder above it under `root`, each mode 0755.
    fn folders(root: &Path, relative: &str) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(root.join(relative))
            .unwrap();
    }

    /// This test's account, the owner a scratch root stands in for root with.
    fn owner() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    /// The text's commands, one per line after the first, without the `&&` that joins each
    /// to the next. Every line but the last has one.
    fn steps(text: &str) -> Vec<String> {
        let lines = text.lines().skip(1).collect::<Vec<_>>();
        lines
            .iter()
            .enumerate()
            .map(|(at, line)| {
                let line = line.trim();
                if at + 1 == lines.len() {
                    assert!(!line.ends_with("&&"), "{text}");
                    line.to_owned()
                } else {
                    line.strip_suffix(" &&")
                        .unwrap_or_else(|| panic!("not joined by &&: {text}"))
                        .to_owned()
                }
            })
            .collect()
    }

    /// The text names something and gives no command, under the other-software rule.
    fn named_only(text: &str) {
        super::super::inspect::assert_no_command(text);
        assert!(
            text.ends_with(super::super::inspect::OTHER_SOFTWARE),
            "{text}"
        );
        assert!(!text.chars().any(char::is_control), "{text:?}");
    }

    /// What `server init --system` leaves in the data folder (every name the installer's
    /// list keeps there) is no install `up` stops for: `up` on a fresh server finds nothing
    /// to move or name, so the server's own device can be added (#1060).
    #[test]
    fn a_fresh_server_init_layout_is_not_foreign() {
        let root = scratch();
        for folder in ["server", "releases/current/web", "tls", "join"] {
            folders(&root, &format!("var/lib/infraternal/{folder}"));
        }
        fs::write(
            root.join("var/lib/infraternal/host-firewall-server.json"),
            "{}",
        )
        .unwrap();
        let none = super::journal::Snapshot::default();
        assert_eq!(
            super::foreign_paths(&root, owner(), &none).unwrap(),
            Found::Move(Vec::new())
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// A foreign unit, its link, a drop-in and an agent folder give one command each, in the
    /// module docs' order, with the service stopped first and the manager reloaded after.
    #[test]
    fn every_foreign_path_gets_one_command_in_order() {
        let root = scratch();
        for folder in [
            "etc/systemd/system/multi-user.target.wants",
            "etc/systemd/system/infraternal-agent.service.d",
            "var/lib/infraternal/agent",
            "var/lib/infraternal/server",
        ] {
            folders(&root, folder);
        }
        fs::write(root.join(super::SERVICE_FILES[0]), "[Service]\n").unwrap();
        std::os::unix::fs::symlink("/elsewhere", root.join(super::SERVICE_FILES[1])).unwrap();
        let none = super::journal::Snapshot::default();
        assert_eq!(
            super::foreign_paths(&root, owner(), &none).unwrap(),
            Found::Move(
                [
                    super::SERVICE_FILES[0],
                    super::SERVICE_FILES[1],
                    "etc/systemd/system/infraternal-agent.service.d",
                    "var/lib/infraternal/agent",
                ]
                .map(str::to_owned)
                .to_vec()
            )
        );
        let text = super::manual_steps(&root, owner(), &none, Rerun::Same)
            .unwrap()
            .unwrap();
        let kept = text
            .split_once("move it into ")
            .and_then(|(_, rest)| rest.split_once(" and stop at the first one that fails, then"))
            .map(|(kept, _)| kept.to_owned())
            .unwrap();
        let r = root.display();
        assert_eq!(
            steps(&text),
            [
                "sudo systemctl stop infraternal-agent.service".to_owned(),
                format!("sudo mkdir -m 0700 {kept}"),
                format!(
                    "sudo mkdir -p {kept}/etc/systemd/system && sudo mv {r}/etc/systemd/system/infraternal-agent.service {kept}/etc/systemd/system/"
                ),
                format!(
                    "sudo mkdir -p {kept}/etc/systemd/system/multi-user.target.wants && sudo mv {r}/etc/systemd/system/multi-user.target.wants/infraternal-agent.service {kept}/etc/systemd/system/multi-user.target.wants/"
                ),
                format!(
                    "sudo mkdir -p {kept}/etc/systemd/system && sudo mv {r}/etc/systemd/system/infraternal-agent.service.d {kept}/etc/systemd/system/"
                ),
                format!(
                    "sudo mkdir -p {kept}/var/lib/infraternal && sudo mv {r}/var/lib/infraternal/agent {kept}/var/lib/infraternal/"
                ),
                "sudo systemctl daemon-reload".to_owned(),
                format!("sudo chmod 0711 {r}/var/lib/infraternal"),
            ]
        );
        assert_eq!(kept, format!("{r}/var/lib/infraternal-kept-1"));
        assert!(
            text.contains("then run the same infraternal up command again:"),
            "{text}"
        );
        // One kept earlier is never in the way: the next number is used.
        fs::create_dir(root.join("var/lib/infraternal-kept-1")).unwrap();
        let text = super::manual_steps(&root, owner(), &none, Rerun::Same)
            .unwrap()
            .unwrap();
        assert!(
            text.contains(&format!(
                "move it into {r}/var/lib/infraternal-kept-2 and stop"
            )),
            "{text}"
        );
        // A join settle's recovery whose agent folder these move can only start over, so
        // the text says so.
        let text = super::manual_steps(&root, owner(), &none, Rerun::StartOver)
            .unwrap()
            .unwrap();
        assert!(
            text.contains("then run the same infraternal up command again with --start-over:"),
            "{text}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// A `/usr/local/bin/infraternal` that isn't `up`'s own link moves into the kept folder;
    /// `up`'s own link stays. When it is the running program, the first step is the install
    /// command that saves a fresh copy, never a copy of that file.
    #[test]
    fn a_command_on_the_path_up_didnt_link_moves_aside() {
        let root = scratch();
        folders(&root, "usr/local/bin");
        let local = root.join("usr/local/bin/infraternal");
        let none = super::journal::Snapshot::default();
        // up's own link and a server's published CLI (its image proven) are kept; any other
        // target, or a server image others could change, is named.
        super::super::place_release_image(&root);
        for kept in [
            super::super::super::SERVICE_BINARY,
            super::super::super::RELEASE_CLI_IMAGE,
        ] {
            std::os::unix::fs::symlink(kept, &local).unwrap();
            assert_eq!(
                super::manual_steps(&root, owner(), &none, Rerun::Same).unwrap(),
                None,
                "{kept}"
            );
            fs::remove_file(&local).unwrap();
        }
        let moves_local = |root: &Path| {
            matches!(
                super::foreign_paths(root, owner(), &none).unwrap(),
                Found::Move(paths) if paths.contains(&"usr/local/bin/infraternal".to_owned())
            )
        };
        for target in [
            "/usr/local/lib/infraternal/other",
            "usr/local/lib/infraternal/infraternal",
        ] {
            std::os::unix::fs::symlink(target, &local).unwrap();
            assert!(moves_local(&root), "{target}");
            fs::remove_file(&local).unwrap();
        }
        let image = root.join("usr/local/lib/infraternal/infraternal");
        std::os::unix::fs::symlink(super::super::super::RELEASE_CLI_IMAGE, &local).unwrap();
        for (path, mode) in [
            (image.clone(), 0o775),
            (image.parent().unwrap().to_path_buf(), 0o777),
        ] {
            let before = fs::metadata(&path).unwrap().permissions().mode();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(moves_local(&root), "{} at {mode:o}", path.display());
            fs::set_permissions(&path, fs::Permissions::from_mode(before)).unwrap();
        }
        fs::remove_file(&local).unwrap();
        fs::write(&local, "#!/bin/sh\n").unwrap();
        let r = root.display();
        let text = super::steps_text(&root, owner(), &none, Rerun::Same, None, QUIET)
            .unwrap()
            .unwrap();
        assert_eq!(
            steps(&text),
            [
                format!("sudo mkdir -m 0700 {r}/var/lib/infraternal-kept-1"),
                format!(
                    "sudo mkdir -p {r}/var/lib/infraternal-kept-1/usr/local/bin && sudo mv {r}/usr/local/bin/infraternal {r}/var/lib/infraternal-kept-1/usr/local/bin/"
                ),
            ]
        );
        let metadata = fs::metadata(&local).unwrap();
        let running = Some((metadata.dev(), metadata.ino()));
        let text = super::steps_text(&root, owner(), &none, Rerun::Same, running, QUIET)
            .unwrap()
            .unwrap();
        let steps = steps(&text);
        let fresh = super::super::super::FRESH_COPY_COMMANDS;
        assert_eq!(steps[..fresh.len()], fresh);
        assert_eq!(steps.len(), fresh.len() + 3);
        assert_eq!(
            steps.last().unwrap(),
            super::super::super::fresh_copy_run(false)
        );
        assert!(!text.contains("cp "), "{text}");
        assert!(
            text.contains(
                "then run the fresh copy as the last one says (this program moves too, so the first commands get a fresh copy, which the installer checks):"
            ),
            "{text}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// `up`'s own PATH link points into the data folder's `bin`: when `bin` moves, the link
    /// moves with it, so no command is left pointing at nothing; and when the running program
    /// is the one in `bin`, the fresh copy comes first.
    #[test]
    fn the_path_link_moves_with_the_program_it_points_to() {
        let root = scratch();
        folders(&root, "usr/local/bin");
        folders(&root, "var/lib/infraternal/bin");
        let program = root.join("var/lib/infraternal/bin/infraternal");
        fs::write(&program, "#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(
            super::super::super::SERVICE_BINARY,
            root.join("usr/local/bin/infraternal"),
        )
        .unwrap();
        let none = super::journal::Snapshot::default();
        assert_eq!(
            super::foreign_paths(&root, owner(), &none).unwrap(),
            Found::Move(
                ["usr/local/bin/infraternal", "var/lib/infraternal/bin"]
                    .map(str::to_owned)
                    .to_vec()
            )
        );
        let metadata = fs::metadata(&program).unwrap();
        let running = Some((metadata.dev(), metadata.ino()));
        let text = super::steps_text(&root, owner(), &none, Rerun::StartOver, running, QUIET)
            .unwrap()
            .unwrap();
        let steps = steps(&text);
        let fresh = super::super::super::FRESH_COPY_COMMANDS;
        assert_eq!(steps[..fresh.len()], fresh);
        assert_eq!(
            steps.last().unwrap(),
            super::super::super::fresh_copy_run(true)
        );
        assert!(
            text.ends_with(r#"with the same options and --start-over.\n' "${fresh##*/}""#),
            "{text}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// A scratch root whose PATH command is the running program, with a home folder only
    /// this account can open, and the text `up` prints for it.
    fn running_program_moves() -> (PathBuf, PathBuf, String) {
        running_program_moves_home("home")
    }

    /// [`running_program_moves`] with the home folder at `home` under the scratch root.
    fn running_program_moves_home(home: &str) -> (PathBuf, PathBuf, String) {
        let root = scratch();
        folders(&root, "usr/local/bin");
        folders(&root, "var/lib");
        let local = root.join("usr/local/bin/infraternal");
        fs::write(&local, "#!/bin/sh\n").unwrap();
        let home = root.join(home);
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        let none = super::journal::Snapshot::default();
        let metadata = fs::metadata(&local).unwrap();
        let running = Some((metadata.dev(), metadata.ino()));
        let text = super::steps_text(&root, owner(), &none, Rerun::Same, running, QUIET)
            .unwrap()
            .unwrap();
        (root, home, text)
    }

    /// The printed commands pasted whole into one shell, as the person would, with `sudo`
    /// dropped, `HOME` the scratch home and `curl` the script `fetch`: the shell's success
    /// and what it printed.
    fn paste(root: &Path, home: &Path, text: &str, fetch: &str) -> (bool, String) {
        let output = pasted(root, home, text, fetch);
        (
            output.status.success(),
            String::from_utf8(output.stdout).unwrap(),
        )
    }

    /// [`paste`], with all of the shell's output. A `stat` stand-in answers for the folders
    /// above `root`, which a test can't choose, as root's and not writable by others, and for
    /// the path written in `root/foreign`, if any, as another account's; everything else
    /// under `root` is the real `stat`'s answer.
    fn pasted(root: &Path, home: &Path, text: &str, fetch: &str) -> std::process::Output {
        let tools = root.join("tools");
        folders(root, "tools");
        let curl = tools.join("curl");
        fs::write(&curl, fetch).unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();
        let real = fs::canonicalize(root).unwrap();
        let stat = tools.join("stat");
        fs::write(
            &stat,
            format!(
                "#!/bin/sh\nforeign='{real}/foreign'\nif [ -f \"$foreign\" ] && [ \"$4\" = \"$(cat \"$foreign\")\" ]; then echo '4242 drwx------'; exit 0; fi\ncase \"$4\" in '{real}'|'{real}'/*) PATH=/usr/bin:/bin exec stat \"$@\" ;; esac\necho '0 drwxr-xr-x'\n",
                real = real.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&stat, fs::Permissions::from_mode(0o755)).unwrap();
        let (_, commands) = text.split_once('\n').unwrap();
        std::process::Command::new("sh")
            .args(["-c", &commands.replace("sudo ", "")])
            .env_clear()
            .env("HOME", home)
            .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
            .output()
            .unwrap()
    }

    /// The shell body of a fake `curl` that finds the `-o` file path and runs `save` with
    /// `$out` set to it, so download stand-ins do not depend on how many options `curl` got.
    fn curl_saving(save: &str) -> String {
        format!(
            "#!/bin/sh\nout=\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = -o ]; then out=$2; shift; fi; shift; done\n[ -n \"$out\" ] || exit 2\n{save}\n"
        )
    }

    /// A `curl` stand-in that saves, where `-o` says, an installer stand-in that saves a
    /// program where `--output` says.
    fn serving_installer() -> String {
        let installer = "#!/bin/sh\n[ \"$1\" = --output ] && printf '#!/bin/sh\\n' > \"$2\" && chmod 0755 \"$2\"\n";
        curl_saving(&format!("cat > \"$out\" <<'END'\n{installer}END"))
    }

    /// When the download fails, nothing after it runs. The commands are joined
    /// by `&&` and the installer is a file [`crate::printed_curl::INSTALLER_DOWNLOAD`]
    /// must save, so a failed download (where
    /// `curl | sh` would hand `sh` nothing and exit 0) stops the list: nothing moves and no
    /// path to run is printed. When every command works, the last one prints the fresh copy's
    /// path, in a new folder only the person can open.
    #[test]
    fn a_failed_download_stops_every_command_after_it() {
        let (root, home, text) = running_program_moves();
        let local = root.join("usr/local/bin/infraternal");
        let (ok, printed) = paste(&root, &home, &text, "#!/bin/sh\nexit 22\n");
        assert!(!ok, "{text}");
        assert_eq!(printed, "", "{text}");
        assert!(fs::symlink_metadata(&local).is_ok(), "moved: {text}");
        assert!(!root.join("var/lib/infraternal-kept-1").exists(), "{text}");

        let (ok, printed) = paste(&root, &home, &text, &serving_installer());
        assert!(ok, "{text}");
        assert!(fs::symlink_metadata(&local).is_err(), "not moved: {text}");
        let copy = home.join(printed_folder(&printed)).join("infraternal");
        let folder = copy.parent().unwrap();
        assert_eq!(folder.parent().unwrap(), home);
        assert!(
            folder
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("infraternal."),
            "{printed}"
        );
        assert_eq!(fs::metadata(folder).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(fs::read(copy).unwrap(), b"#!/bin/sh\n");
        fs::remove_dir_all(&root).unwrap();
    }

    /// The fresh copy never replaces anything already in the person's home.
    /// The installer renames its download over `--output` (`mv -f`), so it gets a path in a
    /// folder made for it just now; an `~/infraternal` that was there, a file or a link, is
    /// left as it was.
    #[test]
    fn what_is_already_in_the_home_folder_is_left_alone() {
        let (root, home, text) = running_program_moves();
        fs::write(home.join("infraternal"), "the person's own file\n").unwrap();
        std::os::unix::fs::symlink("infraternal", home.join("infraternal-link")).unwrap();
        let (ok, printed) = paste(&root, &home, &text, &serving_installer());
        assert!(ok, "{text}");
        assert!(printed.starts_with("Now run "), "{printed}");
        assert_eq!(
            fs::read_to_string(home.join("infraternal")).unwrap(),
            "the person's own file\n"
        );
        assert_eq!(
            fs::read_link(home.join("infraternal-link")).unwrap(),
            Path::new("infraternal")
        );
        assert!(
            !printed.contains(&format!("{}/infraternal ", home.display())),
            "{printed}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// The folder name in the line the last printed command prints, `Now run
    /// "$HOME/<folder>/infraternal" up with the same options.`: a name `mktemp` made from
    /// `infraternal.XXXXXX`, so letters, digits and the dot only.
    fn printed_folder(printed: &str) -> String {
        let folder = printed
            .strip_prefix(r#"Now run "$HOME/"#)
            .and_then(|rest| rest.strip_suffix("/infraternal\" up with the same options.\n"))
            .unwrap_or_else(|| panic!("{printed:?}"));
        assert!(folder.starts_with("infraternal."), "{printed}");
        assert!(
            folder
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.'),
            "{printed}"
        );
        folder.to_owned()
    }

    /// The command the last line prints is one shell word the person can paste as it is,
    /// whatever their home folder's name holds: a space, a quote, a `$`. Run in a shell with
    /// that home, the printed word is the fresh copy.
    #[test]
    fn the_printed_copy_is_one_word_whatever_the_home_folder_holds() {
        let (root, home, text) = running_program_moves_home("a home's $name");
        let (ok, printed) = paste(&root, &home, &text, &serving_installer());
        assert!(ok, "{text}");
        let word = printed
            .strip_prefix("Now run ")
            .and_then(|rest| rest.strip_suffix(" up with the same options.\n"))
            .unwrap_or_else(|| panic!("{printed:?}"));
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("set -- {word}; printf '%s' \"$#:$1\"")])
            .env_clear()
            .env("HOME", &home)
            .output()
            .unwrap();
        let copy = home.join(printed_folder(&printed)).join("infraternal");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("1:{}", copy.display()),
            "{printed}"
        );
        assert_eq!(fs::read(&copy).unwrap(), b"#!/bin/sh\n");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A download that gives nothing to run stops the list before anything is stopped or
    /// moved (#801 L1): an answer of 200 with an empty body (`curl` saves an empty installer,
    /// which `sh` would run as nothing and exit 0), an installer that exits 0 without saving a
    /// copy, and one that leaves a link where the copy should be. Nothing moves, no kept
    /// folder is made, and no path to run is printed.
    #[test]
    fn a_download_with_nothing_to_run_moves_nothing() {
        let saves =
            |installer: &str| curl_saving(&format!("cat > \"$out\" <<'END'\n{installer}END"));
        for (case, fetch) in [
            ("empty body", curl_saving(": > \"$out\"")),
            ("no copy saved", saves("#!/bin/sh\nexit 0\n")),
            (
                "a link for a copy",
                saves("#!/bin/sh\n[ \"$1\" = --output ] && ln -s /bin/sh \"$2\"\n"),
            ),
            (
                "a copy that can't run",
                saves("#!/bin/sh\n[ \"$1\" = --output ] && printf 'x' > \"$2\"\n"),
            ),
        ] {
            let (root, home, text) = running_program_moves();
            let local = root.join("usr/local/bin/infraternal");
            let (ok, printed) = paste(&root, &home, &text, &fetch);
            assert!(!ok, "{case}: {text}");
            assert_eq!(printed, "", "{case}: {text}");
            assert!(
                fs::symlink_metadata(&local).is_ok(),
                "{case}: moved: {text}"
            );
            assert!(
                !root.join("var/lib/infraternal-kept-1").exists(),
                "{case}: {text}"
            );
            fs::remove_dir_all(&root).unwrap();
        }
    }

    /// A `curl` stand-in whose installer saves `copy`, a script, as the fresh copy.
    fn serving_copy(copy: &str) -> String {
        let installer = format!(
            "#!/bin/sh\n[ \"$1\" = --output ] && cat > \"$2\" <<'COPY' && chmod 0755 \"$2\"\n{copy}COPY\n"
        );
        curl_saving(&format!("cat > \"$out\" <<'END'\n{installer}END"))
    }

    /// The way out for `--start-over` on an installed device, pasted whole (#801 L1), with
    /// the shell finding each program as it would on the device. The uninstall removes the
    /// `infraternal` on `PATH`, so a later command that named it would find nothing to run.
    /// Every command after the download runs the fresh copy by its path instead, so both the
    /// uninstall and the join run, in that order. The way out that named `infraternal` stops
    /// at the join.
    #[test]
    fn the_installed_way_out_runs_the_fresh_copy_after_the_uninstall() {
        let root = scratch();
        let home = root.join("home");
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        folders(&root, "tools");
        let runs = root.join("runs");
        let installed = root.join("tools/infraternal");
        // A program that writes down each run; its uninstall removes the install's program.
        let program = |name: &str| {
            format!(
                "#!/bin/sh\nprintf '{name} %s\\n' \"$*\" >> '{}'\n[ \"$1\" = uninstall ] && rm -f '{}'\nexit 0\n",
                runs.display(),
                installed.display()
            )
        };
        let install_program = || {
            fs::write(&installed, program("installed")).unwrap();
            fs::set_permissions(&installed, fs::Permissions::from_mode(0o755)).unwrap();
        };
        install_program();
        let fetch = serving_copy(&program("fresh"));
        let text = super::super::super::installed_start_over_steps("https://infra.example.org");
        let (ok, printed) = paste(&root, &home, &text, &fetch);
        assert!(ok, "{text}");
        assert_eq!(printed, "", "{text}");
        assert_eq!(
            fs::read_to_string(&runs).unwrap(),
            "fresh uninstall --agent --system\nfresh up https://infra.example.org\n",
            "{text}"
        );
        assert!(fs::symlink_metadata(&installed).is_err(), "{text}");

        install_program();
        fs::remove_file(&runs).unwrap();
        let named = "header\n  sudo infraternal uninstall --agent --system &&\n  sudo infraternal up https://infra.example.org";
        let (ok, _) = paste(&root, &home, named, &fetch);
        assert!(!ok);
        assert_eq!(
            fs::read_to_string(&runs).unwrap(),
            "installed uninstall --agent --system\n"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// The installed way out runs the fresh copy with sudo only once no account but root's and
    /// the person's can change it or any folder above it (#801 L1): otherwise whoever can
    /// rename a folder on the way could swap the program between the check and sudo. A home
    /// folder others in its group can write, and one of another account's, each stop the list
    /// before the uninstall, with the folder named; the install's program stays.
    #[test]
    fn the_installed_way_out_stops_where_another_account_can_change_the_copy() {
        for case in ["writable by others", "another account's"] {
            let root = scratch();
            let home = root.join("home");
            fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
            folders(&root, "tools");
            let runs = root.join("runs");
            let installed = root.join("tools/infraternal");
            let program = |name: &str| {
                format!(
                    "#!/bin/sh\nprintf '{name} %s\\n' \"$*\" >> '{}'\n[ \"$1\" = uninstall ] && rm -f '{}'\nexit 0\n",
                    runs.display(),
                    installed.display()
                )
            };
            fs::write(&installed, program("installed")).unwrap();
            fs::set_permissions(&installed, fs::Permissions::from_mode(0o755)).unwrap();
            let changeable = fs::canonicalize(&home).unwrap();
            if case == "writable by others" {
                fs::set_permissions(&home, fs::Permissions::from_mode(0o770)).unwrap();
            } else {
                fs::write(
                    root.join("foreign"),
                    changeable.as_os_str().as_encoded_bytes(),
                )
                .unwrap();
            }
            let text = super::super::super::installed_start_over_steps("https://infra.example.org");
            let fetched = root.join("fetched");
            let output = pasted(
                &root,
                &home,
                &text,
                &noting_fetch(&serving_copy(&program("fresh")), &fetched),
            );
            assert!(!output.status.success(), "{case}: {text}");
            assert!(
                !fetched.exists(),
                "{case}: the download ran before the check"
            );
            assert_eq!(
                String::from_utf8(output.stderr).unwrap(),
                format!(
                    "Another account can change {}, so these commands stop here.\n",
                    changeable.display()
                ),
                "{case}"
            );
            assert!(!runs.exists(), "{case}: the copy ran");
            assert!(fs::symlink_metadata(&installed).is_ok(), "{case}");
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
            fs::remove_dir_all(&root).unwrap();
        }
    }

    /// `fetch` that first writes down that it ran, at `fetched`.
    fn noting_fetch(fetch: &str, fetched: &Path) -> String {
        fetch.replacen(
            "#!/bin/sh\n",
            &format!("#!/bin/sh\ntouch '{}'\n", fetched.display()),
            1,
        )
    }

    /// The installed way out checks the home folder and the new folder before it downloads
    /// anything (#801 L1): the installer runs as the person, so a folder another account could
    /// change would let it read another script, and save a copy the later check would pass.
    /// A home folder whose path has a line break in it, one reached through a link to a folder
    /// whose name ends in a line break (which `$(…)` and `dirname` would drop), and one
    /// reached through a link to another account's folder each stop the list before the new
    /// folder is made, with the reason named. So does a new folder that isn't the empty one
    /// `mktemp` made in the checked home: one swapped for a link between `mktemp` and the
    /// check (`redirect`), one `realpath` can't resolve (`unresolved`), one of another name
    /// (`named`), one with an installer already in it (`filled`), one holding an entry named
    /// only a line break, listed by an `ls` that prints names as they are (`broken`), and one
    /// `ls` can't list (`unlisted`). A new folder any account
    /// can write (`open`) is stopped by its own walk before the download. An installer that swaps
    /// the folder for a link to another one, with a copy there, stops it before the
    /// uninstall: the copy must be at its real path. So does one that saves a copy any
    /// account can write: the copy is walked again.
    #[test]
    fn the_installed_way_out_checks_the_folder_before_the_download() {
        let line_break = |name: &str| format!("{name}\n");
        for case in [
            "home",
            "linked",
            "foreign",
            "redirect",
            "unresolved",
            "named",
            "filled",
            "broken",
            "unlisted",
            "open",
            "swapped",
            "copy",
        ] {
            let root = scratch();
            folders(&root, "tools");
            let stand_in = |name: &str, script: &str| {
                let path = root.join("tools").join(name);
                fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            };
            let system = "PATH=/usr/bin:/bin";
            match case {
                "redirect" => stand_in(
                    "mktemp",
                    &format!(
                        "d=$({system} mktemp \"$@\") && mkdir -m 700 \"$d.moved\" && rmdir \"$d\" && ln -s \"$d.moved\" \"$d\" && echo \"$d\""
                    ),
                ),
                "unresolved" => stand_in(
                    "realpath",
                    &format!(
                        "case \"$3\" in */infraternal.*) exit 1 ;; esac; {system} exec realpath \"$@\""
                    ),
                ),
                "named" => stand_in(
                    "mktemp",
                    &format!("d=$({system} mktemp \"$@\") && mv \"$d\" \"$d-x\" && echo \"$d-x\""),
                ),
                "open" => stand_in(
                    "mktemp",
                    &format!("d=$({system} mktemp \"$@\") && chmod 0777 \"$d\" && echo \"$d\""),
                ),
                "filled" => stand_in(
                    "mktemp",
                    &format!(
                        "d=$({system} mktemp \"$@\") && echo old > \"$d/install.sh\" && echo \"$d\""
                    ),
                ),
                "broken" => {
                    stand_in(
                        "mktemp",
                        &format!(
                            "d=$({system} mktemp \"$@\") && nl=$(printf '\\n.') && nl=${{nl%.}} && : > \"$d/$nl\" && echo \"$d\""
                        ),
                    );
                    stand_in(
                        "ls",
                        &format!(
                            "{system} exec ls --show-control-chars --quoting-style=literal \"$@\""
                        ),
                    );
                }
                "unlisted" => stand_in("ls", "exit 2"),
                _ => {}
            }
            let real = fs::canonicalize(&root).unwrap();
            let runs = root.join("runs");
            let installed = root.join("tools/infraternal");
            let program = |name: &str| {
                format!(
                    "#!/bin/sh\nprintf '{name} %s\\n' \"$*\" >> '{}'\n[ \"$1\" = uninstall ] && rm -f '{}'\nexit 0\n",
                    runs.display(),
                    installed.display()
                )
            };
            fs::write(&installed, program("installed")).unwrap();
            fs::set_permissions(&installed, fs::Permissions::from_mode(0o755)).unwrap();
            let target = match case {
                "home" | "linked" => root.join(line_break("team")),
                _ => root.join("elsewhere"),
            };
            fs::DirBuilder::new().mode(0o700).create(&target).unwrap();
            let home = if case == "home" {
                target.clone()
            } else {
                let link = root.join("home");
                std::os::unix::fs::symlink(&target, &link).unwrap();
                link
            };
            if case == "foreign" {
                fs::write(
                    root.join("foreign"),
                    real.join("elsewhere").as_os_str().as_encoded_bytes(),
                )
                .unwrap();
            }
            let mut fetch = serving_copy(&program("fresh"));
            if case == "swapped" {
                // The installer moves its folder away, leaves a link in its place, and saves
                // the copy in the folder the link leads to.
                fetch = fetch.replacen(
                    "[ \"$1\" = --output ] && ",
                    "[ \"$1\" = --output ] && d=$(dirname \"$2\") && mv \"$d\" \"$d.moved\" && ln -s \"$d.moved\" \"$d\" && ",
                    1,
                );
            } else if case == "copy" {
                // The installer saves a copy any account can write.
                fetch = fetch.replacen("chmod 0755", "chmod 0777", 1);
            }
            let fetched = root.join("fetched");
            let text = super::super::super::installed_start_over_steps("https://infra.example.org");
            let output = pasted(&root, &home, &text, &noting_fetch(&fetch, &fetched));
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(!output.status.success(), "{case}: {text}");
            match case {
                "home" => assert_eq!(
                    stderr,
                    "The path of your home folder has a line break in it, so these commands stop here.\n",
                    "{case}"
                ),
                "linked" => assert_eq!(
                    stderr,
                    format!(
                        "The path {} has a line break in it, so these commands stop here.\n",
                        real.join(line_break("team")).display()
                    ),
                    "{case}"
                ),
                "open" => assert!(
                    stderr.starts_with(&format!(
                        "Another account can change {}/infraternal.",
                        real.join("elsewhere").display()
                    )) && stderr.ends_with(", so these commands stop here.\n")
                        && !stderr.contains("/infraternal, so"),
                    "{case}: {stderr}"
                ),
                "redirect" | "unresolved" | "named" | "filled" | "broken" | "unlisted" => assert!(
                    stderr.starts_with(&format!(
                        "The new folder {}/infraternal.",
                        real.join("elsewhere").display()
                    )) && stderr.ends_with(&format!(
                        " is not an empty folder mktemp made in {}, so these commands stop here.\n",
                        real.join("elsewhere").display()
                    )),
                    "{case}: {stderr}"
                ),
                "foreign" => assert_eq!(
                    stderr,
                    format!(
                        "Another account can change {}, so these commands stop here.\n",
                        real.join("elsewhere").display()
                    ),
                    "{case}"
                ),
                "copy" => assert!(
                    stderr.starts_with(&format!(
                        "Another account can change {}/infraternal.",
                        real.join("elsewhere").display()
                    )) && stderr.ends_with("/infraternal, so these commands stop here.\n"),
                    "{case}: {stderr}"
                ),
                _ => assert!(
                    stderr.starts_with("The fresh copy leads somewhere else than ")
                        && stderr.ends_with("/infraternal, so these commands stop here.\n"),
                    "{case}: {stderr}"
                ),
            }
            assert_eq!(
                fetched.exists(),
                matches!(case, "swapped" | "copy"),
                "{case}: {stderr}"
            );
            if matches!(case, "home" | "linked" | "foreign") {
                let made = fs::read_dir(&target).unwrap().count();
                assert_eq!(
                    made, 0,
                    "{case}: a folder was made before the home was checked"
                );
            }
            if case == "filled" {
                let folder = fs::read_dir(&target)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
                assert_eq!(fs::read(folder.join("install.sh")).unwrap(), b"old\n");
            }
            assert!(!runs.exists(), "{case}: the copy ran");
            assert!(fs::symlink_metadata(&installed).is_ok(), "{case}");
            fs::remove_dir_all(&root).unwrap();
        }
    }

    /// The install's preflight on a finished install (#801 L1) refuses with a way out that
    /// works pasted whole, with the shell finding each program as it would on the device:
    /// the fresh copy's uninstall removes the install's `infraternal` on `PATH`, and the last
    /// command prints the fresh copy's path, which is still there to run. The text says
    /// "device", never "host" (D469).
    #[test]
    fn a_finished_install_is_refused_with_a_way_out_that_runs_after_the_uninstall() {
        let root = scratch();
        super::super::uninstall::tests::installed(&root, owner(), uuid::Uuid::new_v4());
        let text = match super::super::preflight(&root, owner()) {
            Ok(_) => panic!("a finished install was accepted"),
            Err(error) => error.to_string(),
        };
        assert!(
            text.starts_with("This device already has a finished infraternal up install"),
            "{text}"
        );
        assert!(!text.contains("host"), "{text}");
        let home = root.join("home");
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        folders(&root, "tools");
        let runs = root.join("runs");
        let installed = root.join("tools/infraternal");
        let program = |name: &str| {
            format!(
                "#!/bin/sh\nprintf '{name} %s\\n' \"$*\" >> '{}'\n[ \"$1\" = uninstall ] && rm -f '{}'\nexit 0\n",
                runs.display(),
                installed.display()
            )
        };
        fs::write(&installed, program("installed")).unwrap();
        fs::set_permissions(&installed, fs::Permissions::from_mode(0o755)).unwrap();
        let (ok, printed) = paste(&root, &home, &text, &serving_copy(&program("fresh")));
        assert!(ok, "{text}");
        assert_eq!(
            fs::read_to_string(&runs).unwrap(),
            "fresh uninstall --agent --system\n",
            "{text}"
        );
        assert!(fs::symlink_metadata(&installed).is_err(), "{text}");
        let copy = printed_copy(&printed, &home);
        assert_eq!(
            copy.parent().unwrap().parent().unwrap(),
            fs::canonicalize(&home).unwrap()
        );
        let output = std::process::Command::new(&copy)
            .args(["up", "https://infra.example.org"])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            fs::read_to_string(&runs).unwrap(),
            "fresh uninstall --agent --system\nfresh up https://infra.example.org\n"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// The path in the line the preflight's way out prints last, `Now run '<copy>' up with
    /// the same options.`, read as the person's shell reads that word, with `HOME` set to
    /// `home` (it must not matter). The path is absolute.
    fn printed_copy(printed: &str, home: &Path) -> PathBuf {
        let word = printed
            .strip_prefix("Now run ")
            .and_then(|rest| rest.strip_suffix(" up with the same options.\n"))
            .unwrap_or_else(|| panic!("{printed:?}"));
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("set -- {word}; printf '%s' \"$#:$1\"")])
            .env_clear()
            .env("HOME", home)
            .output()
            .unwrap();
        let read = String::from_utf8(output.stdout).unwrap();
        let path = read
            .strip_prefix("1:")
            .unwrap_or_else(|| panic!("{printed:?} is not one word: {read:?}"));
        assert!(path.starts_with('/'), "{printed}");
        PathBuf::from(path)
    }

    /// The preflight's way out tells the person to run the copy it checked, by its absolute
    /// path, never by `$HOME` (#801 L1): a home reached through a link, here repointed to a
    /// folder holding a program of someone else's while the uninstall ran, would otherwise
    /// name that program. The printed word is one shell word, whatever the home's real path
    /// holds (a quote, a space, a `$`), and runs the fresh copy that was checked.
    #[test]
    fn the_preflight_way_out_names_the_checked_copy_when_the_home_moves() {
        let root = scratch();
        folders(&root, "tools");
        let real_home = root.join("it's a $home");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&real_home)
            .unwrap();
        let home = root.join("home");
        std::os::unix::fs::symlink(&real_home, &home).unwrap();
        let other = root.join("other");
        fs::DirBuilder::new().mode(0o700).create(&other).unwrap();
        let runs = root.join("runs");
        let installed = root.join("tools/infraternal");
        // Someone else's program, which the fresh copy's uninstall puts in `other` under the
        // fresh folder's name, then repoints the home link at `other`.
        let decoy = root.join("decoy");
        fs::write(
            &decoy,
            format!(
                "#!/bin/sh\nprintf 'other %s\\n' \"$*\" >> '{}'\n",
                runs.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).unwrap();
        let program = |name: &str| {
            format!(
                "#!/bin/sh\nprintf '{name} %s\\n' \"$*\" >> '{runs}'\nif [ \"$1\" = uninstall ]; then rm -f '{installed}' && d=$(basename \"$(dirname \"$0\")\") && mkdir '{other}'/\"$d\" && cp '{decoy}' '{other}'/\"$d\"/infraternal && ln -sfn '{other}' \"$HOME\" || exit 1; fi\nexit 0\n",
                runs = runs.display(),
                installed = installed.display(),
                other = other.display(),
                decoy = decoy.display(),
            )
        };
        fs::write(&installed, program("installed")).unwrap();
        fs::set_permissions(&installed, fs::Permissions::from_mode(0o755)).unwrap();
        let text = super::super::super::installed_preflight_steps();
        let (ok, printed) = paste(&root, &home, &text, &serving_copy(&program("fresh")));
        assert!(ok, "{text}");
        assert_eq!(fs::read_link(&home).unwrap(), other, "the home didn't move");
        let folder = fs::read_dir(&other)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(
            folder.join("infraternal").is_file(),
            "no decoy at {}",
            folder.display()
        );
        let copy = printed_copy(&printed, &home);
        assert_eq!(
            copy.parent().unwrap().parent().unwrap(),
            fs::canonicalize(&real_home).unwrap(),
            "{printed}"
        );
        let output = std::process::Command::new(&copy)
            .args(["up", "https://infra.example.org"])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            fs::read_to_string(&runs).unwrap(),
            "fresh uninstall --agent --system\nfresh up https://infra.example.org\n"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// Where the installer gives no fresh copy (any Linux but x86-64, #1014), the D545 steps
    /// for a moving program move the install aside all the same, with no download and no
    /// path to run, and say to add the device from the app (#801 L1). The preflight's refusal
    /// of a finished install prints the uninstall with the device's own program, which works
    /// pasted: the program is still on `PATH` when it runs.
    #[test]
    fn without_a_fresh_copy_the_steps_say_what_works() {
        super::super::super::TEST_ARCH.set(Some("aarch64"));
        let (root, home, text) = running_program_moves();
        let local = root.join("usr/local/bin/infraternal");
        assert!(
            text.contains("then add this device from Devices in the app, which installs the build for this device (this program moves too, and up can get a fresh copy of infraternal only on x86-64 Linux):"),
            "{text}"
        );
        assert!(!text.contains("curl"), "{text}");
        assert!(!text.contains("printf"), "{text}");
        let (ok, printed) = paste(&root, &home, &text, "#!/bin/sh\nexit 22\n");
        assert!(ok, "{text}");
        assert_eq!(printed, "", "{text}");
        assert!(fs::symlink_metadata(&local).is_err(), "not moved: {text}");
        fs::remove_dir_all(&root).unwrap();

        let root = scratch();
        super::super::uninstall::tests::installed(&root, owner(), uuid::Uuid::new_v4());
        let text = match super::super::preflight(&root, owner()) {
            Ok(_) => panic!("a finished install was accepted"),
            Err(error) => error.to_string(),
        };
        assert_eq!(
            text,
            "This device already has a finished infraternal up install, so up changed nothing. up can get a fresh copy of infraternal only on x86-64 Linux, so to join this device again as a new device, run this command, which uninstalls this install with its own program, then add the device from Devices in the app:\n  sudo infraternal uninstall --agent --system"
        );
        let home = root.join("home");
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        folders(&root, "tools");
        let runs = root.join("runs");
        let installed = root.join("tools/infraternal");
        fs::write(
            &installed,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" = uninstall ] && rm -f '{}'\nexit 0\n",
                runs.display(),
                installed.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&installed, fs::Permissions::from_mode(0o755)).unwrap();
        let (ok, _) = paste(&root, &home, &text, "#!/bin/sh\nexit 22\n");
        assert!(ok, "{text}");
        assert_eq!(
            fs::read_to_string(&runs).unwrap(),
            "uninstall --agent --system\n"
        );
        super::super::super::TEST_ARCH.set(None);
        fs::remove_dir_all(&root).unwrap();
    }

    /// Nothing foreign, nothing printed; a server's entries are never named.
    #[test]
    fn a_server_alone_needs_no_steps() {
        let root = scratch();
        folders(&root, "var/lib/infraternal/server");
        let none = super::journal::Snapshot::default();
        assert_eq!(
            super::manual_steps(&root, owner(), &none, Rerun::Same).unwrap(),
            None
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// A path a shell would split or expand is quoted; a plain one is left as it is.
    #[test]
    fn a_path_is_one_shell_word() {
        assert_eq!(
            super::word(Path::new("/var/lib/infraternal")),
            "/var/lib/infraternal"
        );
        assert_eq!(super::word(Path::new("/tmp/a b")), "'/tmp/a b'");
        assert_eq!(super::word(Path::new("/tmp/it's")), r"'/tmp/it'\''s'");
    }

    /// A name in the data folder that no install makes is never put into a command, whatever
    /// it is: it is named, escaped, with no command, and nothing else in the
    /// folder gets one either.
    #[test]
    fn an_unknown_name_is_named_never_moved() {
        for (name, shown) in [
            ("a b", "a b"),
            ("$HOME", "$HOME"),
            ("`id`", "`id`"),
            ("x\nsudo id #", r"x\nsudo id #"),
            ("x\rsudo id #", r"x\rsudo id #"),
            ("x\u{1b}[2Ky", r"x\u{1b}[2Ky"),
        ] {
            let root = scratch();
            folders(&root, "var/lib/infraternal/agent");
            let base = root.join("var/lib/infraternal");
            fs::write(base.join(name), "").unwrap();
            let none = super::journal::Snapshot::default();
            let text = super::manual_steps(&root, owner(), &none, Rerun::Same)
                .unwrap()
                .unwrap();
            assert!(text.contains(shown), "{name:?}: {text}");
            assert!(
                text.contains("which no infraternal install makes"),
                "{text}"
            );
            named_only(&text);
            fs::remove_dir_all(&root).unwrap();
        }
    }

    /// The root and every folder on the way to a file a command would move must be a real
    /// folder, root's, closed to other accounts' writes; otherwise the folder is named with
    /// why, and no command is printed at all. The data folder as a link to
    /// another folder, a data folder others can write to, `/var/lib` open to the group, and a
    /// unit folder that is a link each refuse that way.
    #[test]
    fn an_untrusted_folder_on_the_way_gets_no_command() {
        let none = super::journal::Snapshot::default();
        // The data folder is a link: its target's contents are never listed or moved.
        let root = scratch();
        folders(&root, "elsewhere/agent");
        folders(&root, "var/lib");
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("var/lib/infraternal"))
            .unwrap();
        let text = super::manual_steps(&root, owner(), &none, Rerun::Same)
            .unwrap()
            .unwrap();
        assert!(
            text.contains(&format!("{}/var/lib/infraternal is a link", root.display())),
            "{text}"
        );
        named_only(&text);
        fs::remove_dir_all(&root).unwrap();
        // The data folder, or a folder above it, open to other accounts' writes.
        for (folder, mode) in [("var/lib/infraternal", 0o777), ("var/lib", 0o775)] {
            let root = scratch();
            folders(&root, "var/lib/infraternal/agent");
            fs::set_permissions(root.join(folder), fs::Permissions::from_mode(mode)).unwrap();
            let text = super::manual_steps(&root, owner(), &none, Rerun::Same)
                .unwrap()
                .unwrap();
            assert!(
                text.contains(&format!(
                    "{}/{folder} can be changed by accounts other than root",
                    root.display()
                )),
                "{text}"
            );
            named_only(&text);
            fs::remove_dir_all(&root).unwrap();
        }
        // The unit's folder is a link.
        let root = scratch();
        folders(&root, "real/system");
        folders(&root, "etc/systemd");
        std::os::unix::fs::symlink(root.join("real/system"), root.join("etc/systemd/system"))
            .unwrap();
        fs::write(root.join(super::SERVICE_FILES[0]), "[Service]\n").unwrap();
        let text = super::manual_steps(&root, owner(), &none, Rerun::Same)
            .unwrap()
            .unwrap();
        assert!(
            text.contains(&format!("{}/etc/systemd/system is a link", root.display())),
            "{text}"
        );
        named_only(&text);
        fs::remove_dir_all(&root).unwrap();
    }

    /// The drop-in folder for every `infraternal-` unit is a server's too, and the firewall
    /// unit's may be a server's: each is named, never moved. One drop-in
    /// folder reached through `/lib` and `/usr/lib` on a merged `/usr` moves once.
    #[test]
    fn shared_drop_ins_are_named_and_one_folder_moves_once() {
        let none = super::journal::Snapshot::default();
        for name in super::SHARED_DROP_INS {
            let root = scratch();
            folders(&root, &format!("etc/systemd/system/{name}"));
            let text = super::manual_steps(&root, owner(), &none, Rerun::Same)
                .unwrap()
                .unwrap();
            assert!(text.contains(name), "{text}");
            assert!(
                text.contains("won't give a command that moves it"),
                "{text}"
            );
            named_only(&text);
            fs::remove_dir_all(&root).unwrap();
        }
        let root = scratch();
        folders(&root, "usr/lib/systemd/system/infraternal-agent.service.d");
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        assert_eq!(
            super::foreign_paths(&root, owner(), &none).unwrap(),
            Found::Move(vec![
                "usr/lib/systemd/system/infraternal-agent.service.d".to_owned()
            ])
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// A unit whose enablement entry is a hard link to it (two names, one
    /// inode) gets a command for each name, beside a merged `/usr` whose `/lib` path is the
    /// same folder as `/usr/lib` and moves once. Followed as printed, the commands leave
    /// nothing to name, so the next run goes on.
    #[test]
    fn a_hard_linked_unit_and_its_enablement_both_move() {
        let root = scratch();
        folders(&root, "etc/systemd/system/multi-user.target.wants");
        folders(&root, "usr/lib/systemd/system/infraternal-agent.service.d");
        folders(&root, "var/lib");
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        let [unit, wants] = super::SERVICE_FILES;
        fs::write(root.join(unit), "[Service]\nExecStart=/bin/true\n").unwrap();
        fs::hard_link(root.join(unit), root.join(wants)).unwrap();
        let none = super::journal::Snapshot::default();
        assert_eq!(
            super::foreign_paths(&root, owner(), &none).unwrap(),
            Found::Move(
                [
                    unit,
                    wants,
                    "usr/lib/systemd/system/infraternal-agent.service.d"
                ]
                .map(str::to_owned)
                .to_vec()
            )
        );
        let text = super::steps_text(&root, owner(), &none, Rerun::Same, None, QUIET)
            .unwrap()
            .unwrap();
        let (_, commands) = text.split_once('\n').unwrap();
        let status = std::process::Command::new("sh")
            .args([
                "-c",
                &commands
                    .replace("sudo systemctl ", "true ")
                    .replace("sudo ", ""),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "{text}");
        assert_eq!(
            super::foreign_paths(&root, owner(), &none).unwrap(),
            Found::Move(Vec::new()),
            "{text}"
        );
        let kept = root.join("var/lib/infraternal-kept-1");
        assert!(kept.join(unit).is_file(), "{text}");
        assert!(kept.join(wants).is_file(), "{text}");
        fs::remove_dir_all(&root).unwrap();
    }

    /// The service manager's answer gives a step only for a unit with no file on disk:
    /// loaded from a file that is gone (reload), transient and running
    /// (stop), or failed after its file went (reset). A unit with a file gets none.
    #[test]
    fn the_manager_gives_steps_only_for_a_unit_with_no_file() {
        let unit = "/etc/systemd/system/infraternal-agent.service";
        let answer = |load: &str, active: &str, fragment: &str| {
            format!("LoadState={load}\nActiveState={active}\nFragmentPath={fragment}\n")
        };
        for (answer, exists, steps) in [
            (
                answer("loaded", "inactive", unit),
                false,
                (false, true, false),
            ),
            (answer("loaded", "active", unit), false, (true, true, false)),
            (
                answer("loaded", "inactive", unit),
                true,
                (false, false, false),
            ),
            (
                answer("loaded", "active", unit),
                true,
                (false, false, false),
            ),
            (
                answer(
                    "loaded",
                    "active",
                    "/run/systemd/transient/infraternal-agent.service",
                ),
                true,
                (true, false, false),
            ),
            (
                answer(
                    "loaded",
                    "active",
                    "/usr/lib/systemd/system/infraternal-agent.service",
                ),
                true,
                (false, false, false),
            ),
            (
                answer("not-found", "failed", ""),
                false,
                (false, false, true),
            ),
            (
                answer("not-found", "inactive", ""),
                false,
                (false, false, false),
            ),
            (String::new(), false, (false, false, false)),
        ] {
            assert_eq!(
                super::manager_steps(&answer, |_| exists),
                steps,
                "{answer} {exists}"
            );
        }
        // With nothing left to move, the steps are the manager's alone, and say so.
        let root = scratch();
        let none = super::journal::Snapshot::default();
        let text = super::steps_text(&root, owner(), &none, Rerun::Same, None, (true, true, true))
            .unwrap()
            .unwrap();
        assert!(
            text.contains("The service manager still has its service."),
            "{text}"
        );
        assert_eq!(
            steps(&text),
            [
                "sudo systemctl stop infraternal-agent.service",
                "sudo systemctl daemon-reload",
                "sudo systemctl reset-failed infraternal-agent.service",
            ]
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
