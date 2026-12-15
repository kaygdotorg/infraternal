//! The exact commands `up` prints on a Mac when it finds an infraternal system install it
//! didn't make (D545, #876). In this release `up` never moves such an install itself: it
//! stops, changes nothing, and prints one command per step. The person runs them as printed,
//! then runs `up` again, which goes on. This is the Mac's side of `install::manual` on Linux,
//! with launchd in place of the service manager.
//!
//! What is infraternal's, and gets steps:
//! - the install folder, `/Library/Application Support/infraternal`, whole: a fresh install
//!   claims all of it;
//! - this job's launchd property list, when its bytes are ones some build of `up` wrote
//!   (`macos_service::is_written_machine_plist`);
//! - whatever is at `/usr/local/bin/infraternal`: a fresh install needs that place free.
//!
//! What is someone else's, or an older infraternal's, gets a name and no command: any other
//! launchd property list for an infraternal label (one of this job's with other bytes, another
//! label's, or the old `org.infraternal` ones, which a later release moves over). The
//! user-mode helper's is `up`'s own and is left alone. While one of those is there, the steps
//! would not let `up` go on, so none are printed.
//!
//! Every folder involved is proven first (no link, root's, not writable by group or others);
//! one that isn't is named with no command.
//!
//! The steps, in order:
//! 1. `sudo launchctl bootout system/<label>`, only when launchd shows the job loaded.
//! 2. `sudo mkdir -m 0700 '<kept>'`: a new folder only root can read, for the keys and any
//!    Secrets. `<kept>` is `/Library/Application Support/infraternal-kept-<n>`, the first `n`
//!    from 1 with no such entry when `up` prints it, so nothing kept earlier is in the way.
//! 3. One `sudo mkdir -p '<kept>/<parent>' && sudo mv '<path>' '<kept>/<parent>'/` per path,
//!    the property list first, so launchd can't load the job again, then the command, then
//!    the install folder. Every path keeps its place under `<kept>`.
//!
//! 4. When the program running `up` is in what moves, the installer commands
//!    ([`REINSTALL_COMMANDS`]),
//!    with no sudo: it downloads a fresh copy, checks it, and runs `up` with it. Nothing of
//!    the program found on disk is copied or run again: it belongs to the install `up` didn't
//!    make (#901; Linux prints `FRESH_COPY_COMMANDS` first instead, since its installer only
//!    saves the copy).
//!
//! Every path is one shell word, quoted when it needs it: the Mac's install paths hold a space.
//! The steps are printed joined by `&&`, so they stop at the first one that fails.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use super::set_aside::{APP_SUPPORT, BASE, COMMAND, DAEMONS, infraternal_plists};
use crate::up::pinned::{Folder, open_folder, open_root, walk};

/// What `up` says about software it didn't make, after naming it: the same words as on Linux
/// (`install::inspect::OTHER_SOFTWARE`).
pub(in crate::up) const OTHER_SOFTWARE: &str = "infraternal up didn't make it, so whether to stop or remove it is your call; up won't touch it.";

/// The largest property list read to tell whether `up` wrote it; `up`'s own are under 2 KiB.
const PLIST_LIMIT: u64 = 64 * 1024;

/// What `up` prints about an install it didn't make.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::up) enum Manual {
    /// The refusal text with the commands that move the install aside.
    Steps(String),
    /// The launchd jobs that aren't infraternal's to move, each named, and no command.
    Other(String),
}

/// How the person runs `up` once the commands are done; the same as Linux's
/// `install::manual::Rerun`, which is built on Linux only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::up) enum Rerun {
    /// The same command again.
    Same,
    /// The same command with `--start-over`: a join settle's recovery whose agent folder the
    /// commands move can only start over (#901).
    StartOver,
}

/// The launchd side of [`manual`]: which job is this build's, and whether launchd shows it
/// loaded now.
pub(in crate::up) struct Launchd<'a> {
    /// This build's label (`macos_service::LABEL`); its property list is `<label>.plist`.
    pub(in crate::up) label: &'a str,
    /// Other labels `up` writes and leaves alone (`macos_user_mode::HELPER_LABEL`).
    pub(in crate::up) leave: &'a [&'a str],
    /// The proof that a property list's bytes are ones `up` wrote.
    pub(in crate::up) ours: fn(&[u8]) -> bool,
    /// Whether launchd shows the job loaded, so the steps unload it first.
    pub(in crate::up) loaded: bool,
    /// The owner every folder on the way must have: root (0), or the test account.
    pub(in crate::up) owner: u32,
}

/// The commands that add this Mac again from a fresh, checked download, as the person, never
/// with sudo, and always printed joined by `&&` ([`chained`]), so each runs only when the one
/// before it worked (#901, as on Linux's `FRESH_COPY_COMMANDS`):
/// 1. a new folder only the person can open, under their home, with a name nobody chose
///    before (`mktemp -d`);
/// 2. the documented installer, saved to a file there; `curl -qfsSL --proto '=https'`
///    `--proto-redir '=https'` fails on any error and refuses a redirect off HTTPS, where
///    `curl | sh` would hand `sh` nothing, which exits 0;
/// 3. the installer, which verifies the publisher's signature and notarization and then runs
///    `up --system` for this Mac itself (`--join <server> --root`). The person fills in their
///    server's address, an HTTPS origin as `--join` takes it. The placeholder is in single
///    quotes: bare, its `<` and `>` would be read as redirections; quoted and left as it is,
///    the installer refuses it as no HTTPS address before it downloads anything.
///
/// Every word is one `scripts/release/install.sh` accepts and documents; a test reads the
/// script to keep them the same (D545: a printed step must be one that runs).
pub(in crate::up) const REINSTALL_COMMANDS: [&str; 3] = [
    r#"fresh=$(mktemp -d "$HOME/infraternal.XXXXXX")"#,
    r#"curl -qfsSL --proto '=https' --proto-redir '=https' https://infraternal.com/install.sh -o "$fresh/install.sh""#,
    r#"sh "$fresh/install.sh" --join 'https://<your server>' --root"#,
];

/// `commands` as one shell command list a person can paste: one per line, joined by `&&`, so
/// the list stops at the first command that fails. Each line starts with two spaces. A local
/// copy of Linux's `up::chained` (Linux-only there) until the shared renderer lands.
pub(in crate::up) fn chained<S: AsRef<str>>(commands: &[S]) -> String {
    commands
        .iter()
        .map(|command| format!("  {}", command.as_ref()))
        .collect::<Vec<_>>()
        .join(" &&\n")
}

/// What to print for the install under `root` (see the module docs), or `None` when there is
/// nothing of one. `running` is where the program running `up` is now
/// (`macos::set_aside::held_path`), when that is known; `rerun` is how `up` goes on after the
/// commands. When the installer line is printed, the `up` it runs goes on by itself, or, when
/// only a start-over can, refuses with that step printed.
///
/// Every folder a step names or that is listed is proven first, from `root` down: opened
/// without following a link, owned by `job.owner` and not writable by group or others
/// (`pinned::walk`). One that isn't is named with no command, since a listing or a move in it
/// could be of something else by the time the person runs it. Only the three install places
/// move, by their fixed names; a name read from a listing is only ever named.
///
/// # Errors
/// A path can't be inspected or read, or a name from disk holds a control character (no
/// printed line can carry it safely).
pub(in crate::up) fn manual(
    root: &Path,
    job: &Launchd<'_>,
    running: Option<&Path>,
    rerun: Rerun,
) -> io::Result<Option<Manual>> {
    let proven = |relative: &str| -> io::Result<Result<Option<Folder>, String>> {
        match walk(&open_root(root, job.owner)?, relative, job.owner) {
            Ok(folder) => Ok(Ok(folder)),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                Ok(Err(untrusted_folder(&root.join(relative))))
            }
            Err(error) => Err(error),
        }
    };
    let daemons = match proven(DAEMONS)? {
        Ok(folder) => folder,
        Err(text) => return Ok(Some(Manual::Other(text))),
    };
    let app_support = match proven(APP_SUPPORT)? {
        Ok(folder) => folder,
        Err(text) => return Ok(Some(Manual::Other(text))),
    };
    let command_folder = Path::new(COMMAND)
        .parent()
        .and_then(Path::to_str)
        .unwrap_or_default();
    let commands = match proven(command_folder)? {
        Ok(folder) => folder,
        Err(text) => return Ok(Some(Manual::Other(text))),
    };

    let plist = format!("{}.plist", job.label);
    let names = match &daemons {
        Some(daemons) => infraternal_plists(&daemons.path, job.leave)?,
        None => Vec::new(),
    };
    // Every name from disk goes into a printed line the person reads beside commands they run
    // with sudo. One with a control character (a line break, a carriage return, an escape
    // sequence) could start or hide a second line, so it is never printed: the refusal shows
    // it escaped, as on Linux (`install::manual`, orch on r13f). The Mac escapes with
    // `str::escape_debug`, since `inspect::shown` is built on Linux only.
    let daemons_path = root.join(DAEMONS);
    if let Some(name) = names.iter().find(|name| has_control(name)) {
        return Err(unprintable(&daemons_path, name));
    }
    let mut paths = Vec::new();
    let mut other = Vec::new();
    for name in names {
        let path = daemons_path.join(&name);
        if name == plist && written(&path, job.ours)? {
            paths.push(format!("{DAEMONS}/{name}"));
        } else if name.starts_with("org.infraternal.") {
            other.push(format!(
                "{} is the launchd job of an older infraternal, and up can't install beside it. {OTHER_SOFTWARE}",
                path.display()
            ));
        } else {
            other.push(format!(
                "{} is a launchd job for infraternal that infraternal up didn't write, and up can't install beside it. {OTHER_SOFTWARE}",
                path.display()
            ));
        }
    }
    if !other.is_empty() {
        return Ok(Some(Manual::Other(other.join("\ninfraternal up: "))));
    }
    if commands.is_some() && present(&root.join(COMMAND))? {
        paths.push(COMMAND.to_owned());
    }
    let base = format!("{APP_SUPPORT}/{BASE}");
    if let Some(app_support) = &app_support {
        // The install folder moves whole, so it is proven like the others: a link or a folder
        // someone else may change in its place is named, not moved.
        match open_folder(app_support, BASE, job.owner) {
            Ok(Some(_)) => paths.push(base.clone()),
            Ok(None) => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(Some(Manual::Other(untrusted_folder(&root.join(&base)))));
            }
            Err(error) => return Err(error),
        }
    }
    if paths.is_empty() {
        return Ok(None);
    }
    let kept = next_kept(&root.join(format!("{APP_SUPPORT}/infraternal-kept")))?;

    // The program running `up` is about to move with an install `up` didn't make, so it is
    // no program to trust: the last step adds this Mac again from a fresh, checked download,
    // and nothing of the refused install is copied or run again (#901).
    let moves_running = running.is_some_and(|running| {
        (paths.contains(&base) && running.starts_with(root.join(&base)))
            || (paths.iter().any(|path| path == COMMAND) && running == root.join(COMMAND))
    });
    // Linux saves the fresh copy first and the person runs it after the moves
    // (`FRESH_COPY_COMMAND`); a Mac's installer runs `up` itself, so its line comes last, once
    // nothing of the old install is in the way. The parenthesis is Linux's, word for word but
    // for which command (JL1-UP r14 9a29999fe4).
    let (again, after) = if moves_running {
        (
            "and the last one runs up for you (this program moves too, so the last commands get a fresh copy, which the installer checks)",
            REINSTALL_COMMANDS.map(str::to_owned).to_vec(),
        )
    } else {
        match rerun {
            Rerun::Same => ("then run the same infraternal up command again", Vec::new()),
            Rerun::StartOver => (
                "then run the same infraternal up command again with --start-over",
                Vec::new(),
            ),
        }
    };
    let mut before = Vec::new();
    if job.loaded {
        before.push(format!("sudo launchctl bootout system/{}", job.label));
    }
    let moves: Vec<(PathBuf, PathBuf)> = paths
        .iter()
        .map(|relative| {
            let into = Path::new(relative)
                .parent()
                .map_or_else(|| kept.clone(), |parent| kept.join(parent));
            (root.join(relative), into)
        })
        .collect();
    Ok(Some(Manual::Steps(steps_text(
        &kept, &before, &moves, &after, again,
    ))))
}

/// What `up` says about a folder it can't prove (see [`manual`]): named, with no command.
fn untrusted_folder(path: &Path) -> String {
    format!(
        "{} isn't a folder owned by root that only root can change, so up prints no commands that move anything in it. Check what it is, then run infraternal up again.",
        path.display()
    )
}

/// The first `<base>-<n>`, `n` from 1, with nothing at it, so nothing kept earlier is in the
/// way or replaced. The same rule as Linux's kept folder; this local copy goes once the shared
/// one in `up` lands (JL1-UP, #901).
///
/// # Errors
/// A path can't be inspected, or every number is taken.
fn next_kept(base: &Path) -> io::Result<PathBuf> {
    let mut number = 1_u32;
    loop {
        let kept = PathBuf::from(format!("{}-{number}", base.display()));
        if !present(&kept)? {
            return Ok(kept);
        }
        number = number
            .checked_add(1)
            .ok_or_else(|| io::Error::other("no free name for the kept folder"))?;
    }
}

/// The refusal text with its steps, in the shape both systems print: the header naming
/// `kept` and the rerun (`again`), then `before` (the unload line), then the kept
/// folder made root-only, then one `mkdir -p` and `mv` per `(from, into)`, then `after`. This
/// is a local copy of the renderer `up` is to share across systems (JL1-UP, #901),
/// so the header and the rerun words stay the same on both.
fn steps_text(
    kept: &Path,
    before: &[String],
    moves: &[(PathBuf, PathBuf)],
    after: &[String],
    again: &str,
) -> String {
    let mut text = format!(
        "This device has an infraternal agent install that infraternal up didn't make, so up stops here and changes nothing. To keep its keys and any Secrets and go on, run these commands, which move it into {} and stop at the first one that fails, {again}:",
        kept.display()
    );
    let made = format!("sudo mkdir -m 0700 {}", word(kept));
    let move_lines = moves.iter().map(|(from, into)| {
        format!(
            "sudo mkdir -p {into} && sudo mv {from} {into}/",
            into = word(into),
            from = word(from),
        )
    });
    let steps: Vec<String> = before
        .iter()
        .cloned()
        .chain(std::iter::once(made))
        .chain(move_lines)
        .chain(after.iter().cloned())
        .collect();
    text.push('\n');
    text.push_str(&chained(&steps));
    text
}

/// Whether `text` holds a control character, which no printed line may carry.
fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}

/// The refusal for an entry named `name` in `folder` that can't be printed: shown escaped,
/// never as it is.
fn unprintable(folder: &Path, name: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{} holds an entry named \"{}\", which can't be printed as a command. Move it out of that folder, then run infraternal up again.",
            folder.display(),
            name.escape_debug()
        ),
    )
}

/// Whether anything is at `path`, without following a link.
///
/// # Errors
/// It can't be inspected.
fn present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether the property list at `path` is a regular file, not a link, whose bytes `ours`
/// accepts. This only decides what to print: the person moves it, `up` never does.
///
/// # Errors
/// It can't be read.
fn written(path: &Path, ours: fn(&[u8]) -> bool) -> io::Result<bool> {
    use std::io::Read as _;
    if !fs::symlink_metadata(path)?.is_file() {
        return Ok(false);
    }
    let mut contents = Vec::new();
    crate::up_link_helper::mac_install::open_nonblocking(path)?
        .take(PLIST_LIMIT)
        .read_to_end(&mut contents)?;
    Ok(ours(&contents))
}

/// `path` as one shell word: as it is when it has only characters a shell leaves alone, else
/// in single quotes. The same rule as Linux's (`install::manual`); both go once the shared
/// renderer lands (orch on #876 r10: one quoting function, quoting only when needed).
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

/// The steps text on a scratch root, followed as printed.
#[cfg(test)]
#[path = "up_macos_manual_tests.rs"]
mod tests;
