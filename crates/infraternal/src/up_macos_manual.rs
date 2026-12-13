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
//! The steps, in order:
//! 1. `cp -R '<folder>' ~/infraternal` (or `cp '<file>' ~/infraternal`), with no sudo, when
//!    the program running `up` is inside what moves, so the person still has a program to
//!    run again; the text then says to run the copy.
//! 2. `sudo launchctl bootout system/<label>`, only when launchd shows the job loaded.
//! 3. `sudo mkdir -m 0700 '<kept>'`: a new folder only root can read, for the keys and any
//!    Secrets. `<kept>` is `/Library/Application Support/infraternal-kept-<n>`, the first `n`
//!    from 1 with no such entry when `up` prints it, so nothing kept earlier is in the way.
//! 4. One `sudo mkdir -p '<kept>/<parent>' && sudo mv '<path>' '<kept>/<parent>'/` per path,
//!    the property list first, so launchd can't load the job again, then the command, then
//!    the install folder. Every path keeps its place under `<kept>`.
//!
//! Every path is one shell word, quoted when it needs it: the Mac's install paths hold a space.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use super::set_aside::{APP_SUPPORT, BASE, COMMAND, DAEMONS, infraternal_plists};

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
}

/// What to print for the install under `root` (see the module docs), or `None` when there is
/// nothing of one. `running` is where the program running `up` is now
/// (`macos::set_aside::held_path`), when that is known.
///
/// # Errors
/// A path can't be inspected or read, or a name from disk or the program's path holds a
/// control character (no printed line can carry it safely).
pub(in crate::up) fn manual(
    root: &Path,
    job: &Launchd<'_>,
    running: Option<&Path>,
) -> io::Result<Option<Manual>> {
    let plist = format!("{}.plist", job.label);
    let daemons = root.join(DAEMONS);
    let names = match infraternal_plists(&daemons, job.leave) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error),
    };
    // Every name from disk goes into a printed line, a command the person runs with sudo or
    // a name the person reads. One with a control character (a line break, a carriage
    // return, an escape sequence) could start or hide a second line, so it is never printed:
    // the refusal shows it escaped, as on Linux (`install::manual`, orch on r13f). The Mac
    // escapes with `str::escape_debug`, since `inspect::shown` is built on Linux only.
    if let Some(name) = names.iter().find(|name| has_control(name)) {
        return Err(unprintable(&daemons, name));
    }
    if let Some(running) = running
        && has_control(&running.to_string_lossy())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "This program's path, \"{}\", can't be printed as a command. Run infraternal up from a folder with a plain name.",
                running.to_string_lossy().escape_debug()
            ),
        ));
    }
    let mut paths = Vec::new();
    let mut other = Vec::new();
    for name in names {
        let path = daemons.join(&name);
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
    if present(&root.join(COMMAND))? {
        paths.push(COMMAND.to_owned());
    }
    let base = format!("{APP_SUPPORT}/{BASE}");
    if present(&root.join(&base))? {
        paths.push(base.clone());
    }
    if paths.is_empty() {
        return Ok(None);
    }
    let kept = next_kept(&root.join(format!("{APP_SUPPORT}/infraternal-kept")))?;

    let mut before = Vec::new();
    // The program running `up` is about to move: a copy the person owns stays runnable. A
    // signed Mac build needs its companions beside it, so the whole folder is copied.
    let mut again = "then run the same infraternal up command again";
    if let Some(running) = running {
        if paths.contains(&base) && running.starts_with(root.join(&base)) {
            let folder = running.parent().unwrap_or(running);
            before.push(format!("cp -R {} ~/infraternal", word(folder)));
            again = "then run ~/infraternal/infraternal with the same options";
        } else if paths.iter().any(|path| path == COMMAND) && running == root.join(COMMAND) {
            before.push(format!("cp {} ~/infraternal", word(running)));
            again = "then run ~/infraternal with the same options";
        }
    }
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
        &kept,
        &before,
        &moves,
        &[],
        again,
    ))))
}

/// The first `<base>-<n>`, `n` from 1, with nothing at it, so nothing kept earlier is in the
/// way or replaced. The same rule as Linux's kept folder; this local copy goes once the shared
/// one in `up` lands (JL1-UP, after Astra #901 r17).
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
/// `kept` and the rerun (`again`), then `before` (copy and unload lines), then the kept
/// folder made root-only, then one `mkdir -p` and `mv` per `(from, into)`, then `after`. This
/// is a local copy of the renderer `up` is to share across systems (JL1-UP, after Astra #901
/// r17), so the header and the rerun words stay the same on both.
fn steps_text(
    kept: &Path,
    before: &[String],
    moves: &[(PathBuf, PathBuf)],
    after: &[String],
    again: &str,
) -> String {
    let mut text = format!(
        "This device has an infraternal agent install that infraternal up didn't make, so up stops here and changes nothing. To keep its keys and any Secrets and go on, run these commands, which move it into {}, {again}:",
        kept.display()
    );
    let made = format!("sudo mkdir -m 0700 {}", word(kept));
    let moved = moves.iter().map(|(from, into)| {
        format!(
            "sudo mkdir -p {into} && sudo mv {from} {into}/",
            into = word(into),
            from = word(from),
        )
    });
    for step in before
        .iter()
        .cloned()
        .chain(std::iter::once(made))
        .chain(moved)
        .chain(after.iter().cloned())
    {
        text.push_str("\n  ");
        text.push_str(&step);
    }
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
