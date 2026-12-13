//! The exact commands `up` prints when it finds an infraternal agent install it didn't make
//! (D545). In this release `up` never moves such an install itself: it stops, changes
//! nothing, and prints one command per step. The person runs them as printed (each with
//! sudo), then runs the same `up` command again, which goes on. Every step is tested as
//! printed, by a person who isn't root, on a real device (the vm-row program and install
//! rows).
//!
//! The steps, in order:
//! 1. `sudo systemctl stop infraternal-agent.service`, when its unit file is in /etc, so
//!    nothing runs from the files about to move.
//! 2. `sudo mkdir -m 0700 <kept>`: a new folder only root can read, for the keys and any
//!    Secrets. `<kept>` is `/var/lib/infraternal-kept-<n>`, the first `n` from 1 with no
//!    such entry when `up` prints it, so nothing kept earlier is ever in the way or replaced.
//! 3. One `sudo mkdir -p <kept>/<parent> && sudo mv <path> <kept>/<parent>/` per path: every
//!    file keeps its place under `<kept>`, so no two can collide (the unit and its link share
//!    a name). A `/usr/local/bin/infraternal` that isn't `up`'s own link is one of them (orch
//!    on r13c). When it is the very program running `up`, a first step copies it into the
//!    person's home (`cp /usr/local/bin/infraternal ~/infraternal`, no sudo) and the text says
//!    to run `~/infraternal` again, so the program isn't gone when the person reruns it.
//! 4. `sudo systemctl daemon-reload` when a service file or drop-in moved.
//! 5. `sudo chmod 0711 /var/lib/infraternal` when the data folder is root's with another
//!    mode: the mode an install gives it, which the preflight requires.
//!
//! Paths an unfinished install of `up`'s own records are left to its recovery and never
//! named, and so is what a server keeps in the data folder (`server`, `join`,
//! `host-firewall-server.json`).

use super::{
    BASE_DATA, PATH_BINARY, SERVICE_NAME, existing, journal, owns_recovery_path, remaining,
};
use std::{fs, io, os::unix::fs::MetadataExt, path::Path};

/// The agent's unit and its enablement link, relative to the root, in the order they move.
const SERVICE_FILES: [&str; 2] = [
    "etc/systemd/system/infraternal-agent.service",
    "etc/systemd/system/multi-user.target.wants/infraternal-agent.service",
];

/// What a server keeps in the shared data folder: never an agent install's, never named.
const SERVER_ENTRIES: [&str; 3] = ["server", "join", "host-firewall-server.json"];

/// The data folder entries an agent install makes. An account that isn't root can't list
/// the 0711 data folder, so its pass checks these by name; the root pass lists them all.
const AGENT_ENTRIES: [&str; 3] = ["agent", "bin", "host-firewall-agent.json"];

/// The folders whose files the service manager reads, relative to the root: moving anything
/// from them needs a reload.
const MANAGER_FOLDERS: [&str; 4] = [
    "etc/systemd/",
    "run/systemd/",
    "usr/lib/systemd/",
    "lib/systemd/",
];

/// Every path under `root` an infraternal agent install `up` didn't make left, relative to
/// `root`, in the order the steps move them: the unit and its link, the drop-ins for the
/// agent's unit, then the data folder's entries other than a server's, sorted.
///
/// # Errors
/// A path can't be inspected, or the data folder holds a name that isn't text or holds a
/// control character (no printed command can name it safely).
pub(super) fn foreign_paths(
    root: &Path,
    owner: u32,
    recovery: &journal::Snapshot,
) -> io::Result<Vec<String>> {
    let mut paths = Vec::new();
    for relative in SERVICE_FILES {
        if remaining(&root.join(relative), recovery)?.is_some() {
            paths.push(relative.to_owned());
        }
    }
    // The command on the PATH, unless it is one `up` keeps (its own link, or a server's
    // published CLI; `known_path_link`).
    let local = PATH_BINARY.trim_start_matches('/');
    if let Some(metadata) = remaining(&root.join(local), recovery)?
        && !super::known_path_link(root, &root.join(local), &metadata, owner)?
    {
        paths.push(local.to_owned());
    }
    for folder in super::set_aside::DROP_IN_FOLDERS {
        for name in super::set_aside::DROP_INS {
            let relative = format!("{folder}/{name}");
            if remaining(&root.join(&relative), recovery)?.is_some() {
                paths.push(relative);
            }
        }
    }
    let base = root.join(BASE_DATA);
    let mut names = Vec::new();
    match fs::read_dir(&base) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if owns_recovery_path(root, recovery, &entry.path()) {
                    continue;
                }
                let name = entry.file_name();
                // Each name goes into a printed command, one per line, that the person runs
                // with sudo. A name that isn't text can't be printed, and one with a control
                // character (a line break, a carriage return, an escape sequence) could start
                // or hide a second line inside the quoted path, so neither is ever printed.
                // The refusal shows the name escaped (`inspect::shown`), never as it is.
                let Some(name) = name
                    .to_str()
                    .filter(|name| !name.chars().any(char::is_control))
                else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{} holds an entry named {}, which can't be printed as a command. Move it out of that folder, then run infraternal up again.",
                            base.display(),
                            super::inspect::shown(&name.to_string_lossy())
                        ),
                    ));
                };
                if !SERVER_ENTRIES.contains(&name) {
                    names.push(name.to_owned());
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        // An ordinary account can pass through the 0711 data folder but not list it.
        Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied
                && nix::unistd::geteuid().as_raw() != owner =>
        {
            for name in AGENT_ENTRIES {
                if remaining(&base.join(name), recovery)?.is_some() {
                    names.push(name.to_owned());
                }
            }
        }
        Err(error) => return Err(error),
    }
    names.sort();
    paths.extend(names.into_iter().map(|name| format!("{BASE_DATA}/{name}")));
    Ok(paths)
}

/// The refusal text with the steps for what [`foreign_paths`] found under `root`, or `None`
/// when it found nothing. See the module docs for the steps and their order.
///
/// # Errors
/// As [`foreign_paths`].
pub(super) fn manual_steps(
    root: &Path,
    owner: u32,
    recovery: &journal::Snapshot,
) -> io::Result<Option<String>> {
    let running = fs::metadata("/proc/self/exe")
        .ok()
        .map(|program| (program.dev(), program.ino()));
    steps_text(root, owner, recovery, running)
}

/// [`manual_steps`] with the running program's device and inode given, so a test can make
/// a scratch `/usr/local/bin/infraternal` the running one.
fn steps_text(
    root: &Path,
    owner: u32,
    recovery: &journal::Snapshot,
    running: Option<(u64, u64)>,
) -> io::Result<Option<String>> {
    let paths = foreign_paths(root, owner, recovery)?;
    if paths.is_empty() {
        return Ok(None);
    }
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
    let mut steps = Vec::new();
    // The program running `up` is about to move: a copy the person owns stays runnable.
    let relative = PATH_BINARY.trim_start_matches('/');
    let local = root.join(relative);
    let runs_from_local = paths.iter().any(|path| path == relative)
        && fs::metadata(&local)
            .is_ok_and(|program| Some((program.dev(), program.ino())) == running);
    if runs_from_local {
        steps.push(format!("cp {} ~/infraternal", word(&local)));
    }
    if paths.iter().any(|path| path == SERVICE_FILES[0]) {
        steps.push(format!("sudo systemctl stop {SERVICE_NAME}"));
    }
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
    if paths.iter().any(|path| {
        MANAGER_FOLDERS
            .iter()
            .any(|folder| path.starts_with(folder))
    }) {
        steps.push("sudo systemctl daemon-reload".to_owned());
    }
    let base = root.join(BASE_DATA);
    if let Some(metadata) = existing(&base)?
        && metadata.is_dir()
        && metadata.uid() == owner
        && metadata.mode() & 0o7777 != 0o711
    {
        steps.push(format!("sudo chmod 0711 {}", word(&base)));
    }
    let again = if runs_from_local {
        "then run ~/infraternal with the same options"
    } else {
        "then run the same infraternal up command again"
    };
    let mut text = format!(
        "This device has an infraternal agent install that infraternal up didn't make, so up stops here and changes nothing. To keep its keys and any Secrets and go on, run these commands, which move it into {}, {again}:",
        kept.display()
    );
    for step in steps {
        text.push_str("\n  ");
        text.push_str(&step);
    }
    Ok(Some(text))
}

/// `path` as one shell word: as it is when it has only characters a shell leaves alone,
/// else in single quotes.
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
    //! The steps text for a scratch root: the order, the kept folder and the quoting.
    use std::{
        fs,
        os::unix::fs::{MetadataExt as _, PermissionsExt as _},
        path::Path,
    };

    /// A foreign unit, its link, a drop-in and an agent folder give one command each, in the
    /// module docs' order, with the service stopped first and the manager reloaded after.
    #[test]
    fn every_foreign_path_gets_one_command_in_order() {
        let root = std::env::temp_dir().join(format!("manual-{}", uuid::Uuid::new_v4().simple()));
        for folder in [
            "etc/systemd/system/multi-user.target.wants",
            "etc/systemd/system/infraternal-agent.service.d",
            "var/lib/infraternal/agent",
            "var/lib/infraternal/server",
        ] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        fs::write(root.join(super::SERVICE_FILES[0]), "[Service]\n").unwrap();
        std::os::unix::fs::symlink("/elsewhere", root.join(super::SERVICE_FILES[1])).unwrap();
        fs::set_permissions(
            root.join("var/lib/infraternal"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        let none = super::journal::Snapshot::default();
        assert_eq!(
            super::foreign_paths(&root, owner, &none).unwrap(),
            [
                super::SERVICE_FILES[0],
                super::SERVICE_FILES[1],
                "etc/systemd/system/infraternal-agent.service.d",
                "var/lib/infraternal/agent",
            ]
        );
        let text = super::manual_steps(&root, owner, &none).unwrap().unwrap();
        let steps: Vec<&str> = text.lines().skip(1).map(str::trim).collect();
        let kept = text
            .split_once("move it into ")
            .and_then(|(_, rest)| rest.split_once(", then"))
            .map(|(kept, _)| kept.to_owned())
            .unwrap();
        let r = root.display();
        assert_eq!(
            steps,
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
        // One kept earlier is never in the way: the next number is used.
        fs::create_dir(root.join("var/lib/infraternal-kept-1")).unwrap();
        let text = super::manual_steps(&root, owner, &none).unwrap().unwrap();
        assert!(
            text.contains(&format!("move it into {r}/var/lib/infraternal-kept-2,")),
            "{text}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// A `/usr/local/bin/infraternal` that isn't `up`'s own link moves into the kept folder;
    /// `up`'s own link stays. When it is the running program, it is copied home first and the
    /// rerun names the copy (orch on r13c).
    #[test]
    fn a_command_on_the_path_up_didnt_link_moves_aside() {
        let root = std::env::temp_dir().join(format!("manual-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(root.join("usr/local/bin")).unwrap();
        let local = root.join("usr/local/bin/infraternal");
        let owner = nix::unistd::geteuid().as_raw();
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
                super::manual_steps(&root, owner, &none).unwrap(),
                None,
                "{kept}"
            );
            fs::remove_file(&local).unwrap();
        }
        for target in [
            "/usr/local/lib/infraternal/other",
            "usr/local/lib/infraternal/infraternal",
        ] {
            std::os::unix::fs::symlink(target, &local).unwrap();
            assert!(
                super::foreign_paths(&root, owner, &none)
                    .unwrap()
                    .contains(&"usr/local/bin/infraternal".to_owned()),
                "{target}"
            );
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
            assert!(
                super::foreign_paths(&root, owner, &none)
                    .unwrap()
                    .contains(&"usr/local/bin/infraternal".to_owned()),
                "{} at {mode:o}",
                path.display()
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(before)).unwrap();
        }
        fs::remove_file(&local).unwrap();
        fs::write(&local, "#!/bin/sh\n").unwrap();
        let r = root.display();
        let text = super::steps_text(&root, owner, &none, None)
            .unwrap()
            .unwrap();
        let steps: Vec<&str> = text.lines().skip(1).map(str::trim).collect();
        assert_eq!(
            steps,
            [
                format!("sudo mkdir -m 0700 {r}/var/lib/infraternal-kept-1"),
                format!(
                    "sudo mkdir -p {r}/var/lib/infraternal-kept-1/usr/local/bin && sudo mv {r}/usr/local/bin/infraternal {r}/var/lib/infraternal-kept-1/usr/local/bin/"
                ),
            ]
        );
        assert!(
            text.contains("then run the same infraternal up command again:"),
            "{text}"
        );
        let metadata = fs::metadata(&local).unwrap();
        let text = super::steps_text(&root, owner, &none, Some((metadata.dev(), metadata.ino())))
            .unwrap()
            .unwrap();
        let steps: Vec<&str> = text.lines().skip(1).map(str::trim).collect();
        assert_eq!(
            steps[0],
            format!("cp {r}/usr/local/bin/infraternal ~/infraternal")
        );
        assert_eq!(steps.len(), 3);
        assert!(
            text.contains("then run ~/infraternal with the same options:"),
            "{text}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// Nothing foreign, nothing printed; a server's entries are never named.
    #[test]
    fn a_server_alone_needs_no_steps() {
        let root = std::env::temp_dir().join(format!("manual-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(root.join("var/lib/infraternal/server")).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        let none = super::journal::Snapshot::default();
        assert_eq!(super::manual_steps(&root, owner, &none).unwrap(), None);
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

    /// Names in the data folder go into commands the person runs with sudo, one per line
    /// (orch on r13f). A space, a quote, `$` and a backtick are quoted into one shell word;
    /// a line break, a carriage return or an escape character refuses instead, so no name
    /// can start or hide a second command, and the refusal shows the name escaped.
    #[test]
    fn a_name_is_quoted_or_refused_never_split() {
        let owner = nix::unistd::geteuid().as_raw();
        let none = super::journal::Snapshot::default();
        for (name, quoted) in [
            ("a b", "'a b'"),
            ("it's", r"'it'\''s'"),
            ("$HOME", "'$HOME'"),
            ("`id`", "'`id`'"),
        ] {
            let root =
                std::env::temp_dir().join(format!("manual-{}", uuid::Uuid::new_v4().simple()));
            let base = root.join("var/lib/infraternal");
            fs::create_dir_all(&base).unwrap();
            fs::write(base.join(name), "").unwrap();
            let text = super::manual_steps(&root, owner, &none).unwrap().unwrap();
            let line = text
                .lines()
                .find(|line| line.contains("sudo mv"))
                .unwrap_or_else(|| panic!("{text}"));
            // The whole path is one quoted word: the scratch folder's path is plain.
            let expected = format!("'{}/{}", base.display(), &quoted[1..]);
            assert_eq!(super::word(&base.join(name)), expected);
            assert!(
                line.contains(&format!("sudo mv {expected} ")),
                "{name}: {line}"
            );
            fs::remove_dir_all(&root).unwrap();
        }
        for (name, escaped) in [
            ("x\nsudo id #", r"x\nsudo id #"),
            ("x\rsudo id #", r"x\rsudo id #"),
            ("x\u{1b}[2Ky", r"x\u{1b}[2Ky"),
        ] {
            let root =
                std::env::temp_dir().join(format!("manual-{}", uuid::Uuid::new_v4().simple()));
            let base = root.join("var/lib/infraternal");
            fs::create_dir_all(&base).unwrap();
            fs::write(base.join(name), "").unwrap();
            let error = super::manual_steps(&root, owner, &none).unwrap_err();
            let text = error.to_string();
            assert!(text.contains(escaped), "{text}");
            assert!(!text.chars().any(char::is_control), "{text:?}");
            fs::remove_dir_all(&root).unwrap();
        }
    }
}
