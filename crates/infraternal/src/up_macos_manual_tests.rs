//! The Mac's printed steps on a scratch root (D545, #876): what gets steps, what only gets a
//! name (a job `up` didn't write, a folder it can't prove), the order, the kept folder, the
//! installer as the way back when the running program moves, and the quoting. The steps are then run exactly as printed,
//! but without `sudo` (the test's account owns the scratch root) and with `~` as a scratch
//! home, and the install's three places must be free after them, as a fresh install needs.
//! The `launchctl` step is only checked as text: a test can't unload a launchd job.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a scratch-folder test fails loudly on any setup error"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::{Launchd, Manual, Rerun, manual};

/// The job's label.
const LABEL: &str = "kayg.infraternal.mesh";
/// The user-mode helper's label, which is `up`'s own and left alone.
const HELPER: &str = "kayg.infraternal.mesh-helper";
/// The bytes a property list `up` wrote holds, in these tests.
const OUR_PLIST: &[u8] = b"<plist>this build</plist>";

/// The tests' stand-in for `macos_service::is_written_machine_plist`.
fn ours(contents: &[u8]) -> bool {
    contents == OUR_PLIST
}

/// A private scratch root for one test, removed when it drops. Its name holds a space and a
/// quote, so a step that isn't quoted as one shell word fails.
struct Root(PathBuf);

impl Root {
    /// A whole install: the install folder with its program, this job's property list, and
    /// the command link to the program.
    fn installed() -> Self {
        let parent = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map_or_else(
            || {
                nix::unistd::User::from_uid(nix::unistd::Uid::effective())
                    .unwrap()
                    .expect("test account has a home directory")
                    .dir
                    .join(".cache/infraternal-link-tests")
            },
            PathBuf::from,
        );
        std::fs::create_dir_all(&parent).unwrap();
        let scratch = nix::unistd::mkdtemp(&parent.join("mm-XXXXXX")).unwrap();
        let root = scratch.join("it's a root");
        let root = Self(root);
        for folder in [
            "Library/Application Support/infraternal/bin",
            "Library/Application Support/infraternal/agent",
            "Library/LaunchDaemons",
            "usr/local/bin",
            "home",
        ] {
            std::fs::create_dir_all(root.path(folder)).unwrap();
        }
        // Every folder is the account's and not writable by group or others, whatever the
        // umask, as `manual` proves on the way.
        for folder in [
            "",
            "Library",
            "Library/Application Support",
            "Library/Application Support/infraternal",
            "Library/Application Support/infraternal/bin",
            "Library/Application Support/infraternal/agent",
            "Library/LaunchDaemons",
            "usr",
            "usr/local",
            "usr/local/bin",
            "home",
        ] {
            root.chmod(folder, 0o755);
        }
        std::fs::write(root.program(), b"program").unwrap();
        std::fs::write(
            root.path("Library/Application Support/infraternal/agent/key"),
            b"agent key",
        )
        .unwrap();
        std::fs::write(root.plist(LABEL), OUR_PLIST).unwrap();
        std::os::unix::fs::symlink(root.program(), root.path("usr/local/bin/infraternal")).unwrap();
        root
    }

    /// Set the mode of `relative` under the root.
    fn chmod(&self, relative: &str, mode: u32) {
        std::fs::set_permissions(self.path(relative), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }

    /// `relative` under the root.
    fn path(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    /// The install's program.
    fn program(&self) -> PathBuf {
        self.path("Library/Application Support/infraternal/bin/infraternal")
    }

    /// The property list of `label`.
    fn plist(&self, label: &str) -> PathBuf {
        self.path(&format!("Library/LaunchDaemons/{label}.plist"))
    }

    /// What `up` prints for this root, with launchd showing the job `loaded`, run from
    /// `running`.
    fn manual(&self, loaded: bool, running: Option<&Path>) -> Option<Manual> {
        manual(
            &self.0,
            &Launchd {
                label: LABEL,
                leave: &[HELPER],
                ours,
                loaded,
                owner: nix::unistd::Uid::effective().as_raw(),
            },
            running,
            Rerun::Same,
        )
        .unwrap()
    }

    /// Run every printed step but the `launchctl` one and the installer commands (they need
    /// the network) as printed, without `sudo` and with `~` as this root's `home`. Each must
    /// succeed.
    fn follow(&self, text: &str) {
        let home = self.path("home");
        for step in steps(text) {
            if step.starts_with("sudo launchctl ")
                || super::REINSTALL_COMMANDS.contains(&step.as_str())
            {
                continue;
            }
            let command = step.replace("sudo ", "");
            let status = std::process::Command::new("sh")
                .args(["-c", &command])
                .env("HOME", &home)
                .status()
                .unwrap();
            assert!(status.success(), "{command}");
        }
    }

    /// Whether `path` exists, without following a link.
    fn has(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }
}

impl Drop for Root {
    /// Remove only this test's scratch folder, also after a failed assertion.
    fn drop(&mut self) {
        if let Some(scratch) = self.0.parent() {
            let _ = std::fs::remove_dir_all(scratch);
        }
    }
}

/// `path` quoted as the steps quote it.
fn quoted(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

/// The printed steps of `text`, one per line after the first. Every line but the last ends
/// in ` &&`, so the list stops at the first step that fails; that is checked here and taken
/// off.
fn steps(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().skip(1).collect();
    lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            let line = line.trim();
            if index + 1 == lines.len() {
                assert!(!line.ends_with("&&"), "{text}");
                line.to_owned()
            } else {
                line.strip_suffix(" &&")
                    .unwrap_or_else(|| panic!("no && after {line}"))
                    .to_owned()
            }
        })
        .collect()
}

/// A whole install `up` didn't make gets one step each, in the module docs' order: `bootout`
/// while the job is loaded, the kept folder, then the property list, the command and the
/// install folder. Followed as printed, they free all three places a fresh install needs and
/// keep everything in the kept folder. The program running `up` is in what moves, so nothing
/// of it is copied: the last step is the installer line, which downloads a fresh, checked
/// copy and runs `up` with it (#901).
#[test]
fn a_whole_install_gets_one_quoted_step_each_and_following_them_frees_it() {
    let root = Root::installed();
    let Some(Manual::Steps(text)) = root.manual(true, Some(&root.program())) else {
        panic!("no steps");
    };
    let kept = root.path("Library/Application Support/infraternal-kept-1");
    let into = |parent: &str| quoted(&kept.join(parent));
    assert_eq!(
        steps(&text),
        [
            format!("sudo launchctl bootout system/{LABEL}"),
            format!("sudo mkdir -m 0700 {}", quoted(&kept)),
            format!(
                "sudo mkdir -p {d} && sudo mv {} {d}/",
                quoted(&root.plist(LABEL)),
                d = into("Library/LaunchDaemons"),
            ),
            format!(
                "sudo mkdir -p {d} && sudo mv {} {d}/",
                quoted(&root.path("usr/local/bin/infraternal")),
                d = into("usr/local/bin"),
            ),
            format!(
                "sudo mkdir -p {d} && sudo mv {} {d}/",
                quoted(&root.path("Library/Application Support/infraternal")),
                d = into("Library/Application Support"),
            ),
            super::REINSTALL_COMMANDS[0].to_owned(),
            super::REINSTALL_COMMANDS[1].to_owned(),
            super::REINSTALL_COMMANDS[2].to_owned(),
        ]
    );
    assert!(
        text.contains(
            "and stop at the first one that fails, and the last one runs up for you (this program moves too, so the last commands get a fresh copy, which the installer checks):"
        ),
        "{text}"
    );
    assert!(!text.contains("cp "), "{text}");

    root.follow(&text);
    for gone in [
        root.plist(LABEL),
        root.path("usr/local/bin/infraternal"),
        root.path("Library/Application Support/infraternal"),
    ] {
        assert!(!Root::has(&gone), "{} is still there", gone.display());
    }
    assert_eq!(
        std::fs::read(kept.join("Library/Application Support/infraternal/agent/key")).unwrap(),
        b"agent key"
    );
    assert_eq!(
        std::fs::read(kept.join("Library/LaunchDaemons/kayg.infraternal.mesh.plist")).unwrap(),
        OUR_PLIST
    );
    assert!(Root::has(&kept.join("usr/local/bin/infraternal")));
    assert!(!Root::has(&root.path("home/infraternal")));
    assert_eq!(
        std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // Nothing is left, so nothing is printed.
    assert_eq!(root.manual(false, None), None);
}

/// With the job not loaded there is no `bootout`, and run from elsewhere the rerun is the same
/// command. A kept folder from before is never in the way: the next
/// number is used.
#[test]
fn no_bootout_unless_loaded_and_the_next_kept_folder_is_free() {
    let root = Root::installed();
    std::fs::create_dir(root.path("Library/Application Support/infraternal-kept-1")).unwrap();
    let Some(Manual::Steps(text)) = root.manual(false, Some(Path::new("/elsewhere/infraternal")))
    else {
        panic!("no steps");
    };
    let steps = steps(&text);
    assert!(
        steps.iter().all(|step| !step.contains("launchctl")),
        "{text}"
    );
    assert!(!text.contains("install.sh"), "{text}");
    assert_eq!(
        steps[0],
        format!(
            "sudo mkdir -m 0700 {}",
            quoted(&root.path("Library/Application Support/infraternal-kept-2"))
        )
    );
    assert!(
        text.contains("then run the same infraternal up command again:"),
        "{text}"
    );
}

/// A file at the command's place that `up` didn't link is moved too, since a fresh install
/// needs the place free. When it is the running program, nothing of it is copied: the text
/// sends the person to the installer.
#[test]
fn a_command_file_up_did_not_link_moves_and_the_installer_replaces_it() {
    let root = Root::installed();
    let command = root.path("usr/local/bin/infraternal");
    std::fs::remove_file(&command).unwrap();
    std::fs::write(&command, b"another program").unwrap();
    let Some(Manual::Steps(text)) = root.manual(false, Some(&command)) else {
        panic!("no steps");
    };
    let steps = steps(&text);
    assert!(steps[0].starts_with("sudo mkdir -m 0700 "), "{text}");
    assert_eq!(steps[steps.len() - 3..], super::REINSTALL_COMMANDS);
    root.follow(&text);
    assert!(!Root::has(&command));
    assert!(!Root::has(&root.path("home/infraternal")));
}

/// A launchd job that isn't infraternal's to move is named, with why `up` can't go on, and no
/// command is printed at all: one of this job's with other bytes, another label's, or an old
/// `org.infraternal` one. The user-mode helper's is `up`'s own and is never named.
#[test]
fn a_job_up_did_not_write_is_named_with_no_command() {
    for (label, contents, why) in [
        (
            LABEL,
            b"<plist>someone else</plist>".as_slice(),
            "didn't write",
        ),
        ("kayg.infraternal.extra", OUR_PLIST, "didn't write"),
        (
            "org.infraternal.mesh",
            b"<plist>old</plist>".as_slice(),
            "older infraternal",
        ),
    ] {
        let root = Root::installed();
        std::fs::write(root.plist(label), contents).unwrap();
        let Some(Manual::Other(text)) = root.manual(true, None) else {
            panic!("{label}: not named");
        };
        assert!(
            text.contains(&root.plist(label).display().to_string()),
            "{text}"
        );
        assert!(text.contains(why), "{text}");
        assert!(text.contains(super::OTHER_SOFTWARE), "{text}");
        assert!(!text.contains("sudo"), "{text}");
        assert!(!text.contains("launchctl"), "{text}");
    }

    let root = Root::installed();
    std::fs::write(root.plist(HELPER), b"<plist>helper</plist>").unwrap();
    let Some(Manual::Steps(text)) = root.manual(false, None) else {
        panic!("no steps");
    };
    assert!(!text.contains(HELPER), "{text}");
}

/// A link in the property list's place is never taken for `up`'s own file.
#[test]
fn a_linked_property_list_is_not_ours() {
    let root = Root::installed();
    let real = root.path("Library/real.plist");
    std::fs::write(&real, OUR_PLIST).unwrap();
    std::fs::remove_file(root.plist(LABEL)).unwrap();
    std::os::unix::fs::symlink(&real, root.plist(LABEL)).unwrap();
    assert!(matches!(root.manual(false, None), Some(Manual::Other(_))));
}

/// A path a shell would split or expand is quoted, and the shell reads it back as the same
/// path; a plain one is left as it is.
#[test]
fn a_path_is_one_shell_word() {
    assert_eq!(
        super::word(Path::new("/usr/local/bin/infraternal")),
        "/usr/local/bin/infraternal"
    );
    for path in [
        "/Library/Application Support/infraternal",
        "/tmp/it's",
        "/tmp/$HOME",
        "/tmp/`id`",
    ] {
        let word = super::word(Path::new(path));
        assert!(word.starts_with('\''), "{word}");
        let echoed = std::process::Command::new("sh")
            .args(["-c", &format!("printf %s {word}")])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(echoed.stdout).unwrap(), path);
    }
}

/// A launchd file name with a control character is never printed: it could start or hide a
/// second line beside what the person runs with sudo. The refusal shows it escaped
/// (orch on r13f, as on Linux).
#[test]
fn a_name_with_a_control_character_is_refused_escaped() {
    let root = Root::installed();
    std::fs::write(
        root.path("Library/LaunchDaemons/kayg.infraternal.x\nsudo rm.plist"),
        b"",
    )
    .unwrap();
    let error = manual(
        &root.0,
        &Launchd {
            label: LABEL,
            leave: &[HELPER],
            ours,
            loaded: false,
            owner: nix::unistd::Uid::effective().as_raw(),
        },
        None,
        Rerun::Same,
    )
    .unwrap_err();
    let text = error.to_string();
    assert!(text.contains(r"x\nsudo rm.plist"), "{text}");
    assert!(!text.contains('\n'), "{text}");
}

/// A folder `up` can't prove (a link, or one group or others may change) gets its name and
/// no command: a listing or a move in it could be of something else by the time the person
/// runs it (#901).
#[test]
fn a_folder_up_cannot_prove_is_named_with_no_command() {
    /// A folder's path under the root, and how the test makes it one `up` can't prove.
    type Unproven = (&'static str, fn(&Root));
    let links: [Unproven; 2] = [
        ("Library/LaunchDaemons", |root| {
            let elsewhere = root.path("elsewhere");
            std::fs::create_dir(&elsewhere).unwrap();
            std::fs::rename(
                root.path("Library/LaunchDaemons/kayg.infraternal.mesh.plist"),
                elsewhere.join("kayg.infraternal.mesh.plist"),
            )
            .unwrap();
            std::fs::remove_dir(root.path("Library/LaunchDaemons")).unwrap();
            std::os::unix::fs::symlink(&elsewhere, root.path("Library/LaunchDaemons")).unwrap();
        }),
        ("Library/Application Support/infraternal", |root| {
            let elsewhere = root.path("elsewhere");
            std::fs::rename(
                root.path("Library/Application Support/infraternal"),
                &elsewhere,
            )
            .unwrap();
            std::os::unix::fs::symlink(
                &elsewhere,
                root.path("Library/Application Support/infraternal"),
            )
            .unwrap();
        }),
    ];
    for (folder, change) in links {
        let root = Root::installed();
        change(&root);
        let Some(Manual::Other(text)) = root.manual(true, None) else {
            panic!("{folder}: not named");
        };
        assert!(
            text.contains(&root.path(folder).display().to_string()),
            "{text}"
        );
        assert!(!text.contains("sudo"), "{text}");
    }
    for folder in [
        "Library/Application Support",
        "usr/local/bin",
        "Library/LaunchDaemons",
    ] {
        for mode in [0o775, 0o757] {
            let root = Root::installed();
            root.chmod(folder, mode);
            let Some(Manual::Other(text)) = root.manual(true, None) else {
                panic!("{folder} {mode:o}: not named");
            };
            assert!(
                text.contains(&root.path(folder).display().to_string()),
                "{text}"
            );
            assert!(!text.contains("sudo"), "{text}");
        }
    }
}

/// The installer commands are printed steps, so they must be ones the installer in this
/// repository takes as printed (D545): the address it documents, saved to a file with
/// `curl -qfsSL --proto '=https' --proto-redir '=https'` (never piped into `sh`, which would
/// exit 0 on a failed download, #901),
/// and run as `sh install.sh --join <origin> --root`, which it documents and turns into
/// `up --system` for the server.
#[test]
fn the_installer_line_is_one_the_installer_takes() {
    let script = include_str!("../../../scripts/release/install.sh");
    let [folder, download, run] = super::REINSTALL_COMMANDS;
    assert_eq!(folder, r#"fresh=$(mktemp -d "$HOME/infraternal.XXXXXX")"#);
    assert!(
        script.contains("https://infraternal.com/install.sh | sh"),
        "the installer no longer documents its address"
    );
    assert_eq!(
        download,
        r#"curl -qfsSL --proto '=https' --proto-redir '=https' https://infraternal.com/install.sh -o "$fresh/install.sh""#
    );
    assert!(
        script.contains(
            "#   sh install.sh --join https://server.example [--channel stable|edge] [--root]"
        ),
        "the installer no longer documents --join with --root"
    );
    assert_eq!(
        run,
        r#"sh "$fresh/install.sh" --join 'https://<your server>' --root"#
    );
    assert!(script.contains(r#""$cli" up --system -- "$server""#));
    assert!(script.contains("default_origin=\"https://infraternal.com\""));
    assert!(!super::chained(&super::REINSTALL_COMMANDS).contains('|'));
}

/// A join settle whose agent folder the commands move can only start over, so the rerun says
/// `--start-over` (#901, as on Linux).
#[test]
fn a_start_over_rerun_is_named() {
    let root = Root::installed();
    let text = match manual(
        &root.0,
        &Launchd {
            label: LABEL,
            leave: &[HELPER],
            ours,
            loaded: false,
            owner: nix::unistd::Uid::effective().as_raw(),
        },
        None,
        Rerun::StartOver,
    )
    .unwrap()
    {
        Some(Manual::Steps(text)) => text,
        other => panic!("{other:?}"),
    };
    assert!(
        text.contains("then run the same infraternal up command again with --start-over:"),
        "{text}"
    );
}

/// The installer commands stop at a failed download: with a `curl` that fails, the installer
/// is never run, and the list exits non-zero. With one that works, it is (#901:
/// `curl | sh` would have run `sh` on nothing and exited 0).
/// Both stand-ins sit first on
/// `PATH`, so nothing touches the network.
#[test]
fn a_failed_download_stops_the_installer_commands() {
    let root = Root::installed();
    let tools = root.path("tools");
    std::fs::create_dir(&tools).unwrap();
    let ran = root.path("home/installer-ran");
    let fake = |name: &str, body: &str| {
        let path = tools.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    fake("sh", &format!("touch {}", quoted(&ran)));
    let path = format!("{}:/usr/bin:/bin", tools.display());
    let run = || {
        std::process::Command::new("/bin/sh")
            .args(["-c", &super::chained(&super::REINSTALL_COMMANDS)])
            .env("HOME", root.path("home"))
            .env("PATH", &path)
            .status()
            .unwrap()
    };

    fake("curl", "exit 22");
    assert!(!run().success());
    assert!(
        !Root::has(&ran),
        "the installer ran after a failed download"
    );

    // `curl ... -o <file>`: the last argument is where the download goes.
    fake("curl", r#"for last; do :; done; echo installer > "$last""#);
    assert!(run().success());
    assert!(Root::has(&ran), "the installer didn't run after a download");
}

/// The way out for `--start-over` on a Mac that already has an install (#876, #801 L1), as
/// the orch set it on #876: the installer saved to a new folder and checked to be non-empty,
/// then the uninstall, then the installer with the join link's address and `--root`; the
/// text says calmly that the last line can be run again. The address is one shell word, an
/// IPv6 one quoted, and the next step points at the printed list.
#[test]
fn an_installed_macs_start_over_prints_save_check_uninstall_then_join() {
    let installed = crate::up::Failure::Link(crate::up_link::LinkRefusal::InstalledStartOver);
    let text = crate::up::printed_steps(installed, "https://infra.example.org/").unwrap();
    let (words, list) = text.split_once('\n').unwrap();
    assert_eq!(
        words,
        "These commands save the installer in a new folder only you can open, uninstall this install, then run the installer, which checks the download and joins this Mac as a new device. They stop at the first one that fails. If only the last one fails, nothing is lost: run that line again in the same terminal."
    );
    assert_eq!(
        list,
        [
            r#"  fresh=$(mktemp -d "$HOME/infraternal.XXXXXX") &&"#,
            r#"  curl -qfsSL --proto '=https' --proto-redir '=https' https://infraternal.com/install.sh -o "$fresh/install.sh" &&"#,
            r#"  test -s "$fresh/install.sh" &&"#,
            "  sudo infraternal uninstall --system &&",
            r#"  sh "$fresh/install.sh" --join https://infra.example.org --root"#,
        ]
        .join("\n")
    );
    assert!(
        crate::up::printed_steps(installed, "https://[2001:db8::1]:8443")
            .unwrap()
            .ends_with(r#"sh "$fresh/install.sh" --join 'https://[2001:db8::1]:8443' --root"#)
    );
    assert_eq!(
        crate::up::named_next(installed, "https://infra.example.org").as_deref(),
        Some("To join it again as a new device, run the commands printed above.")
    );
    assert_eq!(
        crate::up::printed_steps(installed, "https://under_score.example"),
        None
    );
}

/// The installed Mac's way out run as printed, with stand-ins first on `PATH` (#876): an
/// empty download stops it before the uninstall, a failed uninstall stops it before the
/// installer, and when both work the installer gets `--join <address> --root`. Running the
/// last line again in the same shell finds the installer still there.
#[test]
fn an_installed_macs_start_over_stops_before_the_uninstall_on_an_empty_download() {
    let root = Root::installed();
    let tools = root.path("tools");
    std::fs::create_dir(&tools).unwrap();
    let log = root.path("home/log");
    let fake = |name: &str, body: &str| {
        let path = tools.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    fake("sh", &format!(r#"echo "installer $*" >> {}"#, quoted(&log)));
    let path = format!("{}:/usr/bin:/bin", tools.display());
    let installed = crate::up::Failure::Link(crate::up_link::LinkRefusal::InstalledStartOver);
    let text = crate::up::printed_steps(installed, "https://infra.example.org").unwrap();
    let list = text.split_once('\n').unwrap().1;
    let run = |extra: &str| {
        let _ = std::fs::remove_file(&log);
        let status = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("{list}{extra}")])
            .env("HOME", root.path("home"))
            .env("PATH", &path)
            .status()
            .unwrap();
        (
            status.success(),
            std::fs::read_to_string(&log).unwrap_or_default(),
        )
    };
    let uninstall = format!(r#"echo "sudo $*" >> {}"#, quoted(&log));

    // `curl ... -o <file>`: the last argument is where the download goes.
    fake("curl", r#"for last; do :; done; : > "$last""#);
    fake("sudo", &uninstall);
    assert_eq!(run(""), (false, String::new()));

    fake("curl", r#"for last; do :; done; echo installer > "$last""#);
    fake("sudo", &format!("{uninstall}; exit 1"));
    assert_eq!(
        run(""),
        (false, "sudo infraternal uninstall --system\n".to_owned())
    );

    fake("sudo", &uninstall);
    let saved_run = format!("installer {}/infraternal.", root.path("home").display());
    let (ran, said) = run("");
    assert!(ran);
    let lines: Vec<_> = said.lines().collect();
    assert_eq!(lines[0], "sudo infraternal uninstall --system");
    assert!(lines[1].starts_with(&saved_run), "{said}");
    assert!(
        lines[1].ends_with("/install.sh --join https://infra.example.org --root"),
        "{said}"
    );
    assert_eq!(lines.len(), 2);

    // The last line again, in the same shell: the installer is still where it was saved.
    let join_line = list.lines().last().unwrap().trim();
    let (ran, said) = run(&format!(" ; {join_line}"));
    assert!(ran);
    assert_eq!(
        said.lines()
            .filter(|line| line.starts_with("installer "))
            .count(),
        2
    );
}
