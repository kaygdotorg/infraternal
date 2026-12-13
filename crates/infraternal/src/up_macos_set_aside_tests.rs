//! The Mac set aside on a scratch root (#876, Astra #901 r14 and r15 on the Mac). The root, its
//! folders and its files belong to the account running the tests, which stands in for root.
//! launchd is a log of the steps the set aside asks for. So these tests need no root and no
//! launchd, and they cover the order of the proofs and the moves, not launchd itself.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a scratch-folder test fails loudly on any setup error"
)]

use std::cell::RefCell;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::{
    DISABLED_MARK, Foreign, Job, Refused, SetAside, TEST_STOP_AFTER_PLIST, foreign_text, held_path,
    set_aside,
};

/// The job's label.
const LABEL: &str = "kayg.infraternal.mesh";
/// The property list's name in the scratch root's `Library/LaunchDaemons`.
const PLIST: &str = "kayg.infraternal.mesh.plist";
/// The user-mode helper's label, which a set aside leaves alone.
const HELPER: &str = "kayg.infraternal.mesh-helper";
/// The install's program, the only target of a command link `up` made.
const PROGRAM: &str = "/Library/Application Support/infraternal/bin/infraternal";
/// The bytes the scratch install's own property list holds.
const OUR_PLIST: &[u8] = b"<plist>this build</plist>";

/// The tests' stand-in for `macos_service::is_written_machine_plist`.
fn ours(contents: &[u8]) -> bool {
    contents == OUR_PLIST
}

/// A private scratch root for one test, removed when it drops. It lives under the gate's state
/// root when one is set, else under the account's own cache, never in a shared folder.
struct Root(PathBuf);

impl Root {
    /// A fresh root with a whole install in it: the install folder with its program, receipt,
    /// agent and state, the property list and the command link. Folders are 0755 like a Mac's,
    /// the agent's own 0700.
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
        let root = nix::unistd::mkdtemp(&parent.join("sa-XXXXXX")).unwrap();
        // The kernel names files by their real path; the root is compared in that form.
        let root = Self(std::fs::canonicalize(root).unwrap());
        root.mode(Path::new(""), 0o755);
        for folder in [
            "Library",
            "Library/Application Support",
            "Library/Application Support/infraternal",
            "Library/Application Support/infraternal/bin",
            "Library/Application Support/infraternal/state",
            "Library/LaunchDaemons",
            "usr",
            "usr/local",
            "usr/local/bin",
        ] {
            root.folder(folder, 0o755);
        }
        root.folder("Library/Application Support/infraternal/agent", 0o700);
        root.file(
            "Library/Application Support/infraternal/bin/infraternal",
            b"program",
        );
        root.file(
            "Library/Application Support/infraternal/.machine-owner",
            b"receipt",
        );
        root.file(
            "Library/Application Support/infraternal/agent/key",
            b"agent key",
        );
        root.file(
            "Library/Application Support/infraternal/state/key",
            b"mesh key",
        );
        root.file(&format!("Library/LaunchDaemons/{PLIST}"), OUR_PLIST);
        std::os::unix::fs::symlink(PROGRAM, root.path("usr/local/bin/infraternal")).unwrap();
        root
    }

    /// A root with only the agent's data in its install folder: no program, receipt,
    /// property list or command link.
    fn data_only() -> Self {
        let root = Self::installed();
        for path in [
            "Library/Application Support/infraternal/bin/infraternal",
            "Library/Application Support/infraternal/.machine-owner",
            "usr/local/bin/infraternal",
        ] {
            std::fs::remove_file(root.path(path)).unwrap();
        }
        std::fs::remove_dir(root.path("Library/Application Support/infraternal/bin")).unwrap();
        std::fs::remove_file(root.path(&format!("Library/LaunchDaemons/{PLIST}"))).unwrap();
        root
    }

    /// `relative` under the root.
    fn path(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    /// Make the folder `relative` with `mode`.
    fn folder(&self, relative: &str, mode: u32) {
        std::fs::create_dir(self.path(relative)).unwrap();
        self.mode(Path::new(relative), mode);
    }

    /// Write the file `relative`, 0644.
    fn file(&self, relative: &str, contents: &[u8]) {
        std::fs::write(self.path(relative), contents).unwrap();
        self.mode(Path::new(relative), 0o644);
    }

    /// Set the mode of `relative`.
    fn mode(&self, relative: &Path, mode: u32) {
        std::fs::set_permissions(self.0.join(relative), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }

    /// Whether `relative` exists, without following a link.
    fn has(&self, relative: &str) -> bool {
        std::fs::symlink_metadata(self.path(relative)).is_ok()
    }

    /// The pending join's first retired folder.
    fn retired(&self) -> PathBuf {
        self.retired_n(1)
    }

    /// The pending join's retired folder `n`.
    fn retired_n(&self, n: u32) -> PathBuf {
        self.path(&format!(
            "Library/Application Support/infraternal-join/retired-{n}"
        ))
    }

    /// Whether the pending join holds the marker that a set aside disabled the label.
    fn marked(&self) -> bool {
        self.has(&format!(
            "Library/Application Support/infraternal-join/{DISABLED_MARK}"
        ))
    }
}

impl Drop for Root {
    /// Remove only this test's root, also after a failed assertion.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// launchd as the set aside sees it: each step is logged. It keeps a list of disabled labels,
/// which blocking and allowing change, and the job shows stopped as `stopped` answers, one
/// answer per question.
struct Launchd {
    /// The steps asked for, in order.
    log: RefCell<Vec<&'static str>>,
    /// The labels launchd has disabled.
    disabled: RefCell<Vec<String>>,
    /// The answers to "is the job stopped?", in order. Once they run out, the answer is yes.
    stopped: RefCell<Vec<bool>>,
}

impl Launchd {
    /// launchd with the label enabled and these answers to "stopped?".
    fn new(stopped: &[bool]) -> Self {
        Self {
            log: RefCell::new(Vec::new()),
            disabled: RefCell::new(Vec::new()),
            stopped: RefCell::new(stopped.iter().rev().copied().collect()),
        }
    }

    /// Run [`set_aside`] on `root` with these launchd answers.
    fn run(&self, root: &Root, with_files: bool) -> Result<Option<SetAside>, Refused> {
        let owner = nix::unistd::geteuid().as_raw();
        set_aside(
            &root.0,
            owner,
            PROGRAM,
            ours,
            with_files,
            &mut Job {
                label: LABEL,
                leave: &[HELPER],
                disabled: &mut || {
                    self.log.borrow_mut().push("disabled?");
                    Ok(self.disabled.borrow().clone())
                },
                block: &mut || {
                    self.log.borrow_mut().push("block");
                    self.disabled.borrow_mut().push(LABEL.to_owned());
                    Ok(())
                },
                stopped: &mut || {
                    self.log.borrow_mut().push("stopped?");
                    Ok(self.stopped.borrow_mut().pop().unwrap_or(true))
                },
                allow: &mut || {
                    self.log.borrow_mut().push("allow");
                    self.disabled.borrow_mut().retain(|label| label != LABEL);
                    Ok(())
                },
            },
        )
    }

    /// The steps asked for so far.
    fn log(&self) -> Vec<&'static str> {
        self.log.borrow().clone()
    }

    /// Forget the steps asked for so far, and answer "stopped?" with `stopped` from now on.
    fn again(&self, stopped: &[bool]) {
        self.log.borrow_mut().clear();
        *self.stopped.borrow_mut() = stopped.iter().rev().copied().collect();
    }

    /// Run `command`, the step `up` printed, as launchd would. Only `sudo launchctl enable
    /// system/<label>` is understood; anything else fails the test, so a printed step that
    /// isn't exactly that one is caught.
    fn run_printed(&self, command: &str) {
        let words: Vec<&str> = command.split(' ').collect();
        let ["sudo", "launchctl", "enable", target] = words.as_slice() else {
            panic!("not a launchctl enable step: {command}");
        };
        let label = target.strip_prefix("system/").expect("a system label");
        self.disabled
            .borrow_mut()
            .retain(|disabled| disabled != label);
    }
}

/// The step `text` prints after "run ", up to the next comma.
fn printed_step(text: &str) -> &str {
    let (_, step) = text.split_once("run ").expect("a printed step");
    step.split_once(',').map_or(step, |(step, _)| step)
}

/// With every proof met, `--set-aside-foreign` moves the property list, then the command link,
/// then the whole install folder into `retired-1`, root-only. launchd is asked in the order
/// the module docs give: blocked, shown stopped, and shown stopped again after the property
/// list moved. The label stays disabled.
#[test]
fn a_whole_install_goes_aside_after_launchd_shows_it_stopped_twice() {
    let root = Root::installed();
    let launchd = Launchd::new(&[]);
    let done = launchd
        .run(&root, true)
        .unwrap()
        .expect("something was set aside");
    assert_eq!(done.retired, root.retired());
    assert_eq!(done.kept, [root.retired()]);
    assert!(done.files);
    assert!(
        root.marked(),
        "the label this set aside disabled is marked as its own"
    );
    assert_eq!(
        launchd.log(),
        ["disabled?", "block", "stopped?", "stopped?"]
    );
    let retired = root.retired();
    assert_eq!(
        std::fs::read(retired.join("agent/state/key")).unwrap(),
        b"mesh key"
    );
    assert_eq!(
        std::fs::read(retired.join("agent/agent/key")).unwrap(),
        b"agent key"
    );
    assert_eq!(std::fs::read(retired.join("plist")).unwrap(), OUR_PLIST);
    assert_eq!(
        std::fs::read_link(retired.join("command")).unwrap(),
        Path::new(PROGRAM)
    );
    for gone in [
        "Library/Application Support/infraternal",
        "usr/local/bin/infraternal",
    ] {
        assert!(!root.has(gone), "{gone} is still there");
    }
    assert!(!root.has(&format!("Library/LaunchDaemons/{PLIST}")));
    let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
    assert_eq!(mode(&retired), 0o700);
    assert_eq!(mode(&retired.join("agent")), 0o700);
}

/// A plain start-over never moves install files: any of them refuses before launchd is asked
/// anything. With only the agent's data there, the install folder alone goes aside.
#[test]
fn a_start_over_moves_only_an_install_folder_without_install_files() {
    let root = Root::installed();
    let launchd = Launchd::new(&[]);
    assert!(matches!(launchd.run(&root, false), Err(Refused::Installed)));
    assert!(
        launchd.log().is_empty(),
        "launchd was asked before the files check"
    );
    assert!(root.has("Library/Application Support/infraternal/agent/key"));

    let root = Root::data_only();
    let launchd = Launchd::new(&[]);
    let done = launchd
        .run(&root, false)
        .unwrap()
        .expect("the folder was set aside");
    assert!(!done.files);
    assert!(root.retired().join("agent/agent/key").exists());
}

/// A job launchd shows loaded or running before anything moved is never moved: the label
/// this run disabled is enabled again, its marker removed, and nothing moves. A label an
/// earlier run disabled and marked is neither blocked nor enabled.
#[test]
fn a_running_job_refuses_and_leaves_launchd_as_it_was() {
    let root = Root::installed();
    let launchd = Launchd::new(&[false]);
    assert!(matches!(launchd.run(&root, true), Err(Refused::Running)));
    assert_eq!(launchd.log(), ["disabled?", "block", "stopped?", "allow"]);
    assert!(launchd.disabled.borrow().is_empty());
    assert!(!root.marked());
    assert!(root.has("Library/Application Support/infraternal/state/key"));
    assert!(root.has(&format!("Library/LaunchDaemons/{PLIST}")));
    assert!(!root.retired().exists());

    root.file(
        &format!("Library/Application Support/infraternal-join/{DISABLED_MARK}"),
        b"",
    );
    let launchd = Launchd::new(&[false]);
    launchd.disabled.borrow_mut().push(LABEL.to_owned());
    assert!(matches!(launchd.run(&root, true), Err(Refused::Running)));
    assert_eq!(launchd.log(), ["disabled?", "stopped?"]);
    assert_eq!(*launchd.disabled.borrow(), [LABEL]);
    assert!(root.marked());
}

/// A job that started while the property list moved stops the set aside there, going forward
/// only (Astra #901 r15 P1-2): the property list stays in `retired-1`, so the job won't load
/// at boot, the label stays disabled, and the install folder with its keys stays. Once the job
/// stopped, the same step moves the rest into `retired-2` and names both.
#[test]
fn a_job_started_during_the_move_keeps_the_property_list_aside_and_a_rerun_finishes() {
    let root = Root::installed();
    let launchd = Launchd::new(&[true, false]);
    match launchd.run(&root, true) {
        Err(Refused::Started(retired)) => assert_eq!(retired, root.retired()),
        other => panic!("not Started: {other:?}"),
    }
    assert_eq!(
        launchd.log(),
        ["disabled?", "block", "stopped?", "stopped?"]
    );
    assert_eq!(
        std::fs::read(root.retired().join("plist")).unwrap(),
        OUR_PLIST
    );
    assert!(!root.has(&format!("Library/LaunchDaemons/{PLIST}")));
    assert_eq!(*launchd.disabled.borrow(), [LABEL]);
    assert!(root.marked());
    assert!(root.has("usr/local/bin/infraternal"));
    assert!(root.has("Library/Application Support/infraternal/state/key"));

    launchd.again(&[]);
    let done = launchd
        .run(&root, true)
        .unwrap()
        .expect("the rest was set aside");
    assert_eq!(launchd.log(), ["disabled?", "stopped?", "stopped?"]);
    assert_eq!(done.retired, root.retired_n(2));
    assert_eq!(done.kept, [root.retired(), root.retired_n(2)]);
    assert!(root.retired_n(2).join("agent/state/key").exists());
    assert!(root.retired_n(2).join("command").exists());
    assert!(!root.has("Library/Application Support/infraternal"));
}

/// A run that stops between two moves, as a crash would, leaves what moved set aside, and the
/// next run goes on from what is on disk: the label it disabled is still disabled and marked,
/// so it is accepted, and the rest goes into a new `retired-<n>`.
#[test]
fn a_run_stopped_between_moves_is_finished_by_the_next() {
    let root = Root::installed();
    let launchd = Launchd::new(&[]);
    TEST_STOP_AFTER_PLIST.set(true);
    let stopped = launchd.run(&root, true);
    TEST_STOP_AFTER_PLIST.set(false);
    assert!(matches!(stopped, Err(Refused::Failed(_))), "{stopped:?}");
    assert!(root.retired().join("plist").exists());
    assert!(root.has("Library/Application Support/infraternal/state/key"));
    assert!(root.marked());

    launchd.again(&[]);
    let done = launchd.run(&root, true).unwrap().expect("finished");
    assert_eq!(done.kept, [root.retired(), root.retired_n(2)]);
    assert!(root.retired_n(2).join("agent/agent/key").exists());
    assert!(!root.has("usr/local/bin/infraternal"));
}

/// A label launchd has disabled that no set aside marked is someone else's: nothing moves and
/// launchd is not changed. The refusal names it with `launchctl enable` as the way on, and
/// that step, run exactly as printed, lets the same set aside go on.
#[test]
fn a_label_disabled_by_someone_else_refuses_until_the_printed_step_enables_it() {
    let root = Root::installed();
    let launchd = Launchd::new(&[]);
    launchd.disabled.borrow_mut().push(LABEL.to_owned());
    let refused = launchd.run(&root, true);
    let foreign = match refused {
        Err(Refused::UnknownJob(foreign)) => foreign,
        other => panic!("not refused: {other:?}"),
    };
    assert_eq!(foreign, Foreign::Disabled(LABEL.to_owned()));
    assert_eq!(launchd.log(), ["disabled?"]);
    assert!(!root.marked());
    assert!(root.has(&format!("Library/LaunchDaemons/{PLIST}")));

    let text = foreign_text(&foreign);
    assert!(text.contains(LABEL), "{text}");
    launchd.run_printed(printed_step(&text));
    launchd.again(&[]);
    launchd.run(&root, true).unwrap().expect("set aside");
    assert!(root.retired().join("agent/state/key").exists());
}

/// Another infraternal label launchd has disabled, an old one included, is refused and named.
/// The user-mode helper's label is `up`'s own and is left alone.
#[test]
fn another_disabled_infraternal_label_is_refused_and_named() {
    let root = Root::installed();
    let launchd = Launchd::new(&[]);
    launchd
        .disabled
        .borrow_mut()
        .extend([HELPER.to_owned(), "org.infraternal.mesh".to_owned()]);
    let refused = launchd.run(&root, true);
    let foreign = match refused {
        Err(Refused::UnknownJob(foreign)) => foreign,
        other => panic!("not refused: {other:?}"),
    };
    assert_eq!(
        foreign,
        Foreign::Disabled("org.infraternal.mesh".to_owned())
    );
    assert!(foreign_text(&foreign).contains("org.infraternal.mesh"));
    assert!(root.has("Library/Application Support/infraternal/state/key"));
}

/// A property list of the old `org.infraternal` labels stays where it is and is named (#580
/// moves those over), and nothing else moves. The user-mode helper's property list is left
/// alone and doesn't stop the set aside.
#[test]
fn an_old_labels_property_list_is_named_and_never_moved() {
    let root = Root::installed();
    root.file(
        "Library/LaunchDaemons/org.infraternal.mesh.plist",
        b"<plist>old</plist>",
    );
    let launchd = Launchd::new(&[]);
    let refused = launchd.run(&root, true);
    let foreign = match refused {
        Err(Refused::UnknownJob(foreign)) => foreign,
        other => panic!("not refused: {other:?}"),
    };
    let old = root.path("Library/LaunchDaemons/org.infraternal.mesh.plist");
    assert_eq!(foreign, Foreign::File(old.clone()));
    let text = foreign_text(&foreign);
    assert!(text.contains(&old.display().to_string()), "{text}");
    assert!(text.contains("system/org.infraternal.mesh"), "{text}");
    assert!(launchd.log().is_empty());
    assert!(root.has(&format!("Library/LaunchDaemons/{PLIST}")));

    std::fs::remove_file(&old).unwrap();
    root.file(
        &format!("Library/LaunchDaemons/{HELPER}.plist"),
        b"<plist>helper</plist>",
    );
    Launchd::new(&[])
        .run(&root, true)
        .unwrap()
        .expect("set aside");
    assert!(root.has(&format!("Library/LaunchDaemons/{HELPER}.plist")));
}

/// A property list that isn't this build's is never moved, and nothing else is either.
#[test]
fn a_property_list_up_did_not_write_is_never_moved() {
    let root = Root::installed();
    std::fs::write(
        root.path(&format!("Library/LaunchDaemons/{PLIST}")),
        b"<plist>someone else</plist>",
    )
    .unwrap();
    let launchd = Launchd::new(&[]);
    let refused = launchd.run(&root, true);
    let path = match refused {
        Err(Refused::UnknownJob(Foreign::File(path))) => path,
        other => panic!("not refused: {other:?}"),
    };
    assert_eq!(path, root.path(&format!("Library/LaunchDaemons/{PLIST}")));
    assert!(launchd.log().is_empty());
    assert!(root.has("Library/Application Support/infraternal/state/key"));
}

/// A command link to anything but the install's program is not ours and stays where it is;
/// the rest of the install still goes aside.
#[test]
fn a_command_link_elsewhere_stays() {
    let root = Root::installed();
    std::fs::remove_file(root.path("usr/local/bin/infraternal")).unwrap();
    std::os::unix::fs::symlink(
        "/opt/other/infraternal",
        root.path("usr/local/bin/infraternal"),
    )
    .unwrap();
    let launchd = Launchd::new(&[]);
    launchd.run(&root, true).unwrap().expect("set aside");
    assert_eq!(
        std::fs::read_link(root.path("usr/local/bin/infraternal")).unwrap(),
        Path::new("/opt/other/infraternal")
    );
    assert!(!root.retired().join("command").exists());
}

/// A folder on the way that others may change, or that is a link, is never trusted: nothing
/// moves and launchd is not asked.
#[test]
fn an_untrusted_folder_on_the_way_refuses_before_anything() {
    let root = Root::installed();
    root.mode(Path::new("Library/Application Support"), 0o777);
    let launchd = Launchd::new(&[]);
    assert!(matches!(launchd.run(&root, true), Err(Refused::Failed(_))));
    assert!(launchd.log().is_empty());
    assert!(root.has("Library/Application Support/infraternal/state/key"));

    let root = Root::installed();
    std::fs::rename(
        root.path("Library/LaunchDaemons"),
        root.path("Library/LaunchDaemons.real"),
    )
    .unwrap();
    std::os::unix::fs::symlink("LaunchDaemons.real", root.path("Library/LaunchDaemons")).unwrap();
    let launchd = Launchd::new(&[]);
    assert!(matches!(launchd.run(&root, true), Err(Refused::Failed(_))));
    assert!(launchd.log().is_empty());
    assert!(root.has("Library/Application Support/infraternal/state/key"));
}

/// `up` run from the installed command finds its own program again after the install folder
/// went aside (Astra #901 r14 P2-3): a handle opened through the command link before the move
/// names the program's place in `retired-1` after it, and it is the same file.
#[test]
fn the_installed_program_is_found_again_after_its_folder_went_aside() {
    let root = Root::installed();
    // `up` as the installed command opens it: the command link in the scratch root points at
    // the real Mac path, so the program is opened through its own folder here.
    let program = root.path("Library/Application Support/infraternal/bin/infraternal");
    let held = std::fs::File::open(&program).unwrap();
    assert_eq!(held_path(&held).unwrap(), program);
    Launchd::new(&[])
        .run(&root, true)
        .unwrap()
        .expect("set aside");
    let moved = root.retired().join("agent/bin/infraternal");
    assert_eq!(held_path(&held).unwrap(), moved);
    assert_eq!(std::fs::read(&moved).unwrap(), b"program");

    // A path that now names another file is never taken for the program.
    std::fs::remove_file(&moved).unwrap();
    std::fs::write(&moved, b"something else").unwrap();
    assert!(held_path(&held).is_err());
}

/// A command folder others may change (a package manager's `/usr/local/bin`) is never moved
/// from. With the command link in it, the set aside refuses before launchd is asked, naming
/// the link. Once the person removed it, the same step sets the rest aside.
#[test]
fn a_command_folder_others_may_change_refuses_only_while_the_link_is_there() {
    let root = Root::installed();
    root.mode(Path::new("usr/local/bin"), 0o777);
    let launchd = Launchd::new(&[]);
    match launchd.run(&root, true) {
        Err(Refused::Failed(error)) => {
            assert!(
                error.to_string().contains("usr/local/bin/infraternal"),
                "{error}"
            );
        }
        other => panic!("not refused: {other:?}"),
    }
    assert!(launchd.log().is_empty());
    assert!(root.has("Library/Application Support/infraternal/state/key"));

    std::fs::remove_file(root.path("usr/local/bin/infraternal")).unwrap();
    let launchd = Launchd::new(&[]);
    launchd.run(&root, true).unwrap().expect("set aside");
    assert!(root.retired().join("agent/state/key").exists());
    assert!(!root.retired().join("command").exists());
}
