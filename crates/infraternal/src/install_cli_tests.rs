//! Init's system command on `PATH`, published into scratch layouts (#1062).
//!
//! Each test builds its own root folder standing in for `/`, with a fake running binary at
//! `opt/infraternal/infraternal`, the place the D532 run started `server init` from, and the
//! test account standing in for root. The production layout is the same under `/`; `up`'s
//! side of the rule is pinned in `up_install_server_tests.rs`.
#![allow(
    clippy::unwrap_used,
    reason = "unit tests unwrap fixture setup and assertions"
)]
use super::*;
use infraternal_plugin_release::cli_swap::{Point, sync_folder};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
};

/// The absolute copy every link names, whatever the scratch root.
const ACTIVE: &str = "/usr/local/lib/infraternal/infraternal";

/// One scratch machine: a root folder and the binary init runs from.
struct Machine {
    /// The scratch folder standing in for `/`, removed on drop.
    root: PathBuf,
    /// The running binary, `opt/infraternal/infraternal` under `root`.
    binary: PathBuf,
}

impl Machine {
    /// A fresh root (`0755`) with only the running binary in it, holding `bytes`.
    fn new(bytes: &[u8]) -> Self {
        let root = std::env::temp_dir().join(format!("icli-{}", uuid::Uuid::new_v4().simple()));
        let binary = root.join("opt/infraternal/infraternal");
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&binary, bytes).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        Self { root, binary }
    }

    /// The layout under this root, owned by the test account.
    fn layout(&self) -> Layout<'_> {
        Layout {
            root: &self.root,
            owner: owner(),
        }
    }

    /// The copy's folder under this root.
    fn lib(&self) -> PathBuf {
        self.root.join("usr/local/lib/infraternal")
    }

    /// The copy under this root.
    fn active(&self) -> PathBuf {
        self.lib().join("infraternal")
    }

    /// The kept previous copy under this root.
    fn previous(&self) -> PathBuf {
        self.lib().join("infraternal.previous")
    }

    /// The `PATH` link under this root.
    fn link(&self) -> PathBuf {
        self.root.join("usr/local/bin/infraternal")
    }

    /// Make the `PATH` link's folder and a link in it to `target`.
    fn link_to(&self, target: &str) {
        fs::create_dir_all(self.link().parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, self.link()).unwrap();
    }

    /// Replace the running binary's bytes, as a newer release unpacked over it would.
    fn rewrite_binary(&self, bytes: &[u8]) {
        fs::write(&self.binary, bytes).unwrap();
    }

    /// Publish the running binary with a link step that works.
    fn publish(&self) -> Result<PublishOutcome, InstallError> {
        publish(&self.binary, &self.layout(), &steps(&sync_folder))
    }

    /// The names in the link's folder, to see that no temporary link was left.
    fn bin_names(&self) -> BTreeSet<String> {
        fs::read_dir(self.link().parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// The names in the copy's folder, to see that no temporary file was left.
    fn lib_names(&self) -> BTreeSet<String> {
        fs::read_dir(self.lib())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

impl Drop for Machine {
    /// Remove the scratch root, making its folders writable again first.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The test account, standing in for root.
fn owner() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// A labeller that labels nothing, since scratch roots have no `SELinux` policy; it only
/// checks the staged file can still be read.
fn no_label(file: &File) -> io::Result<()> {
    file.metadata().map(drop)
}

/// Scratch copies count as labelled, since scratch roots have no `SELinux` policy; like
/// [`no_label`], it only checks the copy can still be read.
fn labelled(file: &File) -> io::Result<bool> {
    file.metadata().map(|_| true)
}

/// Scratch steps: no label, every copy already labelled, and `sync` after each step.
fn steps(sync: &dyn Fn(Held<'_>, Point) -> io::Result<()>) -> Steps<'_> {
    Steps {
        label: &no_label,
        labelled: &labelled,
        sync,
    }
}

/// A sync that fails in the link's folder, as one on a failing disk would, after the new
/// link was already renamed over the old one; every other sync is the real one.
fn failing_link_sync(folder: Held<'_>, at: Point) -> io::Result<()> {
    if at == Point::Link {
        return Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem));
    }
    sync_folder(folder, at)
}

/// The refusal text of `result`, which must be one.
fn refusal<T: std::fmt::Debug>(result: Result<T, InstallError>) -> String {
    match result {
        Err(InstallError::Hardened(text)) => text,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A refusal names what it found and says the install stopped, and never tells the person to
/// run the binary that just failed or to move a file it didn't make.
fn assert_plain_refusal(text: &str, machine: &Machine, names: &str) {
    assert!(text.contains(names), "{names:?} not in {text}");
    assert!(text.contains("server init stopped"), "{text}");
    assert!(
        !text.contains(machine.binary.to_str().unwrap()),
        "names the binary to run: {text}"
    );
    for command in [
        "Run ", "run ", "sudo", "mv ", "move ", "mkdir", "&&", "curl",
    ] {
        assert!(!text.contains(command), "{command:?} in {text}");
    }
}

/// A fresh machine gets a `0755` copy of the running binary in a `0755` folder, and the
/// `PATH` command is the exact absolute link to that copy, never to the binary init started
/// from.
#[test]
fn init_publishes_a_copy_and_links_the_path_command_to_it() {
    let machine = Machine::new(b"release one");
    let outcome = machine.publish().unwrap();

    assert_eq!(
        outcome,
        PublishOutcome::Updated {
            previous_saved: false
        }
    );
    assert_eq!(fs::read_link(machine.link()).unwrap(), Path::new(ACTIVE));
    let image = fs::symlink_metadata(machine.active()).unwrap();
    assert!(image.is_file(), "the copy is a regular file");
    assert_eq!(image.mode() & 0o7777, 0o755);
    assert_eq!(image.uid(), owner());
    assert_eq!(fs::read(machine.active()).unwrap(), b"release one");
    assert_eq!(fs::metadata(machine.lib()).unwrap().mode() & 0o7777, 0o755);
    assert!(!machine.previous().exists());
    assert_eq!(
        machine.lib_names(),
        BTreeSet::from(["infraternal".to_owned()])
    );
}

/// Running init again with the same binary keeps the copy and the link (same inodes) and
/// makes no `.previous`, so a rollback copy is never replaced by an identical one.
#[test]
fn an_identical_image_is_kept_and_no_previous_is_made() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    let image = fs::metadata(machine.active()).unwrap();
    let link = fs::symlink_metadata(machine.link()).unwrap();

    assert_eq!(machine.publish().unwrap(), PublishOutcome::Unchanged);

    let image_after = fs::metadata(machine.active()).unwrap();
    let link_after = fs::symlink_metadata(machine.link()).unwrap();
    assert_eq!(image_after.ino(), image.ino());
    assert_eq!(
        link_after.ino(),
        link.ino(),
        "the exact root link is left alone"
    );
    assert!(!machine.previous().exists());
}

/// A copy with the same bytes that already is `0755` and labelled is never written to: no
/// mode change and no label, so nothing about it would need undoing.
#[test]
fn a_conforming_identical_copy_is_never_relabelled() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    let image = fs::metadata(machine.active()).unwrap();
    let labels = std::cell::Cell::new(0);
    let label = |file: &File| {
        labels.set(labels.get() + 1);
        no_label(file)
    };
    let steps = Steps {
        label: &label,
        labelled: &labelled,
        sync: &sync_folder,
    };

    assert_eq!(
        publish(&machine.binary, &machine.layout(), &steps).unwrap(),
        PublishOutcome::Unchanged
    );
    assert_eq!(labels.get(), 0, "the copy was relabelled");
    let after = fs::metadata(machine.active()).unwrap();
    assert_eq!(after.ino(), image.ino());
    assert_eq!(
        after.ctime_nsec(),
        image.ctime_nsec(),
        "the copy's inode was changed"
    );
    assert_eq!(after.ctime(), image.ctime(), "the copy's inode was changed");
}

/// A copy with the same bytes but the wrong mode or label is fixed through a fresh copy, not
/// in place: it ends `0755` on a new inode, `.previous` stays as it was, and nothing
/// temporary is left.
#[test]
fn an_identical_copy_with_the_wrong_mode_is_replaced_not_changed() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    fs::set_permissions(machine.active(), fs::Permissions::from_mode(0o700)).unwrap();
    let old = File::open(machine.active()).unwrap();
    let image = old.metadata().unwrap();
    assert_eq!(image.mode() & 0o7777, 0o700);

    // The labelled stub reports true, so only the 0700 mode sends this identical copy
    // through the staged swap.
    assert_eq!(
        publish(&machine.binary, &machine.layout(), &steps(&sync_folder)).unwrap(),
        PublishOutcome::Unchanged
    );
    let after = fs::metadata(machine.active()).unwrap();
    assert_ne!(after.ino(), image.ino(), "the copy was changed in place");
    assert_eq!(after.mode() & 0o7777, 0o755);
    assert_eq!(fs::read(machine.active()).unwrap(), b"release two");
    let old_after = old.metadata().unwrap();
    assert_eq!(old_after.ino(), image.ino());
    assert_eq!(
        old_after.mode() & 0o7777,
        0o700,
        "the old copy's mode was changed"
    );
    assert_eq!(fs::read(machine.previous()).unwrap(), b"release one");
    assert_eq!(
        machine.lib_names(),
        BTreeSet::from(["infraternal".to_owned(), "infraternal.previous".to_owned()])
    );
}

/// A copy with the same bytes and the right mode but without the executable label is
/// replaced by a fresh labelled copy, never relabelled in place.
#[test]
fn an_identical_copy_without_the_label_is_replaced_not_relabelled() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    let image = fs::metadata(machine.active()).unwrap();
    let unlabelled = |_: &File| -> io::Result<bool> { Ok(false) };
    let steps = Steps {
        label: &no_label,
        labelled: &unlabelled,
        sync: &sync_folder,
    };

    assert_eq!(
        publish(&machine.binary, &machine.layout(), &steps).unwrap(),
        PublishOutcome::Unchanged
    );
    assert_ne!(
        fs::metadata(machine.active()).unwrap().ino(),
        image.ino(),
        "the copy was relabelled in place"
    );
    assert_eq!(
        machine.lib_names(),
        BTreeSet::from(["infraternal".to_owned()])
    );
}

/// When the link step fails after an identical copy with the wrong mode was replaced, the
/// very same old inode comes back, mode untouched, with its `.previous` and the old link.
#[test]
fn a_late_failure_leaves_an_identical_copy_exactly_as_it_was() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    fs::set_permissions(machine.active(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_file(machine.link()).unwrap();
    machine.link_to("/opt/infraternal/infraternal");
    let image = fs::metadata(machine.active()).unwrap();

    let text = refusal(publish(
        &machine.binary,
        &machine.layout(),
        &steps(&failing_link_sync),
    ));

    assert!(text.contains("left the command as it was"), "{text}");
    let after = fs::metadata(machine.active()).unwrap();
    assert_eq!(after.ino(), image.ino(), "the old copy is not back");
    assert_eq!(
        after.mode() & 0o7777,
        0o700,
        "the old copy's mode was changed"
    );
    assert_eq!(fs::read(machine.previous()).unwrap(), b"release one");
    assert_eq!(
        fs::read_link(machine.link()).unwrap(),
        Path::new("/opt/infraternal/infraternal")
    );
    assert_eq!(
        machine.lib_names(),
        BTreeSet::from(["infraternal".to_owned(), "infraternal.previous".to_owned()])
    );
}

/// Init from a different binary replaces the copy and keeps the one it replaced as
/// `infraternal.previous`, over any older one, and leaves no temporary file behind.
#[test]
fn a_different_image_is_replaced_and_kept_as_previous() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release three");

    let outcome = machine.publish().unwrap();

    assert_eq!(
        outcome,
        PublishOutcome::Updated {
            previous_saved: true
        }
    );
    assert_eq!(fs::read(machine.active()).unwrap(), b"release three");
    assert_eq!(fs::read(machine.previous()).unwrap(), b"release two");
    assert_eq!(fs::read_link(machine.link()).unwrap(), Path::new(ACTIVE));
    assert_eq!(
        machine.lib_names(),
        BTreeSet::from(["infraternal".to_owned(), "infraternal.previous".to_owned()])
    );
}

/// The link an earlier init made straight to the unpacked release is one of ours, so init
/// re-points it at the copy instead of leaving the link `up` calls foreign.
#[test]
fn an_old_link_to_the_unpacked_release_is_repointed_to_the_copy() {
    let machine = Machine::new(b"release one");
    machine.link_to("/opt/infraternal/infraternal");
    preflight(&machine.layout()).unwrap();

    machine.publish().unwrap();

    assert_eq!(fs::read_link(machine.link()).unwrap(), Path::new(ACTIVE));
}

/// A relative link to the copy works for a shell but isn't the link `up` keeps, so publishing
/// replaces it with the exact absolute one.
#[test]
fn a_relative_link_to_the_copy_is_replaced_with_the_absolute_one() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    fs::remove_file(machine.link()).unwrap();
    std::os::unix::fs::symlink("../lib/infraternal/infraternal", machine.link()).unwrap();
    let relative = fs::symlink_metadata(machine.link()).unwrap();

    assert_eq!(machine.publish().unwrap(), PublishOutcome::Unchanged);

    assert_eq!(fs::read_link(machine.link()).unwrap(), Path::new(ACTIVE));
    assert_ne!(
        fs::symlink_metadata(machine.link()).unwrap().ino(),
        relative.ino()
    );
}

/// Publishers take turns: while another one holds the lock on the copy's folder, publish
/// waits before it reads or changes anything, and goes on once the lock is released.
#[test]
fn a_publish_waits_for_the_one_holding_the_folder_lock() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    let folder = File::open(machine.lib()).unwrap();
    rustix::fs::flock(&folder, rustix::fs::FlockOperation::LockExclusive).unwrap();

    std::thread::scope(|scope| {
        let publisher = scope.spawn(|| machine.publish());
        // sleep: wait past the point where an unlocked publisher would already finish.
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(
            !publisher.is_finished(),
            "publish did not wait for the lock"
        );
        assert_eq!(fs::read(machine.active()).unwrap(), b"release one");
        drop(folder);
        publisher.join().unwrap().unwrap();
    });
    assert_eq!(fs::read(machine.active()).unwrap(), b"release two");
}

/// A failure right after the earlier `.previous` got its kept second name leaves no second
/// name behind: `.previous` and the copy are exactly as they were.
#[test]
fn a_failure_after_keeping_previous_leaves_no_second_name() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release three");
    let previous = fs::metadata(machine.previous()).unwrap();
    let failing_kept_sync = |folder: Held<'_>, at: Point| {
        if at == Point::Kept {
            return Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem));
        }
        sync_folder(folder, at)
    };

    let text = refusal(publish(
        &machine.binary,
        &machine.layout(),
        &steps(&failing_kept_sync),
    ));

    assert!(text.contains("left the command as it was"), "{text}");
    assert_eq!(fs::read(machine.active()).unwrap(), b"release two");
    let after = fs::metadata(machine.previous()).unwrap();
    assert_eq!(after.ino(), previous.ino());
    assert_eq!(after.nlink(), 1, "a second name of .previous is left");
    assert_eq!(
        machine.lib_names(),
        BTreeSet::from(["infraternal".to_owned(), "infraternal.previous".to_owned()])
    );
}

/// A failure at the Previous sync restores the old copy, the earlier `.previous` and the
/// link, with no temporary name left.
#[test]
fn a_previous_sync_failure_restores_the_previous_and_copy() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release three");
    let link = fs::symlink_metadata(machine.link()).unwrap();
    let image = fs::metadata(machine.active()).unwrap();
    let previous = fs::metadata(machine.previous()).unwrap();
    let names = machine.lib_names();
    let failing = |folder: Held<'_>, at: Point| {
        if at == Point::Previous {
            return Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem));
        }
        sync_folder(folder, at)
    };

    let text = refusal(publish(
        &machine.binary,
        &machine.layout(),
        &steps(&failing),
    ));

    assert!(text.contains("left the command as it was"), "{text}");
    assert_eq!(fs::read(machine.active()).unwrap(), b"release two");
    let active = fs::metadata(machine.active()).unwrap();
    assert_eq!(active.ino(), image.ino());
    assert_eq!(active.nlink(), 1);
    assert_eq!(fs::read(machine.previous()).unwrap(), b"release one");
    let old = fs::metadata(machine.previous()).unwrap();
    assert_eq!(old.ino(), previous.ino());
    assert_eq!(old.nlink(), 1, "the earlier .previous has a second name");
    assert_eq!(
        fs::symlink_metadata(machine.link()).unwrap().ino(),
        link.ino()
    );
    assert_eq!(machine.lib_names(), names);
}

/// A failure at the Previous sync of an identical nonconforming copy leaves the old inode,
/// its mode, the earlier `.previous`, the link and the folder names exactly as they were.
#[test]
fn a_previous_sync_failure_keeps_an_identical_copy_as_it_was() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    fs::set_permissions(machine.active(), fs::Permissions::from_mode(0o700)).unwrap();
    let link = fs::symlink_metadata(machine.link()).unwrap();
    let image = fs::metadata(machine.active()).unwrap();
    let previous = fs::metadata(machine.previous()).unwrap();
    let names = machine.lib_names();
    let failing = |folder: Held<'_>, at: Point| {
        if at == Point::Previous {
            return Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem));
        }
        sync_folder(folder, at)
    };

    let text = refusal(publish(
        &machine.binary,
        &machine.layout(),
        &steps(&failing),
    ));

    assert!(text.contains("left the command as it was"), "{text}");
    let active = fs::metadata(machine.active()).unwrap();
    assert_eq!(active.ino(), image.ino());
    assert_eq!(active.mode() & 0o7777, 0o700);
    assert_eq!(active.nlink(), 1);
    assert_eq!(fs::read(machine.active()).unwrap(), b"release two");
    let old = fs::metadata(machine.previous()).unwrap();
    assert_eq!(old.ino(), previous.ino());
    assert_eq!(old.nlink(), 1);
    assert_eq!(fs::read(machine.previous()).unwrap(), b"release one");
    assert_eq!(
        fs::symlink_metadata(machine.link()).unwrap().ino(),
        link.ino()
    );
    assert_eq!(machine.lib_names(), names);
}

/// A failure at the Active sync puts the old copy and `.previous` back, leaving the old
/// copy at infraternal with its earlier `.previous` and no temporary file.
#[test]
fn an_active_sync_failure_restores_the_previous_and_copy() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release three");
    let link = fs::symlink_metadata(machine.link()).unwrap();
    let image = fs::metadata(machine.active()).unwrap();
    let previous = fs::metadata(machine.previous()).unwrap();
    let names = machine.lib_names();
    let failing = |folder: Held<'_>, at: Point| {
        if at == Point::Active {
            return Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem));
        }
        sync_folder(folder, at)
    };

    let text = refusal(publish(
        &machine.binary,
        &machine.layout(),
        &steps(&failing),
    ));

    assert!(text.contains("left the command as it was"), "{text}");
    assert_eq!(fs::read(machine.active()).unwrap(), b"release two");
    let active = fs::metadata(machine.active()).unwrap();
    assert_eq!(active.ino(), image.ino());
    assert_eq!(active.nlink(), 1);
    assert_eq!(fs::read(machine.previous()).unwrap(), b"release one");
    let old = fs::metadata(machine.previous()).unwrap();
    assert_eq!(old.ino(), previous.ino());
    assert_eq!(old.nlink(), 1);
    assert_eq!(
        fs::symlink_metadata(machine.link()).unwrap().ino(),
        link.ino()
    );
    assert_eq!(machine.lib_names(), names);
}

/// A failure at the Active sync of an identical nonconforming copy (`Old::Aside`) renames the
/// stood-aside `0700` inode back over the new copy, leaving `.previous`, the link and the
/// folder names exactly as they were (#1079).
#[test]
fn an_active_sync_failure_keeps_an_identical_copy_as_it_was() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    fs::set_permissions(machine.active(), fs::Permissions::from_mode(0o700)).unwrap();
    let link = fs::symlink_metadata(machine.link()).unwrap();
    let image = fs::metadata(machine.active()).unwrap();
    let previous = fs::metadata(machine.previous()).unwrap();
    let names = machine.lib_names();
    let failing = |folder: Held<'_>, at: Point| {
        if at == Point::Active {
            return Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem));
        }
        sync_folder(folder, at)
    };

    let text = refusal(publish(
        &machine.binary,
        &machine.layout(),
        &steps(&failing),
    ));

    assert!(text.contains("left the command as it was"), "{text}");
    let active = fs::metadata(machine.active()).unwrap();
    assert_eq!(active.ino(), image.ino());
    assert_eq!(active.mode() & 0o7777, 0o700);
    assert_eq!(active.nlink(), 1);
    assert_eq!(fs::read(machine.active()).unwrap(), b"release two");
    let old = fs::metadata(machine.previous()).unwrap();
    assert_eq!(old.ino(), previous.ino());
    assert_eq!(old.nlink(), 1);
    assert_eq!(fs::read(machine.previous()).unwrap(), b"release one");
    assert_eq!(
        fs::symlink_metadata(machine.link()).unwrap().ino(),
        link.ino()
    );
    assert_eq!(machine.lib_names(), names);
}

/// A root link that only reads like the copy, with a trailing slash or a `.` component,
/// can't be run, so publish replaces it with the exact absolute link.
#[test]
fn a_link_that_only_reads_like_the_copy_is_replaced() {
    for target in [
        "/usr/local/lib/infraternal/infraternal/",
        "/usr/local/lib/infraternal/./infraternal",
    ] {
        let machine = Machine::new(b"release one");
        machine.publish().unwrap();
        fs::remove_file(machine.link()).unwrap();
        machine.link_to(target);

        machine.publish().unwrap();

        assert_eq!(
            fs::read_link(machine.link()).unwrap().as_os_str(),
            ACTIVE,
            "after a link to {target}"
        );
    }
}

/// A link another account owns is never left as it is, even when it names the exact copy:
/// replaced when it points at one of our releases, refused when it points anywhere else.
/// (Only root can make a link another account owns, so the owner is what differs here.)
#[test]
fn a_link_another_account_owns_is_replaced_if_ours_and_refused_if_foreign() {
    let machine = Machine::new(b"release one");
    machine.link_to(ACTIVE);
    let bin = {
        let root = pinned::open_root(&machine.root, owner()).unwrap();
        pinned::walk(&root, BIN, owner()).unwrap().unwrap()
    };
    assert_eq!(link_state(&bin, owner()).unwrap(), Link::Current);
    assert_eq!(
        link_state(&bin, owner().wrapping_add(1)).unwrap(),
        Link::Ours
    );

    fs::remove_file(machine.link()).unwrap();
    std::os::unix::fs::symlink("/usr/bin/other", machine.link()).unwrap();
    for account in [owner(), owner().wrapping_add(1)] {
        assert!(
            matches!(link_state(&bin, account), Err(Conflict::Link(_))),
            "{account}"
        );
    }
}

/// A `PATH` command that isn't ours (a file, or a link to another program) refuses both the
/// preflight and the publish: it is left exactly as it was, nothing is made, and the sentence
/// names it and says the install stopped.
#[test]
fn a_foreign_path_command_is_refused_before_anything_changes() {
    for foreign_link in [false, true] {
        let machine = Machine::new(b"release one");
        if foreign_link {
            machine.link_to("/usr/bin/other");
        } else {
            fs::create_dir_all(machine.link().parent().unwrap()).unwrap();
            fs::write(machine.link(), b"someone else's program").unwrap();
        }
        let before = fs::symlink_metadata(machine.link()).unwrap();

        let checked = refusal(preflight(&machine.layout()));
        let published = refusal(machine.publish());

        let after = fs::symlink_metadata(machine.link()).unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert!(
            !machine.lib().exists(),
            "nothing is made when it is refused"
        );
        for text in [&checked, &published] {
            assert_plain_refusal(text, &machine, "/usr/local/bin/infraternal");
        }
        assert!(
            checked.ends_with("stopped before changing anything."),
            "{checked}"
        );
        if foreign_link {
            assert!(checked.contains("/usr/bin/other"), "{checked}");
        }
    }
}

/// A copy already there that group or others can change, or that is a link, is refused
/// rather than hashed and fixed in place: a writer that opened it earlier keeps writing.
#[test]
fn a_copy_others_can_change_is_refused_not_fixed() {
    for linked in [false, true] {
        let machine = Machine::new(b"release one");
        machine.publish().unwrap();
        if linked {
            fs::remove_file(machine.active()).unwrap();
            std::os::unix::fs::symlink(&machine.binary, machine.active()).unwrap();
        } else {
            fs::set_permissions(machine.active(), fs::Permissions::from_mode(0o775)).unwrap();
        }

        let checked = refusal(preflight(&machine.layout()));
        let published = refusal(machine.publish());

        for text in [&checked, &published] {
            assert_plain_refusal(text, &machine, ACTIVE);
        }
        let image = fs::symlink_metadata(machine.active()).unwrap();
        if linked {
            assert!(image.file_type().is_symlink());
        } else {
            assert_eq!(
                image.mode() & 0o7777,
                0o775,
                "the mode is never fixed in place"
            );
            assert_eq!(fs::read(machine.active()).unwrap(), b"release one");
        }
    }
}

/// A folder on either tree that group or others can write, or a link where a folder should
/// be, refuses the preflight and the publish with the folder named, before anything is made.
#[test]
fn a_folder_others_can_change_is_refused_before_anything_changes() {
    // One case: the folder to break, and how to break it.
    type Case = (&'static str, fn(&Path));
    let cases: [Case; 4] = [
        ("usr/local", |path| {
            fs::set_permissions(path, fs::Permissions::from_mode(0o775)).unwrap();
        }),
        ("usr/local/lib", |path| {
            fs::set_permissions(path, fs::Permissions::from_mode(0o777)).unwrap();
        }),
        ("usr/local/bin", |path| {
            fs::set_permissions(path, fs::Permissions::from_mode(0o757)).unwrap();
        }),
        ("usr/local/lib", |path| {
            fs::remove_dir(path).unwrap();
            std::os::unix::fs::symlink("/tmp", path).unwrap();
        }),
    ];
    for (folder, spoil) in cases {
        let machine = Machine::new(b"release one");
        for made in ["usr/local/lib", "usr/local/bin"] {
            fs::create_dir_all(machine.root.join(made)).unwrap();
            for step in ["usr", "usr/local", made] {
                fs::set_permissions(machine.root.join(step), fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
        }
        let path = machine.root.join(folder);
        spoil(&path);

        let checked = refusal(preflight(&machine.layout()));
        let published = refusal(machine.publish());

        for text in [&checked, &published] {
            assert_plain_refusal(text, &machine, path.to_str().unwrap());
        }
        assert!(!machine.lib().exists(), "{folder}: nothing is made");
        assert!(!machine.link().exists(), "{folder}: no link is made");
    }
}

/// A failure after the new link was renamed over the old one (its folder's sync) puts
/// everything back: the earlier copy and `.previous` (the same files), the old link, and no
/// temporary file or link. The publish fails, saying the command was left as it was.
#[test]
fn a_late_link_failure_puts_back_the_copy_previous_and_link() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    fs::remove_file(machine.link()).unwrap();
    std::os::unix::fs::symlink("/opt/infraternal/infraternal", machine.link()).unwrap();
    let image = fs::metadata(machine.active()).unwrap();
    let previous = fs::metadata(machine.previous()).unwrap();
    let names = machine.lib_names();
    machine.rewrite_binary(b"release three");

    let text = refusal(publish(
        &machine.binary,
        &machine.layout(),
        &steps(&failing_link_sync),
    ));

    assert!(text.contains("left the command as it was"), "{text}");
    assert_eq!(fs::read(machine.active()).unwrap(), b"release two");
    assert_eq!(fs::metadata(machine.active()).unwrap().ino(), image.ino());
    assert_eq!(fs::read(machine.previous()).unwrap(), b"release one");
    assert_eq!(
        fs::metadata(machine.previous()).unwrap().ino(),
        previous.ino()
    );
    assert_eq!(
        fs::read_link(machine.link()).unwrap(),
        Path::new("/opt/infraternal/infraternal")
    );
    assert_eq!(machine.lib_names(), names);
    assert_eq!(
        machine.bin_names(),
        BTreeSet::from(["infraternal".to_owned()])
    );
}

/// The same late failure on a fresh machine leaves no copy, no `.previous` and no link,
/// not even a dangling one.
#[test]
fn a_late_link_failure_on_a_fresh_machine_leaves_no_copy() {
    let machine = Machine::new(b"release one");
    refusal(publish(
        &machine.binary,
        &machine.layout(),
        &steps(&failing_link_sync),
    ));
    assert!(fs::symlink_metadata(machine.active()).is_err());
    assert!(!machine.previous().exists());
    assert_eq!(machine.lib_names(), BTreeSet::new());
    assert!(fs::symlink_metadata(machine.link()).is_err());
    assert_eq!(machine.bin_names(), BTreeSet::new());
}

/// When putting the old copy back fails too, the publish says so and names what is left,
/// and the old copy keeps its only name, `infraternal.previous`: the earlier `.previous` is
/// never renamed over it.
#[test]
fn a_failed_put_back_is_reported_and_keeps_the_old_copy() {
    let machine = Machine::new(b"release one");
    machine.publish().unwrap();
    machine.rewrite_binary(b"release two");
    machine.publish().unwrap();
    fs::remove_file(machine.link()).unwrap();
    std::os::unix::fs::symlink("/opt/infraternal/infraternal", machine.link()).unwrap();
    machine.rewrite_binary(b"release three");
    let active = machine.active();
    // After the link's rename, something puts a folder full of files where the copy was, so
    // the old copy can't be renamed back.
    let blocked = |folder: Held<'_>, at: Point| {
        if at == Point::Link {
            fs::remove_file(&active).unwrap();
            fs::create_dir(&active).unwrap();
            fs::write(active.join("file"), b"").unwrap();
        }
        failing_link_sync(folder, at)
    };

    let text = refusal(publish(
        &machine.binary,
        &machine.layout(),
        &steps(&blocked),
    ));

    assert!(
        text.contains("putting back what was there failed too"),
        "{text}"
    );
    assert!(!text.contains("left the command as it was"), "{text}");
    assert_eq!(fs::read(machine.previous()).unwrap(), b"release two");
    let kept = machine
        .lib_names()
        .into_iter()
        .find(|name| name.starts_with(".infraternal.kept-"))
        .unwrap();
    assert_eq!(fs::read(machine.lib().join(&kept)).unwrap(), b"release one");
    assert!(text.contains(&kept), "{text}");
}

/// The dry-run line names the copy and the link, and that a conflict stops the real run.
#[test]
fn the_dry_run_names_the_copy_and_its_link() {
    let line = plan(Path::new("/opt/infraternal/infraternal"));
    assert_eq!(
        line,
        "Would link /usr/local/bin/infraternal to /usr/local/lib/infraternal/infraternal, a copy \
         of /opt/infraternal/infraternal, stopping before any change if a folder on the way or \
         the copy is not root's alone, or the link there is not one of ours\n"
    );
}

/// Both system firewall steps publish the command first: saving the policy and, with
/// `--host-firewall-off`, clearing the server role; a user install publishes nothing.
#[test]
fn both_system_firewall_steps_publish_the_command_first() {
    let install = super::super::FirewallPlan::Install(super::super::FirewallInstall {
        unit: String::new(),
        policy: infraternal_plugin_mesh::host_firewall::Policy::default(),
        policy_json: String::new(),
    });
    assert!(super::super::command_first(&install));
    assert!(super::super::command_first(
        &super::super::FirewallPlan::ClearServerRole
    ));
    assert!(!super::super::command_first(
        &super::super::FirewallPlan::Untouched
    ));
}

/// Scratch firewall targets beside a [`Machine`], and a firewall publish run after the
/// command's publish ([`publish_before`]) that records what it saw.
struct FirewallRun {
    /// Whether the command's copy was in place at each policy write and `systemctl` call.
    copy_seen: Vec<bool>,
    /// Every `systemctl` call, joined with spaces.
    calls: Vec<String>,
    /// What the publish returned.
    result: Result<(), InstallError>,
}

/// Publish the copy (with `sync` after each step) and then a firewall into `machine`'s
/// scratch root.
fn publish_with_firewall(
    machine: &Machine,
    sync: &dyn Fn(Held<'_>, Point) -> io::Result<()>,
) -> FirewallRun {
    let policy_path = machine.root.join("host-firewall-server.json");
    let unit_path = machine.root.join("infraternal-firewall.service");
    let firewall = super::super::FirewallInstall {
        unit: "firewall unit\n".to_owned(),
        policy: infraternal_plugin_mesh::host_firewall::Policy::default(),
        policy_json: String::new(),
    };
    let targets = super::super::FirewallTargets {
        policy: &policy_path,
        unit: &unit_path,
    };
    let active = machine.active();
    let copy_seen = std::cell::RefCell::new(Vec::new());
    let mut calls = Vec::new();
    let result = publish_before(&machine.binary, &machine.layout(), &steps(sync), || {
        super::super::publish_firewall(
            &firewall,
            &targets,
            &|path, _policy| {
                copy_seen.borrow_mut().push(active.is_file());
                fs::write(path, b"policy").map_err(InstallError::Io)
            },
            &mut |arguments| {
                copy_seen.borrow_mut().push(active.is_file());
                calls.push(arguments.join(" "));
                Ok(arguments.first() != Some(&"is-enabled"))
            },
        )
    })
    .map(drop);
    FirewallRun {
        copy_seen: copy_seen.into_inner(),
        calls,
        result,
    }
}

/// The command's copy is in place before the policy is saved and before any `systemctl`
/// call, and the firewall is then published as before (#1062, #1063).
#[test]
fn the_copy_is_published_before_the_firewall_changes() {
    let machine = Machine::new(b"release one");
    let run = publish_with_firewall(&machine, &sync_folder);
    run.result.unwrap();
    assert_ne!(run.copy_seen, Vec::<bool>::new());
    assert!(
        run.copy_seen.iter().all(|seen| *seen),
        "{:?} {:?}",
        run.copy_seen,
        run.calls
    );
    assert_eq!(fs::read_link(machine.link()).unwrap(), Path::new(ACTIVE));
    assert_eq!(
        fs::read(machine.root.join("infraternal-firewall.service")).unwrap(),
        b"firewall unit\n"
    );
    assert!(
        run.calls
            .iter()
            .any(|call| call == "restart infraternal-firewall.service")
    );
}

/// A refused publish (a `PATH` command that isn't ours) or one that fails late (its link step)
/// stops the install before the firewall: no policy, no unit, no `systemctl` call.
#[test]
fn a_refused_or_failed_publish_writes_no_firewall_and_runs_no_systemctl() {
    for late in [false, true] {
        let machine = Machine::new(b"release one");
        let run = if late {
            publish_with_firewall(&machine, &failing_link_sync)
        } else {
            fs::create_dir_all(machine.link().parent().unwrap()).unwrap();
            fs::write(machine.link(), b"someone else's program").unwrap();
            publish_with_firewall(&machine, &sync_folder)
        };

        let text = refusal(run.result);
        assert!(run.calls.is_empty(), "{late}: {:?}", run.calls);
        assert!(run.copy_seen.is_empty(), "{late}: the policy writer ran");
        assert!(!machine.root.join("host-firewall-server.json").exists());
        assert!(!machine.root.join("infraternal-firewall.service").exists());
        assert!(fs::symlink_metadata(machine.active()).is_err(), "{late}");
        assert_plain_refusal(&text, &machine, "server init stopped");
    }
}

/// The preflight passes on a fresh machine and makes nothing.
#[test]
fn the_preflight_makes_nothing() {
    let machine = Machine::new(b"release one");
    preflight(&machine.layout()).unwrap();
    assert!(!machine.root.join("usr").exists());
}

/// The loader unit `server init` writes runs the system command's copy, the file `up` proves,
/// in the one shared rendering (#1063).
#[test]
fn the_loader_unit_runs_the_release_copy() {
    let unit = super::super::render_firewall_unit().unwrap();
    assert_eq!(
        Some(unit.clone()),
        crate::host_firewall_unit::server_unit(ACTIVE)
    );
    assert!(
        unit.contains(&format!("\nExecStart=\"{ACTIVE}\" __host-firewall-apply\n")),
        "{unit}"
    );
}

/// Publish twice with different bytes, so the copy, `infraternal.previous` and the link are
/// all there, the way a server that was updated once leaves them (#1064).
fn published_twice(machine: &Machine) {
    machine.publish().unwrap();
    machine.rewrite_binary(b"newer release");
    machine.publish().unwrap();
    assert!(machine.previous().is_file());
}

/// Plan and carry out the command's removal under `machine`'s root.
fn take_away(machine: &Machine) -> (Vec<String>, Vec<String>) {
    let mut removal = plan_removal(&machine.layout()).unwrap();
    let removed = remove(&machine.layout(), &mut removal).unwrap();
    (removed, removal.kept)
}

/// #1064: uninstall takes away the copy, `infraternal.previous`, the link to the copy and the
/// emptied folder, and the dry-run lines name each of them first.
#[test]
fn uninstall_removes_the_copy_its_previous_the_link_and_the_folder() {
    let machine = Machine::new(b"server image");
    published_twice(&machine);
    let planned = plan_removal(&machine.layout()).unwrap().planned();
    assert_eq!(planned.len(), 4, "{planned:?}");
    let (removed, kept) = take_away(&machine);
    assert!(kept.is_empty(), "{kept:?}");
    assert_eq!(removed.len(), 4, "{removed:?}");
    assert!(fs::symlink_metadata(machine.link()).is_err());
    assert!(!machine.lib().exists());
    assert!(
        machine.link().parent().unwrap().is_dir(),
        "/usr/local/bin stays"
    );
}

/// #1064: a copy a later server update published (a new inode with new bytes) still belongs
/// to the server install and goes with it.
#[test]
fn uninstall_removes_a_copy_an_update_replaced() {
    let machine = Machine::new(b"server image");
    machine.publish().unwrap();
    let staged = machine.lib().join("update-staging");
    fs::write(&staged, b"the update's release").unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).unwrap();
    fs::rename(&staged, machine.active()).unwrap();
    let (removed, kept) = take_away(&machine);
    assert!(kept.is_empty(), "{kept:?}");
    assert!(
        removed.iter().any(|line| line.ends_with("/infraternal")),
        "{removed:?}"
    );
    assert!(!machine.active().exists());
}

/// #1064: a link someone pointed at another program stays, and so does a file at the link's
/// place; each is named with the reason, and its bytes or target are untouched.
#[test]
fn uninstall_keeps_a_repointed_link_and_a_file_at_the_link() {
    let repointed = Machine::new(b"server image");
    repointed.publish().unwrap();
    fs::remove_file(repointed.link()).unwrap();
    std::os::unix::fs::symlink("/opt/other/infraternal", repointed.link()).unwrap();
    let (_, kept) = take_away(&repointed);
    assert_eq!(
        fs::read_link(repointed.link()).unwrap(),
        Path::new("/opt/other/infraternal")
    );
    assert!(
        kept.iter().any(|line| line.contains("is not a link to")),
        "{kept:?}"
    );
    assert!(!repointed.active().exists(), "the copy itself still goes");

    let file = Machine::new(b"server image");
    file.publish().unwrap();
    fs::remove_file(file.link()).unwrap();
    fs::write(file.link(), b"someone else's command").unwrap();
    let (_, kept) = take_away(&file);
    assert_eq!(fs::read(file.link()).unwrap(), b"someone else's command");
    assert!(kept.iter().any(|line| line.contains("stays")), "{kept:?}");
}

/// #1064: a copy that someone other than root could change isn't init's and stays, and the
/// folder holding it, or any other file, stays too.
#[test]
fn uninstall_keeps_a_copy_others_can_change_and_a_folder_with_other_files() {
    let machine = Machine::new(b"server image");
    machine.publish().unwrap();
    fs::set_permissions(machine.active(), fs::Permissions::from_mode(0o775)).unwrap();
    fs::write(machine.lib().join("notes"), b"mine").unwrap();
    let (removed, kept) = take_away(&machine);
    assert!(machine.active().is_file());
    assert!(machine.lib().join("notes").is_file());
    assert!(
        kept.iter()
            .any(|line| line.contains("other files are still in it")),
        "{kept:?}"
    );
    assert!(
        kept.iter()
            .any(|line| line.contains("not a file only root can change")),
        "{kept:?}"
    );
    assert_eq!(removed, ["the link /usr/local/bin/infraternal"]);
}

/// #1064: a folder on the way that another account could change refuses before anything is
/// removed.
#[test]
fn uninstall_refuses_an_untrusted_folder_before_any_change() {
    let machine = Machine::new(b"server image");
    machine.publish().unwrap();
    fs::set_permissions(machine.lib(), fs::Permissions::from_mode(0o775)).unwrap();
    let text = match plan_removal(&machine.layout()) {
        Err(InstallError::Hardened(text)) => text,
        other => panic!("expected the folder refusal, got {:?}", other.map(|_| ())),
    };
    assert!(text.contains("nothing was changed"), "{text}");
    assert!(machine.active().is_file());
    assert!(fs::symlink_metadata(machine.link()).is_ok());
}

/// #1064: a copy replaced after the check is a different inode, so it stays.
#[test]
fn uninstall_keeps_a_copy_replaced_after_the_check() {
    let machine = Machine::new(b"server image");
    machine.publish().unwrap();
    let mut removal = plan_removal(&machine.layout()).unwrap();
    let staged = machine.lib().join("late");
    fs::write(&staged, b"put there after the check").unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).unwrap();
    fs::rename(&staged, machine.active()).unwrap();
    remove(&machine.layout(), &mut removal).unwrap();
    assert_eq!(
        fs::read(machine.active()).unwrap(),
        b"put there after the check"
    );
    assert!(
        removal
            .kept
            .iter()
            .any(|line| line.contains("changed after it was checked")),
        "{:?}",
        removal.kept
    );
}

/// #1064 review P2-1: the link is checked again through the held folder just before it goes.
/// One already gone counts as gone (not as changed); one pointed elsewhere after the check
/// stays and is named.
#[test]
fn uninstall_checks_the_link_again_before_removing_it() {
    let gone = Machine::new(b"server image");
    gone.publish().unwrap();
    let mut removal = plan_removal(&gone.layout()).unwrap();
    fs::remove_file(gone.link()).unwrap();
    let removed = remove(&gone.layout(), &mut removal).unwrap();
    assert!(
        !removal
            .kept
            .iter()
            .any(|line| line.contains("/usr/local/bin/infraternal")),
        "{:?}",
        removal.kept
    );
    assert!(!removed.iter().any(|line| line.contains("the link")));
    assert!(!gone.active().exists());

    let repointed = Machine::new(b"server image");
    repointed.publish().unwrap();
    let mut removal = plan_removal(&repointed.layout()).unwrap();
    fs::remove_file(repointed.link()).unwrap();
    std::os::unix::fs::symlink("/opt/other/infraternal", repointed.link()).unwrap();
    remove(&repointed.layout(), &mut removal).unwrap();
    assert_eq!(
        fs::read_link(repointed.link()).unwrap(),
        Path::new("/opt/other/infraternal")
    );
    assert!(
        removal
            .kept
            .iter()
            .any(|line| line.contains("changed after it was checked")),
        "{:?}",
        removal.kept
    );
}
