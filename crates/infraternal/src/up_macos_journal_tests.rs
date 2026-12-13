//! Tests for the Mac install journal: its format, a crash at every append, and the removal's
//! refusals (#876, #801 L1). They need no root: the journal's owner is the test account.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

use super::*;

/// A private scratch folder for one test, under `INFRATERNAL_TEST_STATE_ROOT` (or
/// `~/.cache/infraternal-journal-tests`), removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    /// Make a fresh scratch folder with a pending join folder in it.
    fn new() -> Self {
        let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map_or_else(
            || {
                nix::unistd::User::from_uid(nix::unistd::geteuid())
                    .unwrap()
                    .expect("the test account has a home folder")
                    .dir
                    .join(".cache/infraternal-journal-tests")
            },
            PathBuf::from,
        );
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = nix::unistd::mkdtemp(&root.join("j-XXXXXX")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path.join("join"))
            .unwrap();
        Self(path)
    }

    /// The pending join folder.
    fn join(&self) -> PathBuf {
        self.0.join("join")
    }
}

impl Drop for Scratch {
    /// Remove this test's folder, on success and on unwinding.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The test account, which owns everything the tests make.
fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// The checks of a test removal: the given plist bytes and key file name.
fn checks(keys_may_go: bool) -> Checks<'static> {
    Checks {
        owner: me(),
        plist: &test_plist,
        holds_key: &test_holds_key,
        keys_may_go,
    }
}

/// The plist a test install writes.
fn test_plist(bytes: &[u8]) -> bool {
    bytes == b"the plist"
}

/// A test state folder holds a key when it has a file named `key`.
#[expect(
    clippy::unnecessary_wraps,
    reason = "it stands in for the production check, which can fail"
)]
fn test_holds_key(folder: &Path) -> io::Result<bool> {
    Ok(folder.join("key").exists())
}

/// The offer digest the tests use.
const OFFER: [u8; 32] = [7; 32];

/// A small install, journaled the way `up_macos::Install` journals: base folder, agent tree,
/// state, a published file, a link, a receipt and a plist. Returns the writer and the paths.
fn small_install(scratch: &Scratch) -> (Writer, Vec<PathBuf>) {
    let base = scratch.0.join("base");
    let mut writer = Writer::begin(&scratch.join(), OFFER, &[base.as_path()]).unwrap();
    let mut made = Vec::new();
    for (kind, path) in [
        (Kind::Dir, base.clone()),
        (Kind::Tree, base.join("agent")),
        (Kind::State, base.join("state")),
    ] {
        writer.intent(kind, None, &path).unwrap();
        fs::create_dir(&path).unwrap();
        writer
            .created(kind, &fs::symlink_metadata(&path).unwrap(), &path)
            .unwrap();
        made.push(path);
    }
    let staging = base.join(".staged");
    writer.intent(Kind::Staging, None, &staging).unwrap();
    fs::write(&staging, b"binary").unwrap();
    let binary = base.join("binary");
    writer
        .created(
            Kind::File,
            &fs::symlink_metadata(&staging).unwrap(),
            &binary,
        )
        .unwrap();
    fs::hard_link(&staging, &binary).unwrap();
    fs::remove_file(&staging).unwrap();
    made.push(binary);
    let link = base.join("link");
    writer
        .intent(Kind::Link, Some(b"binary".as_slice()), &link)
        .unwrap();
    std::os::unix::fs::symlink("binary", &link).unwrap();
    made.push(link);
    let receipt = base.join("receipt");
    writer
        .intent(
            Kind::Receipt,
            Some(openssl::sha::sha256(b"host 1\n").as_slice()),
            &receipt,
        )
        .unwrap();
    fs::write(&receipt, b"host 1\n").unwrap();
    made.push(receipt);
    let plist = base.join("plist");
    writer.intent(Kind::Plist, None, &plist).unwrap();
    fs::write(&plist, b"the plist").unwrap();
    made.push(plist);
    (writer, made)
}

/// Whether anything is at `path`.
fn there(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// A journal reads back what was written; an unfinished install's leftovers all go, and the
/// journal itself is the caller's to remove.
#[test]
fn an_unfinished_install_is_removed_exactly() {
    let scratch = Scratch::new();
    let (writer, made) = small_install(&scratch);
    let journal = read(&scratch.join(), me()).unwrap().unwrap();
    assert_eq!(journal.offer(), OFFER);
    assert!(!journal.committed());
    assert_eq!(journal.claims(), &[scratch.0.join("base")]);
    remove_half_install(&journal, &checks(false)).unwrap();
    for path in &made {
        assert!(!there(path), "{} was left", path.display());
    }
    assert!(there(&scratch.join().join(JOURNAL)));
    writer.remove().unwrap();
    assert!(read(&scratch.join(), me()).unwrap().is_none());
}

/// A committed journal is the device's install: it is never removed.
#[test]
fn a_committed_install_is_never_removed() {
    let scratch = Scratch::new();
    let (mut writer, made) = small_install(&scratch);
    writer.committed().unwrap();
    let journal = read(&scratch.join(), me()).unwrap().unwrap();
    assert!(journal.committed());
    assert!(remove_half_install(&journal, &checks(false)).is_err());
    assert!(made.iter().all(|path| there(path)));
}

/// A crash can cut off the last append: that line is ignored. Every prefix of a journal is
/// either a readable journal or (before the header's rename) no journal at all.
#[test]
fn a_cut_off_last_line_is_ignored_and_any_other_damage_is_unreadable() {
    let scratch = Scratch::new();
    let (mut writer, _) = small_install(&scratch);
    writer.committed().unwrap();
    let path = scratch.join().join(JOURNAL);
    let whole = fs::read(&path).unwrap();
    let header = whole
        .iter()
        .scan(0, |lines, byte| {
            *lines += usize::from(*byte == b'\n');
            Some(*lines)
        })
        .position(|lines| lines == 3)
        .unwrap()
        + 1;
    for cut in header..=whole.len() {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.write_all(&whole[..cut]).unwrap();
        let journal = read(&scratch.join(), me())
            .unwrap_or_else(|error| panic!("cut at {cut}: {error}"))
            .unwrap();
        assert_eq!(journal.committed(), cut == whole.len(), "cut at {cut}");
    }
    for damaged in [
        b"infraternal-mac-install 2\n".as_slice(),
        b"infraternal-mac-install 1\noffer 07\n",
        b"infraternal-mac-install 1\noffer 0707070707070707070707070707070707070707070707070707070707070707\nintent spoon - /x\n",
        b"infraternal-mac-install 1\noffer 0707070707070707070707070707070707070707070707070707070707070707\ncommitted\nintent dir - /x\n",
        b"infraternal-mac-install 1\noffer 0707070707070707070707070707070707070707070707070707070707070707\nintent dir - relative\n",
    ] {
        fs::write(&path, damaged).unwrap();
        let error = read(&scratch.join(), me()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains(&path.display().to_string()));
    }
}

/// A journal that is a link, shared, or not the owner's is unreadable.
#[test]
fn a_journal_that_is_not_private_is_unreadable() {
    let scratch = Scratch::new();
    let (_writer, _) = small_install(&scratch);
    let path = scratch.join().join(JOURNAL);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read(&scratch.join(), me()).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read(&scratch.join(), me() + 1).is_err());
    fs::rename(&path, scratch.0.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(scratch.0.join("elsewhere"), &path).unwrap();
    assert!(read(&scratch.join(), me()).is_err());
}

/// The journal never starts over an existing path or journal, and an intent never claims a
/// path that is already there.
#[test]
fn claims_and_intents_prove_their_paths_absent() {
    let scratch = Scratch::new();
    let taken = scratch.0.join("taken");
    fs::write(&taken, b"theirs").unwrap();
    assert_eq!(
        Writer::begin(&scratch.join(), OFFER, &[taken.as_path()])
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(!there(&scratch.join().join(JOURNAL)));
    let mut writer = Writer::begin(&scratch.join(), OFFER, &[]).unwrap();
    assert!(writer.intent(Kind::File, None, &taken).is_err());
    assert!(Writer::begin(&scratch.join(), OFFER, &[]).is_err());
    assert_eq!(fs::read(&taken).unwrap(), b"theirs");
}

/// Cut off after a create, before its record: an intent-only folder that is still empty goes;
/// one that holds anything is kept and named, and then nothing else is removed either.
#[test]
fn an_intent_only_path_must_prove_its_content() {
    let scratch = Scratch::new();
    let mut writer = Writer::begin(&scratch.join(), OFFER, &[]).unwrap();
    let base = scratch.0.join("base");
    writer.intent(Kind::Dir, None, &base).unwrap();
    fs::create_dir(&base).unwrap();
    let journal = read(&scratch.join(), me()).unwrap().unwrap();
    remove_half_install(&journal, &checks(false)).unwrap();
    assert!(!there(&base));

    // Each intent-only path below holds something its intent does not prove.
    remove(&scratch.join()).unwrap();
    let mut writer = Writer::begin(&scratch.join(), OFFER, &[]).unwrap();
    let other = scratch.0.join("other");
    writer.intent(Kind::Dir, None, &other).unwrap();
    fs::create_dir(&other).unwrap();
    fs::write(other.join("foreign"), b"x").unwrap();
    let receipt = scratch.0.join("receipt");
    writer
        .intent(
            Kind::Receipt,
            Some(openssl::sha::sha256(b"host 1\n").as_slice()),
            &receipt,
        )
        .unwrap();
    fs::write(&receipt, b"host 0\n").unwrap();
    let plist = scratch.0.join("plist");
    writer.intent(Kind::Plist, None, &plist).unwrap();
    fs::write(&plist, b"another plist").unwrap();
    let link = scratch.0.join("link");
    writer
        .intent(Kind::Link, Some(b"binary".as_slice()), &link)
        .unwrap();
    std::os::unix::fs::symlink("/elsewhere", &link).unwrap();
    let journal = read(&scratch.join(), me()).unwrap().unwrap();
    let error = remove_half_install(&journal, &checks(false)).unwrap_err();
    let text = error.to_string();
    for name in ["other", "receipt", "plist", "link"] {
        let path = scratch.0.join(name);
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(there(&path), "{name} was removed");
    }
    assert!(text.contains("looked at"), "{text}");
    assert!(!text.to_lowercase().contains("delete"), "{text}");
}

/// A path swapped for another object (a link in place of the recorded folder, a replaced file)
/// is kept and named, and the target of a swapped-in link is never touched.
#[test]
fn a_swapped_path_is_kept_and_its_target_untouched() {
    let scratch = Scratch::new();
    let (_writer, made) = small_install(&scratch);
    let binary = &made[3];
    let outside = scratch.0.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("precious"), b"keep").unwrap();
    fs::remove_file(binary).unwrap();
    std::os::unix::fs::symlink(&outside, binary).unwrap();
    let journal = read(&scratch.join(), me()).unwrap().unwrap();
    let error = remove_half_install(&journal, &checks(false)).unwrap_err();
    assert!(error.to_string().contains(&binary.display().to_string()));
    assert_eq!(fs::read(outside.join("precious")).unwrap(), b"keep");
    assert!(made.iter().all(|path| there(path)), "something was removed");

    // A folder above a recorded path swapped for a link: nothing under it is reached.
    fs::remove_file(binary).unwrap();
    fs::write(binary, b"binary").unwrap();
    let agent = &made[1];
    fs::rename(agent, scratch.0.join("agent-real")).unwrap();
    std::os::unix::fs::symlink(scratch.0.join("agent-real"), agent).unwrap();
    assert!(remove_half_install(&journal, &checks(false)).is_err());
    assert!(there(&scratch.0.join("agent-real")));
}

/// A path that was there before the install has no record, so it is never removed, even when
/// it sits inside a recorded folder: that folder is then not empty and is kept.
#[test]
fn a_path_that_was_there_before_is_kept() {
    let scratch = Scratch::new();
    let (_writer, made) = small_install(&scratch);
    let base = &made[0];
    let theirs = base.join("theirs");
    fs::write(&theirs, b"theirs").unwrap();
    let journal = read(&scratch.join(), me()).unwrap().unwrap();
    let error = remove_half_install(&journal, &checks(false)).unwrap_err();
    assert!(error.to_string().contains(&base.display().to_string()));
    assert_eq!(fs::read(&theirs).unwrap(), b"theirs");
}

/// A path with the wrong owner is kept, and so is everything else.
#[test]
fn a_wrong_owner_is_kept() {
    let scratch = Scratch::new();
    let (_writer, made) = small_install(&scratch);
    let journal = read(&scratch.join(), me()).unwrap().unwrap();
    let mut foreign = checks(false);
    foreign.owner = me() + 1;
    assert!(remove_half_install(&journal, &foreign).is_err());
    assert!(made.iter().all(|path| there(path)));
}

/// A state folder still holding a mesh key, or an agent tree still holding the identity, is
/// kept unless the device starts over.
#[test]
fn keys_and_the_identity_stay_unless_starting_over() {
    let scratch = Scratch::new();
    let (_writer, made) = small_install(&scratch);
    fs::write(made[2].join("key"), b"k").unwrap();
    let journal = read(&scratch.join(), me()).unwrap().unwrap();
    assert!(remove_half_install(&journal, &checks(false)).is_err());
    assert!(there(&made[2].join("key")));
    fs::remove_file(made[2].join("key")).unwrap();
    fs::create_dir(made[1].join(IDENTITY_FOLDER)).unwrap();
    assert!(remove_half_install(&journal, &checks(false)).is_err());
    assert!(there(&made[1].join(IDENTITY_FOLDER)));
    fs::write(made[2].join("key"), b"k").unwrap();
    remove_half_install(&journal, &checks(true)).unwrap();
    assert!(made.iter().all(|path| !there(path)));
}

/// A staging file or bundle a crash left goes with the install; the journal's own staged
/// header is replaced by the next begin.
#[test]
fn staging_leftovers_go() {
    let scratch = Scratch::new();
    let (mut writer, made) = small_install(&scratch);
    let bundle = made[0].join(".capture-staged.app");
    writer.intent(Kind::Staging, None, &bundle).unwrap();
    fs::create_dir_all(bundle.join("Contents")).unwrap();
    let journal = read(&scratch.join(), me()).unwrap().unwrap();
    remove_half_install(&journal, &checks(false)).unwrap();
    assert!(!there(&bundle) && !there(&made[0]));
    remove(&scratch.join()).unwrap();
    fs::write(scratch.join().join(STAGED), b"torn").unwrap();
    Writer::begin(&scratch.join(), OFFER, &[]).unwrap();
    assert!(!there(&scratch.join().join(STAGED)));
}

/// Hex round-trips and refuses odd lengths and uppercase.
#[test]
fn hex_is_exact() {
    assert_eq!(
        from_hex(&to_hex(&[0, 1, 0xab, 0xff])).unwrap(),
        [0, 1, 0xab, 0xff]
    );
    assert!(from_hex("abc").is_none());
    assert!(from_hex("AB").is_none());
    assert!(from_hex("zz").is_none());
}

/// A FIFO in the journal's place or at a recorded path never hangs recovery (Astra r12 P2-4
/// on the Mac): the journal is unreadable, and a recorded path whose content must be proven
/// is kept.
#[test]
fn a_fifo_never_hangs_the_journal_or_its_proofs() {
    let scratch = Scratch::new();
    let path = scratch.join().join(JOURNAL);
    nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    assert_eq!(
        read(&scratch.join(), me()).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    fs::remove_file(&path).unwrap();
    let fifo = scratch.0.join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    assert_eq!(read_small(&fifo), Err(()));
    assert!(there(&fifo));
}
