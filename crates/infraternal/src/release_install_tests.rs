//! Tests for the root release helper (D436, #892), run as a normal user.
//!
//! The base is a scratch folder and both the "root" and the "server" uid are this
//! process's own, so every ownership and mode rule runs without root. Signatures come
//! from a throwaway composite key that only these tests trust. Kills are simulated with
//! the [`Step`] hook, which stops a run with no cleanup at all, exactly where a killed
//! process would stop.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use infraternal_plugin_release::installed::{read_installed, write_json};
use infraternal_sig::release::testing::Throwaway;
use infraternal_test_support::SocketTempDir;
use std::{
    cell::Cell,
    fmt::Write as _,
    os::unix::fs::{DirBuilderExt, symlink},
    rc::Rc,
};

/// The release installed when a fixture starts.
const OLD: &str = "edge-20261101T000000Z";
/// A newer edge release.
const NEW: &str = "edge-20261201T000000Z";
/// A release newer than [`NEW`].
const NEWER: &str = "edge-20261215T000000Z";
/// The bytes of every test image; the helper never runs them.
const IMAGE_BYTES: &[u8] = b"not a real image, only signed bytes\n";

/// One scratch base laid out like `/var/lib/infraternal` after seeding.
struct Fixture {
    /// Owns the scratch folder and removes it on drop.
    _scratch: SocketTempDir,
    /// The scratch folder itself (CLI paths live here, outside the base).
    scratch: PathBuf,
    /// Who owns what; both uids are this process's.
    layout: Layout,
    /// The key the fixture signs with and the helper trusts.
    signer: Throwaway,
    /// How many times the helper waited out its cooldown.
    cooled: Rc<Cell<u32>>,
    /// Stop the next run at this step, as if it were killed there.
    stop_at: Rc<Cell<Option<Step>>>,
    /// At this step, replace the request with a new file (a new inode).
    replace_request_at: Rc<Cell<Option<Step>>>,
    /// Make the app file server reload fail.
    reload_fails: Rc<Cell<bool>>,
}

/// This process's effective uid.
fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Make the folder `path` with exactly `mode`.
fn folder(path: &Path, mode: u32) {
    std::fs::DirBuilder::new().mode(mode).create(path).unwrap();
    std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// Write `bytes` to `path` with exactly `mode`.
fn file(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// A one-file ustar archive holding `index.html`, as a release's web build would.
fn web_archive() -> Vec<u8> {
    let contents = b"<!doctype html>\n";
    let mut header = [0u8; 512];
    header[..10].copy_from_slice(b"index.html");
    header[100..107].copy_from_slice(b"0000644");
    header[108..115].copy_from_slice(b"0000000");
    header[116..123].copy_from_slice(b"0000000");
    header[124..135].copy_from_slice(format!("{:011o}", contents.len()).as_bytes());
    header[136..147].copy_from_slice(b"00000000000");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[148..156].copy_from_slice(b"        ");
    let sum: u32 = header.iter().copied().map(u32::from).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut archive = header.to_vec();
    archive.extend_from_slice(contents);
    archive.resize(archive.len().next_multiple_of(512), 0);
    archive.extend_from_slice(&[0; 1024]);
    archive
}

/// One `SHA256SUMS` line for `name` holding `bytes`.
fn sums_line(sums: &mut String, name: &str, bytes: &[u8]) {
    for byte in openssl::sha::sha256(bytes) {
        write!(sums, "{byte:02x}").unwrap();
    }
    writeln!(sums, "  {name}").unwrap();
}

impl Fixture {
    /// A seeded base: `releases/<OLD>` is current, no trial, channel edge.
    fn new() -> Self {
        let scratch = SocketTempDir::new("x").unwrap();
        let path = scratch.path().to_owned();
        let base = path.join("base");
        folder(&base, 0o711);
        folder(&base.join(RELEASES_DIR), 0o755);
        folder(&base.join("server"), 0o700);
        folder(&base.join("server/updates"), 0o700);
        let old = base.join(RELEASES_DIR).join(OLD);
        folder(&old, 0o755);
        file(&old.join(IMAGE), IMAGE_BYTES, 0o755);
        symlink(OLD, base.join(RELEASES_DIR).join(CURRENT_LINK)).unwrap();
        let fixture = Self {
            _scratch: scratch,
            scratch: path,
            layout: Layout {
                base,
                root_uid: me(),
                server_uid: me(),
                cli: None,
            },
            signer: Throwaway::new(),
            cooled: Rc::new(Cell::new(0)),
            stop_at: Rc::new(Cell::new(None)),
            replace_request_at: Rc::new(Cell::new(None)),
            reload_fails: Rc::new(Cell::new(false)),
        };
        fixture.set_installed(&Installed {
            current: OLD.to_owned(),
            previous: None,
            trial: None,
            channel: "edge".to_owned(),
        });
        fixture
    }

    /// The root release folder.
    fn releases(&self) -> PathBuf {
        self.layout.base.join(RELEASES_DIR)
    }

    /// The server's update folder.
    fn updates(&self) -> PathBuf {
        self.layout.base.join("server/updates")
    }

    /// Replace `installed.json`.
    fn set_installed(&self, installed: &Installed) {
        let dir = File::open(self.releases()).unwrap();
        write_json(&dir, INSTALLED_FILE, installed).unwrap();
    }

    /// Read `installed.json`.
    fn installed(&self) -> Installed {
        read_installed(&File::open(self.releases()).unwrap(), me())
            .unwrap()
            .unwrap()
    }

    /// Read `result.json`.
    fn answer(&self) -> Answer {
        Answer::parse(&std::fs::read(self.releases().join(RESULT_FILE)).unwrap()).unwrap()
    }

    /// The release the `current` link names.
    fn linked(&self) -> String {
        std::fs::read_link(self.releases().join(CURRENT_LINK))
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    }

    /// The names in the root release folder that start with `.tmp-`.
    fn temps(&self) -> Vec<String> {
        std::fs::read_dir(self.releases())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with(TEMP_PREFIX))
            .collect()
    }

    /// Put a release signed by `signer` for `version` into `staged/`, with a web build
    /// when `web` is set.
    fn stage_files(&self, version: &str, web: bool, signer: &Throwaway) {
        let staged = self.updates().join(STAGED_DIR);
        let _ = std::fs::remove_dir_all(&staged);
        folder(&staged, 0o700);
        let version_bytes = format!("{version}\n");
        let mut sums = String::new();
        sums_line(&mut sums, VERSION, version_bytes.as_bytes());
        sums_line(&mut sums, IMAGE, IMAGE_BYTES);
        file(&staged.join(VERSION), version_bytes.as_bytes(), 0o600);
        file(&staged.join(IMAGE), IMAGE_BYTES, 0o600);
        if web {
            let archive = web_archive();
            sums_line(&mut sums, web::ARCHIVE, &archive);
            file(&staged.join(web::ARCHIVE), &archive, 0o600);
        }
        // Names real releases list but the helper never copies.
        sums_line(&mut sums, "infraternal-aarch64-musl", b"payload");
        file(&staged.join(SUMS), sums.as_bytes(), 0o600);
        file(
            &staged.join(SIGNATURE_FILE),
            &signer.sign(sums.as_bytes()),
            0o600,
        );
    }

    /// Stage `version` signed by the trusted key, with a web build.
    fn stage(&self, version: &str) {
        self.stage_files(version, true, &self.signer);
    }

    /// Write the server's request.
    fn request(&self, op: &str, version: &str) {
        let body = format!(r#"{{"id":"req-{op}","op":"{op}","version":"{version}"}}"#);
        file(&self.updates().join(REQUEST_FILE), body.as_bytes(), 0o600);
    }

    /// Whether a request file is present.
    fn has_request(&self) -> bool {
        std::fs::symlink_metadata(self.updates().join(REQUEST_FILE)).is_ok()
    }

    /// Hooks with the fixture's trust and its test switches.
    fn hooks(&self) -> Hooks {
        let trust = self.signer.trust.clone();
        let cooled = Rc::clone(&self.cooled);
        let stop_at = Rc::clone(&self.stop_at);
        let replace_at = Rc::clone(&self.replace_request_at);
        let request = self.updates().join(REQUEST_FILE);
        let reload_fails = Rc::clone(&self.reload_fails);
        Hooks {
            verify: Box::new(move |version, image, name, sums, signature| {
                infraternal_server::release_verify::verify_identity_with_trust(
                    version, image, name, sums, signature, &trust,
                )
            }),
            reload_web: Box::new(move || {
                if reload_fails.get() {
                    Err(io::Error::other("reload refused"))
                } else {
                    Ok(())
                }
            }),
            relabel: Box::new(|_| Ok(())),
            label_cli: Box::new(|_| Ok(())),
            cli_labelled: Box::new(|file| file.metadata().map(|_| true)),
            cooldown: Box::new(move |wait| {
                assert_eq!(wait, COOLDOWN);
                cooled.set(cooled.get() + 1);
            }),
            step: Box::new(move |at| {
                if replace_at.get() == Some(at) {
                    let fresh = request.with_extension("fresh");
                    file(
                        &fresh,
                        br#"{"id":"next","op":"abort","version":"1.0.0"}"#,
                        0o600,
                    );
                    std::fs::rename(&fresh, &request).unwrap();
                }
                if stop_at.get() == Some(at) {
                    stop_at.set(None);
                    return Err(io::Error::other("killed"));
                }
                Ok(())
            }),
        }
    }

    /// Run the helper once.
    fn run(&self) -> Ran {
        run_once(&self.layout, &self.hooks())
    }

    /// Write a request, run once, and return how it ended.
    fn send(&self, op: &str, version: &str) -> Ran {
        self.request(op, version);
        self.run()
    }

    /// Assert the last run refused, removed the request, and cooled down once more.
    fn assert_refused(&self, ran: &Ran, cooled_before: u32, needle: &str) {
        assert_eq!(*ran, Ran::Answered(Verdict::Refused), "{:?}", self.answer());
        let answer = self.answer();
        assert_eq!(answer.outcome, Verdict::Refused);
        let error = answer.error.unwrap();
        assert!(
            error.contains(needle),
            "{error:?} should mention {needle:?}"
        );
        assert!(!self.has_request(), "a refused request is removed");
        assert_eq!(self.cooled.get(), cooled_before + 1, "refusals cool down");
    }
}

/// The mode bits of `path`, without following a link.
fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// Stage, then commit: the release lands root-shaped, `current` flips, the record
/// follows, and a later commit prunes the release nothing keeps.
#[test]
fn stage_then_commit_installs_flips_and_prunes() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.answer().id, "req-stage");
    assert!(!fixture.has_request());
    assert_eq!(fixture.cooled.get(), 0, "valid work never sleeps");
    assert_eq!(fixture.installed().trial.as_deref(), Some(NEW));
    assert_eq!(fixture.linked(), OLD, "stage never touches current");
    let release = fixture.releases().join(NEW);
    assert_eq!(mode(&release), 0o755);
    assert_eq!(mode(&release.join(IMAGE)), 0o755);
    assert_eq!(mode(&release.join(VERSION)), 0o644);
    assert_eq!(mode(&release.join(SIGNATURE_FILE)), 0o644);
    assert_eq!(mode(&release.join(web::FOLDER)), 0o755);
    assert_eq!(mode(&release.join(web::FOLDER).join("index.html")), 0o644);
    assert_eq!(fixture.temps(), Vec::<String>::new());

    assert_eq!(fixture.send("commit", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.linked(), NEW);
    assert_eq!(
        fixture.installed(),
        Installed {
            current: NEW.to_owned(),
            previous: Some(OLD.to_owned()),
            trial: None,
            channel: "edge".to_owned(),
        }
    );
    assert!(fixture.releases().join(OLD).exists(), "previous is kept");

    fixture.stage(NEWER);
    assert_eq!(fixture.send("stage", NEWER), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.send("commit", NEWER), Ran::Answered(Verdict::Done));
    assert!(
        !fixture.releases().join(OLD).exists(),
        "nothing keeps OLD now"
    );
    assert!(fixture.releases().join(NEW).exists());
    assert!(fixture.releases().join(NEWER).exists());
}

/// Stage, then abort: the trial is cleared and its folder removed; current stays.
#[test]
fn stage_then_abort_removes_the_trial() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.send("abort", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.installed().trial, None);
    assert!(!fixture.releases().join(NEW).exists());
    assert_eq!(fixture.linked(), OLD);
    assert_eq!(fixture.temps(), Vec::<String>::new());
}

/// Commit and abort can be repeated safely (plan r4 G6).
#[test]
fn commit_and_abort_are_idempotent() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.send("abort", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.send("abort", NEW), Ran::Answered(Verdict::Done));

    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.send("commit", NEW), Ran::Answered(Verdict::Done));
    let committed = fixture.installed();
    assert_eq!(fixture.send("commit", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.installed(), committed);
    // Aborting the committed release is a no-op and never removes it.
    assert_eq!(fixture.send("abort", NEW), Ran::Answered(Verdict::Done));
    assert!(fixture.releases().join(NEW).exists());
    assert_eq!(fixture.cooled.get(), 0);
}

/// A commit with no open trial is refused.
#[test]
fn commit_without_trial_is_refused() {
    let fixture = Fixture::new();
    let ran = fixture.send("commit", NEW);
    fixture.assert_refused(&ran, 0, "no open trial");
    assert_eq!(fixture.linked(), OLD);
}

/// An open trial blocks another stage.
#[test]
fn open_trial_blocks_stage() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    fixture.stage(NEWER);
    let ran = fixture.send("stage", NEWER);
    fixture.assert_refused(&ran, 0, "still open");
    assert!(!fixture.releases().join(NEWER).exists());
}

/// A release signed by a key the helper does not trust is refused, and nothing of it
/// stays in the root folder.
#[test]
fn bad_signature_is_refused() {
    let fixture = Fixture::new();
    fixture.stage_files(NEW, true, &Throwaway::new());
    let ran = fixture.send("stage", NEW);
    fixture.assert_refused(&ran, 0, "verification");
    assert!(!fixture.releases().join(NEW).exists());
    assert_eq!(fixture.temps(), Vec::<String>::new());
    assert_eq!(fixture.installed().trial, None);
}

/// An entry outside the allowlist in `staged/` is refused.
#[test]
fn extra_file_in_staged_is_refused() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    file(&fixture.updates().join("staged/extra"), b"x", 0o600);
    let ran = fixture.send("stage", NEW);
    fixture.assert_refused(&ran, 0, "unexpected entry extra");
}

/// An image changed after signing fails its hash.
#[test]
fn hash_mismatch_is_refused() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    file(
        &fixture.updates().join("staged").join(IMAGE),
        b"tampered",
        0o600,
    );
    let ran = fixture.send("stage", NEW);
    fixture.assert_refused(&ran, 0, "verification");
    assert_eq!(fixture.temps(), Vec::<String>::new());
}

/// A web build staged without being in the signed list is refused.
#[test]
fn unlisted_web_build_is_refused() {
    let fixture = Fixture::new();
    fixture.stage_files(NEW, false, &fixture.signer);
    file(
        &fixture.updates().join("staged").join(web::ARCHIVE),
        &web_archive(),
        0o600,
    );
    let ran = fixture.send("stage", NEW);
    fixture.assert_refused(&ran, 0, "does not name");
}

/// The same, an older, or another channel's release is refused.
#[test]
fn older_same_or_other_channel_version_is_refused() {
    let fixture = Fixture::new();
    for (version, needle) in [
        (OLD, "not newer"),
        ("edge-20261001T000000Z", "not newer"),
        ("1.2.3", "stable channel"),
    ] {
        fixture.stage(version);
        let before = fixture.cooled.get();
        let ran = fixture.send("stage", version);
        fixture.assert_refused(&ran, before, needle);
    }
    assert_eq!(fixture.installed().current, OLD);
}

/// A request whose version is not the signed one is refused.
#[test]
fn version_other_than_requested_is_refused() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    let ran = fixture.send("stage", NEWER);
    fixture.assert_refused(&ran, 0, "not the requested");
}

/// Right after a channel change any verified release on the new channel is accepted.
#[test]
fn channel_change_accepts_a_release_on_the_new_channel() {
    let fixture = Fixture::new();
    let mut installed = fixture.installed();
    installed.channel = "stable".to_owned();
    fixture.set_installed(&installed);
    fixture.stage("0.1.0");
    assert_eq!(fixture.send("stage", "0.1.0"), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.installed().trial.as_deref(), Some("0.1.0"));
}

/// A version that is `previous` is never replaced, even when policy would admit it.
#[test]
fn existing_previous_version_is_refused() {
    let fixture = Fixture::new();
    folder(&fixture.releases().join("0.1.0"), 0o755);
    fixture.set_installed(&Installed {
        current: OLD.to_owned(),
        previous: Some("0.1.0".to_owned()),
        trial: None,
        channel: "stable".to_owned(),
    });
    fixture.stage("0.1.0");
    let ran = fixture.send("stage", "0.1.0");
    fixture.assert_refused(&ran, 0, "already installed");
    assert!(fixture.releases().join("0.1.0").exists());
}

/// A `<v>` folder no record names (an aborted or killed stage) is replaced.
#[test]
fn leftover_version_folder_is_replaced() {
    let fixture = Fixture::new();
    let leftover = fixture.releases().join(NEW);
    folder(&leftover, 0o755);
    file(&leftover.join("junk"), b"x", 0o644);
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    assert!(!leftover.join("junk").exists());
    assert!(leftover.join(IMAGE).exists());
}

/// A link anywhere on the way to the request stops the helper: it answers, cannot
/// remove the request, and exits non-zero so the unit's start limit ends the loop.
#[test]
fn symlinked_parent_folder_is_refused() {
    let fixture = Fixture::new();
    let elsewhere = fixture.scratch.join("elsewhere");
    folder(&elsewhere, 0o700);
    std::fs::remove_dir(fixture.updates()).unwrap();
    symlink(&elsewhere, fixture.updates()).unwrap();
    fixture.request("stage", NEW);
    let ran = fixture.run();
    assert!(
        matches!(ran, Ran::Fatal(ref reason) if reason.contains("link")),
        "{ran:?}"
    );
    assert_eq!(fixture.answer().outcome, Verdict::Refused);
    assert!(elsewhere.join(REQUEST_FILE).exists());
    assert_eq!(fixture.cooled.get(), 1);
}

/// A server folder owned by another account stops the helper.
#[test]
fn server_folder_of_another_owner_is_refused() {
    let mut fixture = Fixture::new();
    fixture.layout.server_uid = me() + 1;
    fixture.request("stage", NEW);
    assert!(matches!(fixture.run(), Ran::Fatal(_)));
    assert_eq!(fixture.answer().outcome, Verdict::Refused);
}

/// A FIFO in place of the request is refused without blocking, and removed.
#[test]
fn fifo_request_is_refused() {
    let fixture = Fixture::new();
    nix::unistd::mkfifo(
        &fixture.updates().join(REQUEST_FILE),
        nix::sys::stat::Mode::from_bits_truncate(0o600),
    )
    .unwrap();
    let ran = fixture.run();
    fixture.assert_refused(&ran, 0, "regular file");
}

/// A hard-linked request is refused.
#[test]
fn hardlinked_request_is_refused() {
    let fixture = Fixture::new();
    fixture.request("stage", NEW);
    std::fs::hard_link(
        fixture.updates().join(REQUEST_FILE),
        fixture.updates().join("second"),
    )
    .unwrap();
    let ran = fixture.run();
    fixture.assert_refused(&ran, 0, "more than one link");
}

/// A request over the size cap is refused.
#[test]
fn oversize_request_is_refused() {
    let fixture = Fixture::new();
    let big = vec![b' '; usize::try_from(MAX_RECORD).unwrap() + 1];
    file(&fixture.updates().join(REQUEST_FILE), &big, 0o600);
    let ran = fixture.run();
    fixture.assert_refused(&ran, 0, "too large");
}

/// A broken request still gets an answer under its id when the id can be read.
#[test]
fn malformed_request_is_answered_under_its_id() {
    let fixture = Fixture::new();
    file(
        &fixture.updates().join(REQUEST_FILE),
        br#"{"id":"r-9","op":"rollback","version":"1.0.0"}"#,
        0o600,
    );
    let ran = fixture.run();
    fixture.assert_refused(&ran, 0, "malformed");
    assert_eq!(fixture.answer().id, "r-9");
}

/// Without a request the helper does nothing.
#[test]
fn no_request_is_idle() {
    let fixture = Fixture::new();
    assert_eq!(fixture.run(), Ran::Idle);
    assert!(!fixture.releases().join(RESULT_FILE).exists());
}

/// Only root may run the helper.
#[test]
fn not_root_is_fatal() {
    let mut fixture = Fixture::new();
    fixture.layout.root_uid = me() + 1;
    fixture.request("stage", NEW);
    assert!(matches!(fixture.run(), Ran::Fatal(_)));
    assert!(fixture.has_request(), "nothing is touched");
    assert_eq!(fixture.cooled.get(), 1);
}

/// A request replaced while the helper works is not removed: it is a new request.
#[test]
fn request_replaced_mid_run_is_left_for_the_next_run() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    fixture.replace_request_at.set(Some(Step::Copied));
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    fixture.replace_request_at.set(None);
    let left = std::fs::read(fixture.updates().join(REQUEST_FILE)).unwrap();
    assert!(
        left.starts_with(br#"{"id":"next""#),
        "the new request is kept"
    );
    assert_eq!(fixture.answer().id, "req-stage");
}

/// Killed after the copy: no `<v>`, the request stays, and the next run sweeps the
/// `.tmp-*` folder and finishes.
#[test]
fn stage_killed_after_copy_is_swept_next_run() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    fixture.stop_at.set(Some(Step::Copied));
    assert_eq!(fixture.send("stage", NEW), Ran::Interrupted);
    assert_eq!(fixture.temps().len(), 1, "the kill leaves the temp folder");
    assert!(!fixture.releases().join(NEW).exists());
    assert_eq!(fixture.installed().trial, None);
    assert!(fixture.has_request());
    assert_eq!(fixture.run(), Ran::Answered(Verdict::Done));
    assert!(fixture.temps().is_empty(), "swept under the lock");
    assert_eq!(fixture.installed().trial.as_deref(), Some(NEW));
}

/// Killed after unpacking, before the rename: the same recovery.
#[test]
fn stage_killed_before_rename_leaves_no_release() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    fixture.stop_at.set(Some(Step::Unpacked));
    assert_eq!(fixture.send("stage", NEW), Ran::Interrupted);
    assert!(!fixture.releases().join(NEW).exists());
    assert_eq!(fixture.run(), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.temps(), Vec::<String>::new());
}

/// Killed after the rename, before the record: `<v>` exists but nothing names it, so
/// the retried stage replaces it.
#[test]
fn stage_killed_after_rename_is_replaced_on_retry() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    fixture.stop_at.set(Some(Step::Renamed));
    assert_eq!(fixture.send("stage", NEW), Ran::Interrupted);
    assert!(fixture.releases().join(NEW).exists());
    assert_eq!(fixture.installed().trial, None);
    assert_eq!(fixture.run(), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.installed().trial.as_deref(), Some(NEW));
}

/// Killed between the flip and the record: abort refuses to remove what `current`
/// names, and a retried commit finishes.
#[test]
fn commit_killed_after_flip_finishes_on_retry() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    fixture.stop_at.set(Some(Step::Flipped));
    assert_eq!(fixture.send("commit", NEW), Ran::Interrupted);
    assert_eq!(fixture.linked(), NEW);
    assert_eq!(fixture.installed().trial.as_deref(), Some(NEW));
    let ran = fixture.send("abort", NEW);
    fixture.assert_refused(&ran, 0, "only be committed");
    assert!(fixture.releases().join(NEW).exists());
    assert_eq!(fixture.send("commit", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.installed().current, NEW);
}

/// Killed after abort cleared the record: a repeated abort removes the folder.
#[test]
fn abort_killed_after_clearing_finishes_on_retry() {
    let fixture = Fixture::new();
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    fixture.stop_at.set(Some(Step::Cleared));
    assert_eq!(fixture.send("abort", NEW), Ran::Interrupted);
    assert_eq!(fixture.installed().trial, None);
    assert!(fixture.releases().join(NEW).exists());
    assert_eq!(fixture.run(), Ran::Answered(Verdict::Done));
    assert!(!fixture.releases().join(NEW).exists());
}

/// A rollback killed between its two renames is reconciled from the link (plan r7 J4).
#[test]
fn half_flipped_rollback_is_reconciled() {
    let fixture = Fixture::new();
    let new = fixture.releases().join(NEW);
    folder(&new, 0o755);
    file(&new.join(IMAGE), IMAGE_BYTES, 0o755);
    fixture.set_installed(&Installed {
        current: NEW.to_owned(),
        previous: Some(OLD.to_owned()),
        trial: None,
        channel: "edge".to_owned(),
    });
    // The rollback flipped `current` back to OLD and died before writing the record.
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    assert!(
        !reconcile_half_flip(&releases, &fixture.hooks(), NEW).unwrap(),
        "running NEW: link disagrees"
    );
    assert!(reconcile_half_flip(&releases, &fixture.hooks(), OLD).unwrap());
    assert_eq!(
        fixture.installed(),
        Installed {
            current: OLD.to_owned(),
            previous: None,
            trial: None,
            channel: "edge".to_owned(),
        }
    );
    assert!(
        !reconcile_half_flip(&releases, &fixture.hooks(), OLD).unwrap(),
        "already consistent"
    );
}

/// When the app file server does not reload, a commit still lands but prunes nothing.
#[test]
fn failed_web_reload_skips_pruning() {
    let fixture = Fixture::new();
    for version in [NEW, NEWER] {
        fixture.stage(version);
        assert_eq!(fixture.send("stage", version), Ran::Answered(Verdict::Done));
        fixture.reload_fails.set(version == NEWER);
        assert_eq!(
            fixture.send("commit", version),
            Ran::Answered(Verdict::Done)
        );
    }
    assert_eq!(fixture.installed().current, NEWER);
    assert!(
        fixture.releases().join(OLD).exists(),
        "kept: the reload failed"
    );
}

/// A commit publishes the release image as the CLI on `PATH`.
#[test]
fn commit_publishes_the_cli_link() {
    let mut fixture = Fixture::new();
    let paths = CliPaths {
        lib_dir: fixture.scratch.join("lib"),
        path_link: fixture.scratch.join("bin/infraternal"),
    };
    fixture.layout.cli = Some(paths.clone());
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.send("commit", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(std::fs::read(&paths.path_link).unwrap(), IMAGE_BYTES);
    assert_eq!(mode(&paths.active()), 0o755);
    let inode = std::fs::symlink_metadata(paths.active()).unwrap().ino();
    assert_eq!(fixture.send("commit", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(
        std::fs::symlink_metadata(paths.active()).unwrap().ino(),
        inode,
        "a conforming identical CLI copy was changed"
    );
}

/// How a seeding test's source folder carries its web build.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceWeb {
    /// The signed list names no web build.
    None,
    /// The folder holds the signed web archive.
    Archive,
    /// The signed list names the archive, but the folder holds only an unpacked `web/`, the
    /// way a root server keeps its installed release.
    Unpacked,
}

/// A scratch base with no release folder yet, and a release folder `src` to seed from.
struct SeedFixture {
    /// Owns the scratch folder.
    _scratch: SocketTempDir,
    /// Who owns what; both uids are this process's.
    layout: Layout,
    /// The release folder seeding reads.
    source: PathBuf,
    /// The key the source is signed with and the hooks trust.
    signer: Throwaway,
}

impl SeedFixture {
    /// A base `base/` (0711, no `releases/`) and an empty source folder `src/` (0755).
    fn new() -> Self {
        let scratch = SocketTempDir::new("s").unwrap();
        let path = scratch.path().to_owned();
        let base = path.join("base");
        folder(&base, 0o711);
        let source = path.join("src");
        folder(&source, 0o755);
        Self {
            _scratch: scratch,
            layout: Layout {
                base,
                root_uid: me(),
                server_uid: me(),
                cli: None,
            },
            source,
            signer: Throwaway::new(),
        }
    }

    /// Fill the source folder with `version`, signed by `signer`, its web build as `web`
    /// says, and leave out the file `missing` if one is named.
    fn fill(&self, version: &str, web: SourceWeb, signer: &Throwaway, missing: Option<&str>) {
        let version_bytes = format!("{version}\n");
        let mut sums = String::new();
        sums_line(&mut sums, VERSION, version_bytes.as_bytes());
        sums_line(&mut sums, IMAGE, IMAGE_BYTES);
        file(&self.source.join(VERSION), version_bytes.as_bytes(), 0o644);
        file(&self.source.join(IMAGE), IMAGE_BYTES, 0o755);
        match web {
            SourceWeb::None => {}
            SourceWeb::Archive => {
                let archive = web_archive();
                sums_line(&mut sums, web::ARCHIVE, &archive);
                file(&self.source.join(web::ARCHIVE), &archive, 0o644);
            }
            SourceWeb::Unpacked => {
                sums_line(&mut sums, web::ARCHIVE, &web_archive());
                let unpacked = self.source.join(web::FOLDER);
                folder(&unpacked, 0o755);
                folder(&unpacked.join("assets"), 0o755);
                file(&unpacked.join("index.html"), b"<!doctype html>\n", 0o644);
                file(&unpacked.join("assets/app.js"), b"void 0;\n", 0o600);
            }
        }
        file(&self.source.join(SUMS), sums.as_bytes(), 0o644);
        file(
            &self.source.join(SIGNATURE_FILE),
            &signer.sign(sums.as_bytes()),
            0o644,
        );
        if let Some(name) = missing {
            std::fs::remove_file(self.source.join(name)).unwrap();
        }
    }

    /// Hooks that trust the fixture's key and never sleep, label or reload.
    fn hooks(&self) -> Hooks {
        let trust = self.signer.trust.clone();
        Hooks {
            verify: Box::new(move |version, image, name, sums, signature| {
                infraternal_server::release_verify::verify_identity_with_trust(
                    version, image, name, sums, signature, &trust,
                )
            }),
            reload_web: Box::new(|| Ok(())),
            relabel: Box::new(|_| Ok(())),
            label_cli: Box::new(|_| Ok(())),
            cli_labelled: Box::new(|file| file.metadata().map(|_| true)),
            cooldown: Box::new(|_| {}),
            step: Box::new(|_| Ok(())),
        }
    }

    /// Check the source folder as a system init does before its first change, with `web` as
    /// the unpacked web build to fall back on.
    fn check(&self, web: Option<PathBuf>) -> Result<SeedPlan, String> {
        let source = SeedSource {
            folder: self.source.clone(),
            web,
        };
        check_seed(
            &self.layout.base,
            self.layout.root_uid,
            &source,
            &self.hooks(),
        )
    }

    /// Seed from the source folder, with `web` as the unpacked web build to fall back on.
    fn seed(&self, web: Option<PathBuf>) -> Result<Seeded, String> {
        let source = SeedSource {
            folder: self.source.clone(),
            web,
        };
        seed(&self.layout, &source, &self.hooks())
    }

    /// The release folder.
    fn releases(&self) -> PathBuf {
        self.layout.base.join(RELEASES_DIR)
    }

    /// The names in the release folder, sorted, without the lock.
    fn entries(&self) -> Vec<String> {
        let mut names = std::fs::read_dir(self.releases())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != LOCK_FILE)
            .collect::<Vec<_>>();
        names.sort();
        names
    }
}

/// Seeding a fresh base creates `releases/` root 0755, installs the signed release with its
/// web archive unpacked, points `current` at it and records it; a second run changes nothing.
#[test]
fn seed_installs_the_first_release_and_is_idempotent() {
    let fixture = SeedFixture::new();
    fixture.fill(NEW, SourceWeb::Archive, &fixture.signer, None);
    assert_eq!(fixture.seed(None), Ok(Seeded::Installed(NEW.to_owned())));
    assert_eq!(mode(&fixture.releases()), 0o755);
    let release = fixture.releases().join(NEW);
    assert_eq!(mode(&release), 0o755);
    assert_eq!(mode(&release.join(IMAGE)), 0o755);
    assert_eq!(mode(&release.join(SUMS)), 0o644);
    assert_eq!(
        std::fs::read(release.join(web::FOLDER).join("index.html")).unwrap(),
        b"<!doctype html>\n"
    );
    assert_eq!(
        std::fs::read_link(fixture.releases().join(CURRENT_LINK)).unwrap(),
        Path::new(NEW)
    );
    let record = read_installed(&File::open(fixture.releases()).unwrap(), me())
        .unwrap()
        .unwrap();
    assert_eq!(
        record,
        Installed {
            current: NEW.to_owned(),
            previous: None,
            trial: None,
            channel: "edge".to_owned(),
        }
    );
    assert_eq!(fixture.seed(None), Ok(Seeded::Already(NEW.to_owned())));
    assert_eq!(
        fixture.entries(),
        [CURRENT_LINK, NEW, INSTALLED_FILE].map(str::to_owned)
    );
}

/// A root server keeps its release's web build unpacked: seeding copies that folder, every
/// folder 0755 and every file 0644, when the signed list names a web build but no archive is
/// there.
#[test]
fn seed_copies_an_unpacked_web_build() {
    let fixture = SeedFixture::new();
    fixture.fill(NEW, SourceWeb::Unpacked, &fixture.signer, None);
    let unpacked = fixture.source.join(web::FOLDER);
    assert_eq!(
        fixture.seed(Some(unpacked)),
        Ok(Seeded::Installed(NEW.to_owned()))
    );
    let web = fixture.releases().join(NEW).join(web::FOLDER);
    assert_eq!(mode(&web), 0o755);
    assert_eq!(mode(&web.join("assets")), 0o755);
    assert_eq!(mode(&web.join("assets/app.js")), 0o644);
    assert_eq!(
        std::fs::read(web.join("assets/app.js")).unwrap(),
        b"void 0;\n"
    );
}

/// A listed web build with neither its archive nor an unpacked copy is refused, and so is
/// an unpacked copy holding a link: nothing is left behind.
#[test]
fn seed_refuses_a_missing_or_linked_web_build() {
    let fixture = SeedFixture::new();
    fixture.fill(NEW, SourceWeb::Unpacked, &fixture.signer, None);
    let error = fixture.seed(None).unwrap_err();
    assert!(error.contains("names a web build"), "{error}");
    assert!(fixture.entries().is_empty(), "{:?}", fixture.entries());
    let unpacked = fixture.source.join(web::FOLDER);
    symlink("/etc/passwd", unpacked.join("leak")).unwrap();
    let error = fixture.seed(Some(unpacked)).unwrap_err();
    assert!(error.contains("only root can change"), "{error}");
    assert!(fixture.entries().is_empty(), "{:?}", fixture.entries());
}

/// A dev or unsigned build (no signature file) and a release signed by an unknown key are
/// both refused: no record, no release folder, no work folder left.
#[test]
fn seed_refuses_unsigned_and_untrusted_releases() {
    let fixture = SeedFixture::new();
    fixture.fill(NEW, SourceWeb::None, &fixture.signer, Some(SIGNATURE_FILE));
    let error = fixture.seed(None).unwrap_err();
    assert!(error.contains("not a signed release"), "{error}");
    assert!(fixture.entries().is_empty(), "{:?}", fixture.entries());
    fixture.fill(NEW, SourceWeb::None, &Throwaway::new(), None);
    let error = fixture.seed(None).unwrap_err();
    assert!(error.contains("failed verification"), "{error}");
    assert!(fixture.entries().is_empty(), "{:?}", fixture.entries());
}

/// A source folder anyone but root (here: this test's account) could change is refused before
/// anything is copied.
#[test]
fn seed_refuses_a_writable_source_folder() {
    let fixture = SeedFixture::new();
    fixture.fill(NEW, SourceWeb::None, &fixture.signer, None);
    std::fs::set_permissions(&fixture.source, Permissions::from_mode(0o777)).unwrap();
    let error = fixture.seed(None).unwrap_err();
    assert!(error.contains("only root can change"), "{error}");
    assert!(fixture.entries().is_empty(), "{:?}", fixture.entries());
}

/// The check before a system init's first change passes a signed release and makes nothing,
/// not even `releases/` (#1066), and says whether the release carries a web build, which
/// decides the app file server's units init checks before its first change (#1079).
#[test]
fn check_seed_passes_a_signed_release_and_changes_nothing() {
    let fixture = SeedFixture::new();
    fixture.fill(NEW, SourceWeb::Archive, &fixture.signer, None);
    assert_eq!(fixture.check(None), Ok(SeedPlan::Seed { web: true }));
    let unpacked = SeedFixture::new();
    unpacked.fill(NEW, SourceWeb::Unpacked, &unpacked.signer, None);
    assert_eq!(
        unpacked.check(Some(unpacked.source.join(web::FOLDER))),
        Ok(SeedPlan::Seed { web: true })
    );
    let bare = SeedFixture::new();
    bare.fill(NEW, SourceWeb::None, &bare.signer, None);
    assert_eq!(bare.check(None), Ok(SeedPlan::Seed { web: false }));
    assert!(!fixture.releases().exists());
    assert!(!unpacked.releases().exists());
    assert!(!bare.releases().exists());
}

/// One failing signed-release case: the text the refusal names and how to spoil the source.
type SeedCase = (&'static str, fn(&SeedFixture));

/// A folder with `SHA256SUMS` that fails any check stops init before its first change: an
/// unknown key, a missing signed file, a file or folder someone else can change, a listed web
/// build that isn't there. Nothing is made (#1066).
#[test]
fn check_seed_stops_a_signed_release_that_fails_a_check() {
    let cases: [SeedCase; 5] = [
        ("failed verification", |fixture| {
            fixture.fill(NEW, SourceWeb::None, &Throwaway::new(), None);
        }),
        ("but no SHA256SUMS.csig", |fixture| {
            fixture.fill(NEW, SourceWeb::None, &fixture.signer, Some(SIGNATURE_FILE));
        }),
        ("but no VERSION", |fixture| {
            fixture.fill(NEW, SourceWeb::None, &fixture.signer, Some(VERSION));
        }),
        ("only root can change", |fixture| {
            fixture.fill(NEW, SourceWeb::None, &fixture.signer, None);
            std::fs::set_permissions(fixture.source.join(IMAGE), Permissions::from_mode(0o777))
                .unwrap();
        }),
        ("names a web build", |fixture| {
            fixture.fill(NEW, SourceWeb::Unpacked, &fixture.signer, None);
        }),
    ];
    for (expected, spoil) in cases {
        let fixture = SeedFixture::new();
        spoil(&fixture);
        let error = fixture.check(None).unwrap_err();
        assert!(error.contains(expected), "{expected}: {error}");
        assert!(
            !fixture.releases().exists(),
            "{expected}: something was made"
        );
    }
}

/// Deleting `SHA256SUMS` from a signed release folder makes it an unsigned build: the check
/// says so without reading or trusting anything in it, and the seed itself still refuses, so
/// nothing is seeded or recorded from it (#1066).
#[test]
fn a_release_without_sha256sums_gets_nothing_seeded_or_trusted() {
    let fixture = SeedFixture::new();
    fixture.fill(NEW, SourceWeb::Archive, &fixture.signer, Some(SUMS));
    assert_eq!(fixture.check(None), Ok(SeedPlan::Unsigned));
    assert!(!fixture.releases().exists());

    let error = fixture.seed(None).unwrap_err();
    assert!(error.contains("not a signed release"), "{error}");
    assert!(fixture.entries().is_empty(), "{:?}", fixture.entries());
    assert_eq!(fixture.check(None), Ok(SeedPlan::Unsigned));
}

/// Once `installed.json` is there the check is skipped, whatever the folder now holds.
#[test]
fn check_seed_skips_an_installed_release_folder() {
    let fixture = SeedFixture::new();
    fixture.fill(NEW, SourceWeb::None, &fixture.signer, None);
    assert_eq!(fixture.seed(None), Ok(Seeded::Installed(NEW.to_owned())));
    std::fs::remove_file(fixture.source.join(SIGNATURE_FILE)).unwrap();
    assert_eq!(fixture.check(None), Ok(SeedPlan::Already));
}

/// A seed killed after the rename (a `<v>` with no record) and one killed before it (a
/// `.tmp-*` folder) are both finished by the next run.
#[test]
fn seed_finishes_after_a_kill() {
    let fixture = SeedFixture::new();
    fixture.fill(NEW, SourceWeb::None, &fixture.signer, None);
    folder(&fixture.releases(), 0o755);
    folder(&fixture.releases().join(NEW), 0o755);
    file(&fixture.releases().join(NEW).join("junk"), b"x", 0o644);
    let temp = fixture.releases().join(format!("{TEMP_PREFIX}killed"));
    folder(&temp, 0o700);
    assert_eq!(fixture.seed(None), Ok(Seeded::Installed(NEW.to_owned())));
    assert!(!fixture.releases().join(NEW).join("junk").exists());
    assert!(!temp.exists());
    assert_eq!(
        fixture.entries(),
        [CURRENT_LINK, NEW, INSTALLED_FILE].map(str::to_owned)
    );
}

/// A fixture after a committed update from [`OLD`] to [`NEW`]: both folders are there,
/// the link and the record start NEW, and the record names OLD as `previous`.
fn committed_new() -> Fixture {
    let fixture = Fixture::new();
    let new = fixture.releases().join(NEW);
    folder(&new, 0o755);
    file(&new.join(IMAGE), IMAGE_BYTES, 0o755);
    std::fs::remove_file(fixture.releases().join(CURRENT_LINK)).unwrap();
    symlink(NEW, fixture.releases().join(CURRENT_LINK)).unwrap();
    fixture.set_installed(&Installed {
        current: NEW.to_owned(),
        previous: Some(OLD.to_owned()),
        trial: None,
        channel: "edge".to_owned(),
    });
    fixture
}

/// The server's end of a root roll back, played by a thread: it sends `RUNNING NEW`,
/// reads root's `PREPARE`, answers `READY`, reads root's answer and replies `RESTARTING`
/// to `GO`. Returns the lines root sent. Every step blocks on the socket, never on a
/// clock.
fn ready_server(mut server: UnixStream) -> std::thread::JoinHandle<Vec<String>> {
    std::thread::spawn(move || {
        use std::io::BufRead;
        server
            .write_all(b"RUNNING edge-20261201T000000Z\n")
            .unwrap();
        let mut reader = std::io::BufReader::new(server.try_clone().unwrap());
        let mut lines = Vec::new();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        lines.push(line.trim_end().to_owned());
        server.write_all(b"READY\n").unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        lines.push(line.trim_end().to_owned());
        if line == "GO\n" {
            server.write_all(b"RESTARTING\n").unwrap();
        }
        lines
    })
}

/// Root's roll back of a running server: the server is told A, and once it is ready
/// root flips the link and then the record to OLD alone, says `GO`, and prunes NEW
/// (plan r5 H3, r7 J1, J4).
#[test]
fn rollback_handshake_flips_link_then_record_and_prunes_the_newer_release() {
    let fixture = committed_new();
    let (mut cli, server) = UnixStream::pair().unwrap();
    let played = ready_server(server);
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    let ended = rollback_running(
        &releases,
        &fixture.hooks(),
        &mut cli,
        Instant::now() + ROLLBACK_LIMIT,
    )
    .unwrap();
    assert_eq!(
        ended,
        RolledBack::Restarting {
            from: NEW.to_owned(),
            to: OLD.to_owned(),
        }
    );
    assert_eq!(
        played.join().unwrap(),
        ["PREPARE edge-20261101T000000Z", "GO"]
    );
    assert_eq!(fixture.linked(), OLD);
    assert_eq!(
        fixture.installed(),
        Installed {
            current: OLD.to_owned(),
            previous: None,
            trial: None,
            channel: "edge".to_owned(),
        }
    );
    assert!(
        !fixture.releases().join(NEW).exists(),
        "B is pruned after GO"
    );
    assert!(fixture.releases().join(OLD).exists());
}

/// A server that refuses (its update lock is busy, say) leaves root's record alone.
#[test]
fn rollback_handshake_refusal_flips_nothing() {
    let fixture = committed_new();
    let (mut cli, mut server) = UnixStream::pair().unwrap();
    server
        .write_all(
            b"RUNNING edge-20261201T000000Z\nREFUSED an update operation is in progress; retry\n",
        )
        .unwrap();
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    let refused = rollback_running(
        &releases,
        &fixture.hooks(),
        &mut cli,
        Instant::now() + ROLLBACK_LIMIT,
    )
    .unwrap_err();
    assert!(refused.contains("in progress"), "{refused}");
    assert_eq!(fixture.linked(), NEW);
    assert_eq!(fixture.installed().current, NEW);
}

/// A server that went away after `READY` is not switched under: root sends `ABORT`
/// and flips nothing (plan r6 I2).
#[test]
fn rollback_handshake_server_gone_after_ready_aborts() {
    let fixture = committed_new();
    let (mut cli, mut server) = UnixStream::pair().unwrap();
    server
        .write_all(b"RUNNING edge-20261201T000000Z\nREADY\n")
        .unwrap();
    server.shutdown(std::net::Shutdown::Write).unwrap();
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    let error = rollback_running(
        &releases,
        &fixture.hooks(),
        &mut cli,
        Instant::now() + ROLLBACK_LIMIT,
    )
    .unwrap_err();
    assert!(error.contains("ready"), "{error}");
    drop(cli);
    let mut sent = String::new();
    server.read_to_string(&mut sent).unwrap();
    assert_eq!(sent, "PREPARE edge-20261101T000000Z\nABORT\n");
    assert_eq!(fixture.linked(), NEW);
    assert_eq!(fixture.installed().current, NEW);
}

/// A roll back killed between its renames is finished first, from the version the
/// server says it runs; then there is nothing left to go back to (plan r7 J4).
#[test]
fn rollback_handshake_finishes_a_half_flip_first() {
    let fixture = committed_new();
    std::fs::remove_file(fixture.releases().join(CURRENT_LINK)).unwrap();
    symlink(OLD, fixture.releases().join(CURRENT_LINK)).unwrap();
    let (mut cli, mut server) = UnixStream::pair().unwrap();
    server
        .write_all(b"RUNNING edge-20261101T000000Z\n")
        .unwrap();
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    let error = rollback_running(
        &releases,
        &fixture.hooks(),
        &mut cli,
        Instant::now() + ROLLBACK_LIMIT,
    )
    .unwrap_err();
    assert!(error.contains("no earlier release"), "{error}");
    assert_eq!(fixture.installed().current, OLD);
    assert_eq!(fixture.installed().previous, None);
}

/// Killed between the link and the record, root's roll back still says `GO` (the link
/// already starts A), and the next roll back finds the record finished.
#[test]
fn rollback_handshake_killed_between_renames_still_goes() {
    let fixture = committed_new();
    fixture.stop_at.set(Some(Step::RolledBack));
    let (mut cli, server) = UnixStream::pair().unwrap();
    let played = ready_server(server);
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    rollback_running(
        &releases,
        &fixture.hooks(),
        &mut cli,
        Instant::now() + ROLLBACK_LIMIT,
    )
    .unwrap();
    assert_eq!(played.join().unwrap()[1], "GO");
    assert_eq!(fixture.linked(), OLD);
    assert_eq!(
        fixture.installed().current,
        NEW,
        "the record did not follow"
    );
    assert!(reconcile_half_flip(&releases, &fixture.hooks(), OLD).unwrap());
    assert_eq!(fixture.installed().current, OLD);
}

/// Root's record follows a channel the server saved, once: the same channel again changes
/// nothing, and the versions in the record stay as they were (plan r4 G4, r5 H7).
#[test]
fn set_channel_follows_the_server_once() {
    let fixture = Fixture::new();
    let before = fixture.installed();
    let other = if before.channel == "edge" {
        "stable"
    } else {
        "edge"
    };
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    assert_eq!(set_channel(&releases, other), Ok(true));
    assert_eq!(set_channel(&releases, other), Ok(false));
    drop(releases);
    assert_eq!(
        fixture.installed(),
        Installed {
            channel: other.to_owned(),
            ..before
        }
    );
}

/// Root's record ends on the channel the server holds when the record's lock is taken, not
/// on the one this run asked for (#892 review P3-2). Here this run asked for edge (the
/// record's channel too), but a concurrent run switched the server to stable after it: the
/// record follows stable. The server is asked only while the lock is held.
#[test]
fn follow_server_channel_writes_the_servers_channel_not_the_requested_one() {
    let fixture = Fixture::new();
    let before = fixture.installed();
    let requested = before.channel.clone();
    let on_server = if requested == "edge" {
        "stable"
    } else {
        "edge"
    };
    let lock_path = fixture.layout.base.join(RELEASES_DIR).join(LOCK_FILE);
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    let asked = Cell::new(false);
    let changed = follow_server_channel(&releases, || {
        asked.set(true);
        let other = std::fs::File::open(&lock_path).unwrap();
        assert!(
            rustix::fs::flock(&other, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                .is_err(),
            "the server was asked without the record's lock held"
        );
        Ok(on_server.to_owned())
    });
    assert_eq!(changed, Ok(true));
    assert!(asked.get());
    drop(releases);
    let after = fixture.installed();
    assert_ne!(after.channel, requested);
    assert_eq!(
        after,
        Installed {
            channel: on_server.to_owned(),
            ..before
        }
    );
}

/// When the server's channel cannot be read under the lock, nothing is written: the record
/// keeps its channel and the reason comes back for the "run again" sentence (#892 P3-2).
#[test]
fn follow_server_channel_writes_nothing_when_the_server_cannot_say() {
    let fixture = Fixture::new();
    let before = fixture.installed();
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    assert_eq!(
        follow_server_channel(&releases, || Err("unread".to_owned())),
        Err("unread".to_owned())
    );
    drop(releases);
    assert_eq!(fixture.installed(), before);
}

/// A channel root's record cannot hold is refused, and the record on disk is unchanged.
#[test]
fn set_channel_refuses_an_unknown_channel() {
    let fixture = Fixture::new();
    let before = fixture.installed();
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    assert!(set_channel(&releases, "nightly").is_err());
    drop(releases);
    assert_eq!(fixture.installed(), before);
}

/// The helper passes its real `cli_labelled` check to `cli_link::publish` instead of always
/// reporting a copy as labelled: an identical `0755` copy whose label check returns `false` is
/// replaced and relabelled, while one whose check returns `true` keeps its inode (#1077).
#[test]
fn publish_cli_link_uses_real_label_check_result() {
    use std::os::unix::fs::MetadataExt as _;
    let mut fixture = Fixture::new();
    let paths = cli_link::CliPaths {
        lib_dir: fixture.scratch.join("usr/local/lib/infraternal"),
        path_link: fixture.scratch.join("usr/local/bin/infraternal"),
    };
    fixture.layout.cli = Some(paths.clone());
    let releases = Releases::open_locked(&fixture.layout).unwrap();

    // First publish installs the active copy.
    let hooks = fixture.hooks();
    publish_cli_link(&releases, &hooks, OLD).unwrap();
    let first_ino = std::fs::symlink_metadata(paths.active()).unwrap().ino();

    // When cli_labelled reports true, an identical 0755 copy is left untouched.
    let label_calls = Rc::new(Cell::new(0usize));
    let mut hooks = fixture.hooks();
    let calls = Rc::clone(&label_calls);
    hooks.label_cli = Box::new(move |_| {
        calls.set(calls.get() + 1);
        Ok(())
    });
    hooks.cli_labelled = Box::new(|_| Ok(true));
    publish_cli_link(&releases, &hooks, OLD).unwrap();
    assert_eq!(label_calls.get(), 0);
    assert_eq!(
        std::fs::symlink_metadata(paths.active()).unwrap().ino(),
        first_ino
    );

    // When cli_labelled reports false, the identical copy must be replaced and relabelled.
    let mut hooks = fixture.hooks();
    let calls = Rc::clone(&label_calls);
    hooks.label_cli = Box::new(move |_| {
        calls.set(calls.get() + 1);
        Ok(())
    });
    hooks.cli_labelled = Box::new(|_| Ok(false));
    publish_cli_link(&releases, &hooks, OLD).unwrap();
    assert_eq!(
        label_calls.get(),
        1,
        "an unlabelled copy was not relabelled"
    );
    assert_ne!(
        std::fs::symlink_metadata(paths.active()).unwrap().ino(),
        first_ino,
        "an unlabelled copy was not replaced by a fresh inode"
    );
}

/// `Hooks::production` wires the real `exec_label` labeller and label check rather than no-op
/// stubs: both attempt to read `security.selinux` via `fgetxattr` (which fails with
/// `io::ErrorKind::Unsupported` on an `O_PATH` descriptor, whereas a no-op stub returns `Ok`)
/// (#1077).
#[test]
fn production_hooks_use_real_cli_labeller_and_check() {
    let fixture = Fixture::new();
    let sample = fixture.scratch.join("sample");
    file(&sample, b"release-binary", 0o755);
    let o_path = File::from(
        rustix::fs::open(&sample, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap(),
    );
    let hooks = Hooks::production();

    let label_err = (hooks.label_cli)(&o_path).unwrap_err();
    assert_eq!(label_err.kind(), io::ErrorKind::Unsupported, "{label_err}");
    assert!(
        label_err.to_string().contains("SELinux label"),
        "{label_err}"
    );

    let check_err = (hooks.cli_labelled)(&o_path).unwrap_err();
    assert_eq!(check_err.kind(), io::ErrorKind::Unsupported, "{check_err}");
    assert!(
        check_err.to_string().contains("SELinux label"),
        "{check_err}"
    );
}

/// The bytes the OLD release's image holds in the #1065 switch tests: different from every
/// signed image, so a CLI copy that kept the wrong release shows.
const OLD_IMAGE_BYTES: &[u8] = b"the old release, not the signed bytes\n";

/// Give `fixture` scratch CLI paths and make OLD's image differ from NEW's (#1065).
fn with_cli(fixture: &mut Fixture) -> CliPaths {
    let paths = CliPaths {
        lib_dir: fixture.scratch.join("usr/local/lib/infraternal"),
        path_link: fixture.scratch.join("usr/local/bin/infraternal"),
    };
    fixture.layout.cli = Some(paths.clone());
    file(
        &fixture.releases().join(OLD).join(IMAGE),
        OLD_IMAGE_BYTES,
        0o755,
    );
    paths
}

/// Publish `version` as the CLI copy, the way an earlier switch left it.
fn publish_cli_as(fixture: &Fixture, version: &str) {
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    publish_cli_link(&releases, &fixture.hooks(), version).unwrap();
}

/// The CLI copy and the link on `PATH` hold the bytes of the release `current` names, the
/// one every unit starts (#1065).
fn assert_cli_follows_current(fixture: &Fixture, paths: &CliPaths) {
    let current = fixture.releases().join(fixture.linked()).join(IMAGE);
    let started = std::fs::read(current).unwrap();
    assert_eq!(std::fs::read(paths.active()).unwrap(), started);
    assert_eq!(std::fs::read(&paths.path_link).unwrap(), started);
    assert_eq!(
        std::fs::read_link(&paths.path_link).unwrap(),
        paths.active()
    );
}

/// #1065: a commit moves the CLI copy to the committed release, and so does a commit retried
/// after it was killed between its flip and its record.
#[test]
fn commit_switches_the_cli_copy_to_the_committed_release() {
    let mut fixture = Fixture::new();
    let paths = with_cli(&mut fixture);
    publish_cli_as(&fixture, OLD);
    assert_cli_follows_current(&fixture, &paths);
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    fixture.stop_at.set(Some(Step::Flipped));
    assert_eq!(fixture.send("commit", NEW), Ran::Interrupted);
    assert_eq!(fixture.linked(), NEW);
    assert_eq!(fixture.run(), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.installed().current, NEW);
    assert_cli_follows_current(&fixture, &paths);
}

/// #1065: staging a trial moves neither `current` nor the CLI copy; the server tries the
/// release from its own folder, and the units keep starting `current`.
#[test]
fn staging_a_trial_leaves_current_and_the_cli_copy_alone() {
    let mut fixture = Fixture::new();
    let paths = with_cli(&mut fixture);
    publish_cli_as(&fixture, OLD);
    fixture.stage(NEW);
    assert_eq!(fixture.send("stage", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.linked(), OLD);
    assert_cli_follows_current(&fixture, &paths);
    assert_eq!(fixture.send("abort", NEW), Ran::Answered(Verdict::Done));
    assert_eq!(fixture.linked(), OLD);
    assert_cli_follows_current(&fixture, &paths);
}

/// #1065: root's roll back of a running server moves the CLI copy to the release it goes
/// back to.
#[test]
fn rollback_switches_the_cli_copy_to_the_release_it_goes_back_to() {
    let mut fixture = committed_new();
    let paths = with_cli(&mut fixture);
    publish_cli_as(&fixture, NEW);
    let (mut cli, server) = UnixStream::pair().unwrap();
    let played = ready_server(server);
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    rollback_running(
        &releases,
        &fixture.hooks(),
        &mut cli,
        Instant::now() + ROLLBACK_LIMIT,
    )
    .unwrap();
    drop(releases);
    assert_eq!(played.join().unwrap()[1], "GO");
    assert_eq!(fixture.installed().current, OLD);
    assert_cli_follows_current(&fixture, &paths);
}

/// #1065: a roll back whose record could not follow its link still moves the CLI copy, since
/// the link already starts the release it went back to.
#[test]
fn a_rollback_whose_record_lags_still_switches_the_cli_copy() {
    let mut fixture = committed_new();
    let paths = with_cli(&mut fixture);
    publish_cli_as(&fixture, NEW);
    fixture.stop_at.set(Some(Step::RolledBack));
    let (mut cli, server) = UnixStream::pair().unwrap();
    let played = ready_server(server);
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    rollback_running(
        &releases,
        &fixture.hooks(),
        &mut cli,
        Instant::now() + ROLLBACK_LIMIT,
    )
    .unwrap();
    drop(releases);
    assert_eq!(played.join().unwrap()[1], "GO");
    assert_eq!(fixture.linked(), OLD);
    assert_eq!(
        fixture.installed().current,
        NEW,
        "the record did not follow"
    );
    assert_cli_follows_current(&fixture, &paths);
}

/// #1065 review P2-1: the server freezes its input from READY until GO, so a roll back whose
/// record lags publishes the command only after GO. The label hook runs inside that publish
/// and waits for the server side to have read GO; a publish before GO would never see it.
#[test]
fn a_lagging_rollback_publishes_the_cli_copy_after_go() {
    let (went, gone) = std::sync::mpsc::channel::<()>();
    let mut fixture = committed_new();
    let paths = with_cli(&mut fixture);
    publish_cli_as(&fixture, NEW);
    fixture.stop_at.set(Some(Step::RolledBack));
    let (mut cli, server) = UnixStream::pair().unwrap();
    let played = std::thread::spawn(move || {
        let lines = ready_server(server).join().unwrap();
        if lines[1] == "GO" {
            went.send(()).unwrap();
        }
        lines
    });
    let labelled = Rc::new(Cell::new(0_u32));
    let seen = Rc::clone(&labelled);
    let mut hooks = fixture.hooks();
    hooks.label_cli = Box::new(move |_| {
        seen.set(seen.get() + 1);
        gone.recv_timeout(ROLLBACK_LIMIT)
            .map_err(|_| io::Error::other("the command was published before GO"))
    });
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    rollback_running(&releases, &hooks, &mut cli, Instant::now() + ROLLBACK_LIMIT).unwrap();
    drop(releases);
    assert_eq!(played.join().unwrap()[1], "GO");
    assert_eq!(
        labelled.get(),
        1,
        "the publish staged and labelled one copy"
    );
    assert_cli_follows_current(&fixture, &paths);
}

/// #1065: finishing a roll back that stopped half way republishes the CLI copy from the
/// release the link starts, in case the roll back died before its own publish.
#[test]
fn reconciling_a_half_flip_switches_the_cli_copy() {
    let mut fixture = committed_new();
    let paths = with_cli(&mut fixture);
    publish_cli_as(&fixture, NEW);
    std::fs::remove_file(fixture.releases().join(CURRENT_LINK)).unwrap();
    symlink(OLD, fixture.releases().join(CURRENT_LINK)).unwrap();
    let releases = Releases::open_locked(&fixture.layout).unwrap();
    assert!(reconcile_half_flip(&releases, &fixture.hooks(), OLD).unwrap());
    drop(releases);
    assert_eq!(fixture.installed().current, OLD);
    assert_cli_follows_current(&fixture, &paths);
}
