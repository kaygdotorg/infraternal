//! Unit checks for root's release records: parsing refuses anything the helper never
//! writes, and the writer leaves a 0644 file and no temporary file behind (D436, #892).
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use std::os::unix::fs::DirBuilderExt;

/// A fresh private scratch folder for one test, removed on drop.
struct Scratch(std::path::PathBuf);
impl Scratch {
    /// Create a fresh private folder tagged `tag`.
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "release-installed-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }

    /// The folder, opened as a directory handle.
    fn open(&self) -> File {
        File::open(&self.0).unwrap()
    }
}
impl Drop for Scratch {
    /// Remove the folder and everything in it.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// This process's effective uid, the owner of everything the tests create.
fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// A valid record on the edge channel.
fn record() -> Installed {
    Installed {
        current: "edge-20261201T000000Z".to_owned(),
        previous: Some("edge-20261101T000000Z".to_owned()),
        trial: None,
        channel: "edge".to_owned(),
    }
}

/// A written record reads back equal, is exactly 0644, and leaves no temporary file.
#[test]
fn installed_round_trips_through_the_atomic_writer() {
    let scratch = Scratch::new("round");
    let dir = scratch.open();
    write_json(&dir, INSTALLED_FILE, &record()).unwrap();
    assert_eq!(read_installed(&dir, me()).unwrap(), Some(record()));
    let metadata = std::fs::metadata(scratch.0.join(INSTALLED_FILE)).unwrap();
    assert_eq!(
        metadata.mode() & 0o7777,
        RECORD_MODE,
        "fchmod sets 0644 whatever the umask"
    );
    let left: Vec<_> = std::fs::read_dir(&scratch.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        left,
        vec![std::ffi::OsString::from(INSTALLED_FILE)],
        "no temp file left"
    );
}

/// Before seeding there is no record, which is not an error.
#[test]
fn missing_record_reads_as_none() {
    let scratch = Scratch::new("missing");
    assert_eq!(read_installed(&scratch.open(), me()).unwrap(), None);
}

/// A record owned by someone else, or a link in its place, is never trusted.
#[test]
fn record_of_another_owner_or_a_link_is_refused() {
    let scratch = Scratch::new("owner");
    let dir = scratch.open();
    write_json(&dir, INSTALLED_FILE, &record()).unwrap();
    assert!(read_installed(&dir, me() + 1).is_err(), "wrong owner");
    std::fs::rename(scratch.0.join(INSTALLED_FILE), scratch.0.join("real")).unwrap();
    std::os::unix::fs::symlink("real", scratch.0.join(INSTALLED_FILE)).unwrap();
    assert!(
        read_installed(&dir, me()).is_err(),
        "a link is never followed"
    );
}

/// A second hard link or a record over the size cap is refused.
#[test]
fn hard_linked_or_oversized_record_is_refused() {
    let scratch = Scratch::new("shape");
    let dir = scratch.open();
    write_json(&dir, INSTALLED_FILE, &record()).unwrap();
    std::fs::hard_link(scratch.0.join(INSTALLED_FILE), scratch.0.join("second")).unwrap();
    assert!(read_installed(&dir, me()).is_err(), "two links");
    std::fs::remove_file(scratch.0.join("second")).unwrap();
    let big = vec![b' '; usize::try_from(MAX_RECORD).unwrap() + 1];
    write_record(&dir, INSTALLED_FILE, &big).unwrap();
    assert!(read_installed(&dir, me()).is_err(), "over the size cap");
}

/// Parsing refuses bad versions, unknown channels, overlaps and unknown fields.
#[test]
fn parse_refuses_bad_versions_channels_and_fields() {
    let good = serde_json::to_vec(&record()).unwrap();
    assert!(Installed::parse(&good).is_ok());
    let mut bad = record();
    bad.current = "../x".to_owned();
    assert!(bad.validate().is_err());
    let mut bad = record();
    bad.channel = "nightly".to_owned();
    assert!(bad.validate().is_err());
    let mut bad = record();
    bad.trial = Some(bad.current.clone());
    assert!(bad.validate().is_err());
    let extra = br#"{"current":"1.2.3","previous":null,"trial":null,"channel":"stable","x":1}"#;
    assert!(
        Installed::parse(extra).is_err(),
        "unknown fields are refused"
    );
}

/// Requests need a plain id and a release name; a broken one still yields its id.
#[test]
fn request_parse_checks_id_and_version() {
    let ok = br#"{"id":"a-1","op":"stage","version":"edge-20261201T000000Z"}"#;
    let request = Request::parse(ok).unwrap();
    assert_eq!(request.op, Op::Stage);
    let bad_id = br#"{"id":"a/1","op":"commit","version":"1.2.3"}"#;
    assert!(Request::parse(bad_id).is_err());
    assert_eq!(Request::salvage_id(bad_id), None);
    let bad_version = br#"{"id":"a-2","op":"abort","version":"latest"}"#;
    assert!(Request::parse(bad_version).is_err());
    assert_eq!(Request::salvage_id(bad_version).as_deref(), Some("a-2"));
    let bad_op = br#"{"id":"a-3","op":"rollback","version":"1.2.3"}"#;
    assert!(Request::parse(bad_op).is_err(), "rollback is root CLI only");
}

/// `result.json` is exactly `{id, outcome, error}` with lowercase outcomes.
#[test]
fn answer_encodes_the_documented_shape() {
    let answer = Answer {
        id: "a-1".to_owned(),
        outcome: Verdict::Refused,
        error: Some("a trial is open".to_owned()),
    };
    let text = serde_json::to_string(&answer).unwrap();
    assert_eq!(
        text,
        r#"{"id":"a-1","outcome":"refused","error":"a trial is open"}"#
    );
    assert_eq!(Answer::parse(text.as_bytes()).unwrap(), answer);
}
