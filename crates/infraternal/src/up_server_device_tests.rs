//! Tests for the server's own computer as a device (#901 G2, own-device paper §10.2).

#![allow(clippy::unwrap_used, reason = "a test fails loudly on any setup error")]

use super::{
    Ended, Facts, Person, Skip, State, classify, device_origin, drive, read_end, read_facts_owned,
    settle,
};
use crate::up_link::LinkEndKind;
use std::io;

/// Only an explicit, usable HTTPS origin reaches `up`, in the roster's canonical form; an
/// unspecified address or a missing origin skips the device (#901 own-device paper §4.4).
#[test]
fn only_an_explicit_canonical_origin_reaches_up() {
    // Missing: the listener's origin is never a fallback.
    assert_eq!(device_origin(None), Err(Skip::NoOrigin));
    // Valid: canonical form, the port kept because it isn't 443.
    assert_eq!(
        device_origin(Some("https://Example.ORG:8443/")),
        Ok("https://example.org:8443".to_owned())
    );
    assert_eq!(
        device_origin(Some("https://example.org:443")),
        Ok("https://example.org".to_owned())
    );
    // Unspecified addresses name no computer.
    assert_eq!(device_origin(Some("https://0.0.0.0")), Err(Skip::NoOrigin));
    assert_eq!(device_origin(Some("https://[::]")), Err(Skip::NoOrigin));
    assert_eq!(
        device_origin(Some("https://0.0.0.0:8443")),
        Err(Skip::NoOrigin)
    );
    // Not HTTPS, or not an origin.
    assert_eq!(
        device_origin(Some("http://example.org")),
        Err(Skip::NoOrigin)
    );
    assert_eq!(
        device_origin(Some("https://example.org/app")),
        Err(Skip::NoOrigin)
    );
    assert_eq!(device_origin(Some("")), Err(Skip::NoOrigin));
}

/// Each install state maps to what a re-run does (#901 own-device paper §4.6 "Install states").
#[test]
fn install_states_follow_the_journal_and_the_service() {
    let healthy = Facts {
        settling: false,
        journal: true,
        committed: true,
        installed: true,
        enrolled: true,
        elsewhere: false,
        foreign: false,
        packaged: false,
        active: true,
    };
    assert_eq!(classify(healthy), Some(State::Joined));
    assert_eq!(
        classify(Facts {
            active: false,
            ..healthy
        }),
        Some(State::Unhealthy)
    );
    assert_eq!(
        classify(Facts {
            enrolled: false,
            ..healthy
        }),
        Some(State::Unhealthy)
    );
    // An unfinished install, or nothing at all: `up` runs and settles it.
    assert_eq!(
        classify(Facts {
            committed: false,
            ..healthy
        }),
        None
    );
    assert_eq!(classify(Facts::default()), None);
    // Enrolled with another server: never joined, whatever the service says (#901).
    assert_eq!(
        classify(Facts {
            enrolled: false,
            elsewhere: true,
            ..healthy
        }),
        Some(State::OtherServer)
    );
    assert_eq!(State::OtherServer.code(), "other_server");
    assert!(
        !State::OtherServer
            .text(Some("https://a.example"))
            .contains("is now a device of this server")
    );
    // Without a journal, in `up`'s preflight order (D545): an install `up` would print
    // commands for comes before a packaged unit, which comes after those commands ran.
    let unrecorded = Facts {
        installed: true,
        ..Facts::default()
    };
    assert_eq!(
        classify(Facts {
            packaged: true,
            foreign: true,
            ..unrecorded
        }),
        Some(State::Foreign)
    );
    assert_eq!(
        classify(Facts {
            packaged: true,
            ..unrecorded
        }),
        Some(State::PackagedAgent)
    );
    assert_eq!(State::Foreign.code(), "foreign");
    assert_eq!(State::PackagedAgent.code(), "packaged_agent");
    // Installed with nothing `up` would print commands for is `up`'s to judge, not foreign.
    assert_eq!(classify(unrecorded), None);
}

/// A settle marker sends every state to `up`'s root recovery, even one that would otherwise
/// read as joined, unhealthy or foreign (#901 own-device paper §4.6).
#[test]
fn a_settle_marker_always_goes_to_up() {
    let marked = Facts {
        settling: true,
        ..Facts::default()
    };
    // No journal, identity in the agent folder, and `up` would print commands for it: a
    // cut-off install, which the marker sends to `up` before it can read as foreign.
    let cut_off = Facts {
        installed: true,
        enrolled: true,
        foreign: true,
        ..marked
    };
    assert_eq!(classify(cut_off), None);
    assert_eq!(
        classify(Facts {
            settling: false,
            ..cut_off
        }),
        Some(State::Foreign)
    );
    let committed = Facts {
        journal: true,
        committed: true,
        active: true,
        ..cut_off
    };
    assert_eq!(classify(committed), None);
    assert_eq!(classify(marked), None);
}

/// Write slice a's settle marker as slice a does: the 32-byte digest of the keys it bound.
fn mark_settling(root: &std::path::Path) {
    use crate::up_link_helper::{JOIN_DATA, SETTLING};
    let join = root.join(JOIN_DATA.trim_start_matches('/'));
    std::fs::create_dir_all(&join).unwrap();
    crate::up_link_helper::write_marker(&join, &[7_u8; 32]);
    assert!(join.join(SETTLING).exists());
}

/// The no-journal fixture on disk: a marker and an identity in the agent folder read as
/// "run up", never as foreign. The marker is read first, so nothing else is looked at.
#[test]
fn a_marked_root_with_an_installed_identity_runs_up() {
    let root = PrivateRoot::new();
    root.folders("var/lib/infraternal/agent/node-identity");
    mark_settling(&root.0);
    let facts = facts_of(&root.0, || panic!("a marked root asks nothing else")).unwrap();
    assert!(facts.settling);
    assert_eq!(settle(&Ok(facts)), None);
}

/// A journal that can't be read (here: open to other accounts' reads, so invalid) is its own
/// state, never foreign; with the marker beside it, the marker wins and `up` runs (#901).
#[test]
fn an_unreadable_journal_is_never_foreign_and_a_marker_still_wins() {
    let root = PrivateRoot::new();
    root.folders("var/lib/infraternal/agent/node-identity");
    shared_file(&root.0.join(".infraternal-up.journal"), b"not a journal");
    let unread = facts_of(&root.0, || true);
    assert!(unread.is_err());
    assert_eq!(settle(&unread), Some(State::Unreadable));
    assert_eq!(State::Unreadable.code(), "unreadable");
    assert!(
        !State::Unreadable
            .text(Some("https://a.example"))
            .contains("uninstall")
    );
    mark_settling(&root.0);
    assert_eq!(settle(&facts_of(&root.0, || true)), None);
}

/// A private journal (this test's own regular file, 0600, as `up` writes it) passes every
/// check on the file itself, so these fixtures reach the record parser: an empty one is "no
/// records", which leaves the agent folder beside it foreign, and one whose records don't
/// parse is unreadable, never foreign, with nothing printed above its line (#901).
#[test]
fn a_malformed_private_journal_is_unreadable_never_foreign() {
    let owner = nix::unistd::geteuid().as_raw();
    let root = PrivateRoot::new();
    root.folders("var/lib/infraternal/agent/node-identity");
    let journal = root.0.join(".infraternal-up.journal");
    private_file(&journal, b"");
    assert_eq!(settle(&facts_of(&root.0, || true)), Some(State::Foreign));
    let malformed: [&[u8]; 3] = [b"not a journal\n", b"{}\n", b"not a journal"];
    for bytes in malformed {
        private_file(&journal, bytes);
        let unread = facts_of(&root.0, || true);
        assert!(unread.is_err(), "{bytes:?}");
        assert_eq!(settle(&unread), Some(State::Unreadable), "{bytes:?}");
        assert_eq!(
            super::opening(&root.0, owner, ORIGIN, || true),
            (Some(State::Unreadable), None),
            "{bytes:?}"
        );
    }
}

/// Write `bytes` to `path` with mode 0600 whatever the umask: a private file of this test's
/// account, as `up` writes its journal.
fn private_file(path: &std::path::Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Makes one wrong kind of journal at the given path.
type MakeJournal = fn(&std::path::Path);

/// A journal path of the wrong kind is unreadable, never "no records": a directory, a
/// symlink (even to a real file), and a file that isn't a private regular file, empty or not,
/// beside an installed agent folder (#901). The folders are this test's own and
/// closed to other accounts' writes, so with the journal check removed the agent folder would
/// read as foreign: only the journal makes these unreadable.
#[test]
fn a_journal_of_the_wrong_kind_is_unreadable_never_foreign() {
    let cases: [(&str, MakeJournal); 4] = [
        ("directory", |journal| std::fs::create_dir(journal).unwrap()),
        ("symlink", |journal| {
            let target = journal.with_extension("target");
            std::fs::write(&target, b"").unwrap();
            std::os::unix::fs::symlink(&target, journal).unwrap();
        }),
        ("empty file", |journal| shared_file(journal, b"")),
        ("file", |journal| shared_file(journal, b"{}\n")),
    ];
    for (kind, make) in cases {
        let root = PrivateRoot::new();
        root.folders("var/lib/infraternal/agent/node-identity");
        make(&root.0.join(".infraternal-up.journal"));
        assert_eq!(
            settle(&facts_of(&root.0, || true)),
            Some(State::Unreadable),
            "{kind}"
        );
    }
}

/// After `up` refused an install it didn't make, a finding `up` could only name, with no
/// command, is its own state: its line never points at commands above, and its code differs
/// from the foreign one. A finding with commands stays foreign, and one that can't be read is
/// unreadable (#901).
#[test]
fn a_name_only_refusal_is_its_own_state_with_no_commands_above() {
    use super::super::install::{Unmade, manual::Rerun, unmade_now};
    let owner = nix::unistd::geteuid().as_raw();
    // A name `up` can only show, escaped, with no command.
    let root = PrivateRoot::new();
    let base = root.folders("var/lib/infraternal");
    std::fs::write(base.join("x\nsudo id #"), "").unwrap();
    assert_eq!(
        unmade_now(&root.0, owner, Rerun::StartOver).unwrap(),
        Unmade::Named
    );
    assert_eq!(
        super::foreign_end(&unmade_now(&root.0, owner, Rerun::StartOver)),
        State::ForeignNamed
    );
    // An agent folder `up` prints its commands for.
    let root = PrivateRoot::new();
    root.folders("var/lib/infraternal/agent/node-identity");
    assert!(matches!(
        unmade_now(&root.0, owner, Rerun::StartOver).unwrap(),
        Unmade::Commands(_)
    ));
    assert_eq!(
        super::foreign_end(&unmade_now(&root.0, owner, Rerun::StartOver)),
        State::ForeignSettle
    );
    // A look that finds nothing to act on disagrees with `up`'s refusal: never "the commands
    // above", but the line that says to run `up` here (#901).
    assert_eq!(super::foreign_end(&Ok(Unmade::Nothing)), State::Unreadable);
    assert!(
        !State::Unreadable
            .text(Some(ORIGIN))
            .contains("commands above")
    );
    assert_eq!(
        super::foreign_end(&Err(io::Error::other("unreadable"))),
        State::Unreadable
    );
    assert_eq!(State::ForeignNamed.code(), "foreign_named");
    assert_ne!(State::ForeignNamed.code(), State::ForeignSettle.code());
    let text = State::ForeignNamed.text(Some(ORIGIN));
    assert!(!text.contains("commands above"), "{text}");
    assert!(
        text.ends_with(&format!("run sudo infraternal up {ORIGIN} --start-over.")),
        "{text}"
    );
}

/// A name in the agent's base that holds a control character can't be printed as a command
/// (#901): `up` names it, escaped, with no command. `server init` prints
/// nothing read from disk for it and hands over no commands: the facts are unreadable, and its
/// line names only the server's address, so `up` is the one that shows the name, escaped.
#[test]
fn a_name_with_a_control_character_is_unreadable_and_never_printed() {
    for name in ["x\nsudo id #", "x\rsudo id #", "x\u{1b}[2Ky"] {
        let root = PrivateRoot::new();
        // Trusted folders, so only the name makes the facts unreadable.
        let base = root.folders("var/lib/infraternal");
        std::fs::write(base.join(name), "").unwrap();
        let state = settle(&facts_of(&root.0, || true));
        assert_eq!(state, Some(State::Unreadable), "{name:?}");
        let text = State::Unreadable.text(Some(ORIGIN));
        assert!(!text.chars().any(char::is_control), "{text:?}");
    }
}

/// The canonical origin these tests read facts for.
const ORIGIN: &str = "https://server.example.org";

/// Facts come from the files `up` writes; a fresh root has none of them.
#[test]
fn facts_on_a_fresh_root_say_nothing_is_installed() {
    let root = PrivateRoot::new();
    let facts = facts_of(&root.0, || panic!("nothing installed, nothing to ask")).unwrap();
    assert_eq!(facts, Facts::default());
    root.folders("var/lib/infraternal/agent/node-identity");
    let facts = facts_of(&root.0, || true).unwrap();
    // Without a committed install the enrollment is never read.
    assert!(facts.installed && !facts.enrolled && facts.active && !facts.journal);
    assert_eq!(classify(facts), Some(State::Foreign));
}

/// The data folder as `server init --system` leaves it, before the server's own device is
/// added: the installer paths listed here by hand, each taken from its constant
/// (`install_units`, `tls_sync`, the mesh firewall policy) so a moved path moves here too.
/// A new install path is not in this fixture until it is added. They are the server's data
/// with its update request folder, the release image, web build and record, the certificate
/// copy and the firewall policy, then the modes install gives the top entries.
/// Nothing here is an agent install, so the facts say nothing is installed and `up` has to
/// run (#1060). The other fixtures in this file never made `releases/` or `tls/`, which is
/// why a scan list without them passed every test while every real server skipped its own
/// device.
#[test]
fn a_fresh_server_init_layout_reads_as_nothing_installed() {
    use crate::install::units;
    use std::os::unix::fs::PermissionsExt as _;
    let root = PrivateRoot::new();
    let under = |path: &str| path.trim_start_matches('/').to_owned();
    let request = std::path::Path::new(units::RELEASE_REQUEST)
        .parent()
        .unwrap();
    for folder in [
        units::SERVER_DATA,
        request.to_str().unwrap(),
        units::CURRENT_WEB,
        units::TLS_DIR,
        crate::tls_sync::DEFAULT_DESTINATION,
    ] {
        root.folders(&under(folder));
    }
    for file in [
        units::ROOT_IMAGE,
        units::INSTALLED_RECORD,
        infraternal_plugin_mesh::host_firewall::SERVER_POLICY_PATH,
    ] {
        let path = root.0.join(under(file));
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // Last, since `folders` gives each folder on the way 0755.
    for (folder, mode) in [(units::SERVER_DATA, 0o700), (units::TLS_DIR, 0o750)] {
        let path = root.0.join(under(folder));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let facts = facts_of(&root.0, || panic!("nothing installed, nothing to ask")).unwrap();
    assert_eq!(facts, Facts::default());
    assert_eq!(classify(facts), None);
    // And `server init` prints nothing above a line it doesn't end with.
    let owner = nix::unistd::geteuid().as_raw();
    assert_eq!(
        super::opening(&root.0, owner, ORIGIN, || true),
        (None, None)
    );
}

/// A private filesystem root for one test, removed when it ends.
struct PrivateRoot(std::path::PathBuf);

impl PrivateRoot {
    /// Make a new 0700 folder under the temporary folder.
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt as _;
        let root = std::env::temp_dir().join(format!("g2-device-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        Self(root)
    }
}

impl PrivateRoot {
    /// Make each folder of `relative` under the root, mode 0755 whatever the umask, so every
    /// one passes `up`'s check that only its owner can change it. The last folder's path.
    fn folders(&self, relative: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let mut folder = self.0.clone();
        for part in std::path::Path::new(relative) {
            folder.push(part);
            if !folder.exists() {
                std::fs::create_dir(&folder).unwrap();
            }
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        folder
    }
}

impl Drop for PrivateRoot {
    /// Leave nothing behind.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The facts `server init` reads under `root`, checked against this test's own account the
/// way production checks them against root. A fixture then fails only the check its test
/// means to trip, never the owner check on every folder (that would hide the journal and
/// name checks behind it, #901).
fn facts_of(root: &std::path::Path, active: impl FnOnce() -> bool) -> io::Result<Facts> {
    read_facts_owned(root, nix::unistd::geteuid().as_raw(), ORIGIN, active)
}

/// Write `bytes` to `path` with mode 0644 whatever the umask: other accounts may read it, so
/// it is never a private journal.
fn shared_file(path: &std::path::Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// `up --json`'s result says how the run ended; only its codes are read.
#[test]
fn a_child_up_result_is_read_by_its_codes() {
    assert_eq!(read_end(true, br#"{"ok":true,"data":{}}"#), Ended::Joined);
    for (code, kind) in [
        ("expired", LinkEndKind::Expired),
        ("commit_unknown", LinkEndKind::CommitUnknown),
        ("ended", LinkEndKind::Ended),
    ] {
        let result = format!(r#"{{"ok":false,"message":"m","data":{{"link":"{code}"}}}}"#);
        assert_eq!(read_end(false, result.as_bytes()), Ended::Link(kind));
    }
    assert_eq!(
        read_end(
            false,
            br#"{"ok":false,"message":"m","data":{"link":"start_over"}}"#
        ),
        Ended::StartOver
    );
    let foreign = format!(
        r#"{{"ok":false,"message":"m","data":{{"link":"{}"}}}}"#,
        crate::up_link::LinkRefusal::ForeignAgentFolder.as_str()
    );
    assert_eq!(read_end(false, foreign.as_bytes()), Ended::ForeignAgent);
    // Every refusal for which `up` printed the commands for an install it didn't make is
    // foreign too (D545).
    for refusal in [
        crate::up_link::LinkRefusal::AgentInstalled,
        crate::up_link::LinkRefusal::UnknownAgentUnit,
    ] {
        let result = format!(
            r#"{{"ok":false,"message":"m","data":{{"link":"{}"}}}}"#,
            refusal.as_str()
        );
        assert_eq!(read_end(false, result.as_bytes()), Ended::ForeignAgent);
    }
    // A running service is `up`'s to explain: its message carries the stop.
    let running = format!(
        r#"{{"ok":false,"message":"m","data":{{"link":"{}"}}}}"#,
        crate::up_link::LinkRefusal::AgentRunning.as_str()
    );
    assert_eq!(
        read_end(false, running.as_bytes()),
        Ended::Other("m".to_owned())
    );
    assert_eq!(
        read_end(
            false,
            br#"{"ok":false,"message":"Could not reach the server.","data":{}}"#
        ),
        Ended::Other("Could not reach the server.".to_owned())
    );
    // A server that has not set up device connections is its own typed end, never read
    // from `up`'s message text.
    assert_eq!(
        read_end(
            false,
            br#"{"ok":false,"message":"Your server isn't ready to add devices yet.","data":{"device_connections":"not_ready"}}"#
        ),
        Ended::ServerNotReady
    );
    assert_eq!(
        read_end(
            false,
            br#"{"ok":false,"message":"m","data":{"device_connections":"something_else"}}"#
        ),
        Ended::Other("m".to_owned())
    );
    // A success status with an unreadable result is not a join.
    assert!(matches!(read_end(true, b"not json"), Ended::Other(_)));
}

/// A result that contradicts itself is never a join nor a link end: `ok: true` beside a
/// `data.link` end, a success exit beside one, a success exit with `ok: false` or no `ok`,
/// and a failure exit that says `ok: true`. Each is an unknown end (#901).
#[test]
fn a_contradictory_up_result_is_an_unknown_end() {
    let contradictory = super::CONTRADICTORY_END.to_owned();
    let both: [(bool, &[u8]); 7] = [
        (true, br#"{"ok":true,"data":{"link":"start_over"}}"#),
        (false, br#"{"ok":true,"data":{"link":"expired"}}"#),
        (
            true,
            br#"{"ok":false,"message":"m","data":{"link":"expired"}}"#,
        ),
        (
            true,
            br#"{"ok":true,"data":{"device_connections":"not_ready"}}"#,
        ),
        (
            true,
            br#"{"ok":true,"data":{"device_connections":"something_else"}}"#,
        ),
        (
            false,
            br#"{"ok":true,"data":{"device_connections":"something_else"}}"#,
        ),
        (
            false,
            br#"{"ok":false,"message":"m","data":{"link":"expired","device_connections":"not_ready"}}"#,
        ),
    ];
    for (success, result) in both {
        assert_eq!(
            read_end(success, result),
            Ended::Other(contradictory.clone())
        );
    }
    let halves: [(bool, &[u8]); 3] = [
        (true, br#"{"ok":false,"message":"m","data":{}}"#),
        (true, br#"{"message":"m","data":{}}"#),
        (false, br#"{"ok":true,"message":"m","data":{}}"#),
    ];
    for (success, result) in halves {
        assert_eq!(read_end(success, result), Ended::Other("m".to_owned()));
    }
    // An unknown link code stays unknown, with `up`'s own message.
    assert_eq!(
        read_end(
            false,
            br#"{"ok":false,"message":"m","data":{"link":"a_code_from_later"}}"#
        ),
        Ended::Other("m".to_owned())
    );
}

/// An unknown end never reads as joined from the disk, even when the disk shows a joined,
/// healthy install: only `up`'s own result says the join finished now. A state the disk
/// settles otherwise is still reported (#901).
#[test]
fn an_unknown_end_is_never_joined_from_the_disk() {
    let joined = Facts {
        settling: false,
        journal: true,
        committed: true,
        installed: true,
        enrolled: true,
        elsewhere: false,
        foreign: false,
        packaged: false,
        active: true,
    };
    assert_eq!(classify(joined), Some(State::Joined));
    let mut person = Script {
        enters: 1,
        shown: Vec::new(),
    };
    let state = drive(
        &mut person,
        || Ok(Ended::Other("m".to_owned())),
        || Ok((joined, None)),
    );
    assert_eq!(state, State::Pending);
    let mut person = Script {
        enters: 1,
        shown: Vec::new(),
    };
    let state = drive(
        &mut person,
        || Ok(Ended::Other("m".to_owned())),
        || {
            Ok((
                Facts {
                    active: false,
                    ..joined
                },
                None,
            ))
        },
    );
    assert_eq!(state, State::Unhealthy);
}

/// A person who presses Enter a given number of times, and what they were shown.
struct Script {
    enters: usize,
    shown: Vec<String>,
}

impl Person for Script {
    fn enter(&mut self, line: &str) -> bool {
        self.shown.push(line.to_owned());
        if self.enters == 0 {
            return false;
        }
        self.enters -= 1;
        true
    }

    fn say(&mut self, line: &str) {
        self.shown.push(line.to_owned());
    }
}

/// No request is made before Enter; a closed terminal leaves the device pending.
#[test]
fn no_request_starts_before_enter() {
    let mut person = Script {
        enters: 0,
        shown: Vec::new(),
    };
    let state = drive(
        &mut person,
        || panic!("no up before Enter"),
        || Ok((Facts::default(), None)),
    );
    assert_eq!(state, State::Pending);
    assert_eq!(
        person.shown,
        ["When setup asks for this computer, press Enter here."]
    );
}

/// An ended request asks for Enter again, and the next Enter runs a new `up`.
#[test]
fn an_expired_link_asks_for_enter_and_runs_up_again() {
    let mut person = Script {
        enters: 2,
        shown: Vec::new(),
    };
    let mut runs = vec![Ended::Joined, Ended::Link(LinkEndKind::Expired)];
    let joined = Facts {
        settling: false,
        journal: true,
        committed: true,
        installed: true,
        enrolled: true,
        elsewhere: false,
        foreign: false,
        packaged: false,
        active: true,
    };
    let state = drive(
        &mut person,
        || Ok(runs.pop().unwrap()),
        || Ok((joined, None)),
    );
    assert_eq!(state, State::Joined);
    assert!(runs.is_empty(), "two Enters, two up runs");
    assert_eq!(
        person.shown[1],
        "This link expired. Press Enter for a new one."
    );
}

/// A server whose device connections are not set up yet does not end the step: it says to
/// finish "Set up device connections" in the browser and waits for Enter again (#1073).
#[test]
fn a_server_not_ready_asks_for_the_browser_step_and_waits_for_enter() {
    let joined = Facts {
        settling: false,
        journal: true,
        committed: true,
        installed: true,
        enrolled: true,
        elsewhere: false,
        foreign: false,
        packaged: false,
        active: true,
    };
    let mut person = Script {
        enters: 2,
        shown: Vec::new(),
    };
    let mut runs = vec![Ended::Joined, Ended::ServerNotReady];
    let state = drive(
        &mut person,
        || Ok(runs.pop().unwrap()),
        || Ok((joined, None)),
    );
    assert_eq!(state, State::Joined);
    assert!(runs.is_empty(), "two Enters, two up runs");
    assert_eq!(
        person.shown,
        [
            "When setup asks for this computer, press Enter here.",
            "Your server isn't ready to add devices yet. In the browser, finish \"Set up device connections\", then press Enter here.",
        ]
    );
}

/// Closing the terminal after the not-ready prompt leaves the device pending without
/// running `up` a second time (#1073).
#[test]
fn eof_after_server_not_ready_returns_pending() {
    let mut person = Script {
        enters: 1,
        shown: Vec::new(),
    };
    let mut runs = 0;
    let state = drive(
        &mut person,
        || {
            runs += 1;
            Ok(Ended::ServerNotReady)
        },
        || Ok((Facts::default(), None)),
    );
    assert_eq!(state, State::Pending);
    assert_eq!(runs, 1);
    assert_eq!(
        person.shown,
        [
            "When setup asks for this computer, press Enter here.",
            "Your server isn't ready to add devices yet. In the browser, finish \"Set up device connections\", then press Enter here.",
        ]
    );
}

/// After a signature the person hears the approval may already have gone through, before
/// any new request (#901 own-device paper §4.6, slice a's `CommitUnknown`).
#[test]
fn a_signed_link_says_the_approval_may_have_gone_through() {
    let mut person = Script {
        enters: 1,
        shown: Vec::new(),
    };
    let state = drive(
        &mut person,
        || Ok(Ended::Link(LinkEndKind::CommitUnknown)),
        || Ok((Facts::default(), None)),
    );
    assert_eq!(state, State::Pending);
    assert_eq!(
        person.shown[1..],
        [
            "This device's approval may already have gone through. Check Devices on the server before you approve it again.",
            "Press Enter to try again.",
        ]
    );
}

/// A start-over is reported, never done: no second `up` runs.
#[test]
fn a_start_over_is_reported_and_never_run() {
    let mut person = Script {
        enters: 5,
        shown: Vec::new(),
    };
    let mut runs = 0;
    let state = drive(
        &mut person,
        || {
            runs += 1;
            Ok(Ended::StartOver)
        },
        || Ok((Facts::default(), None)),
    );
    assert_eq!(state, State::StartOver);
    assert_eq!(runs, 1);
}

/// `up`'s refusal to start over on a finished install is read as its own state, never an
/// unknown end, and reported without running `up` again (#901).
#[test]
fn an_installed_start_over_is_its_own_state_and_never_run_again() {
    let result = format!(
        r#"{{"ok":false,"message":"m","data":{{"link":"{}"}}}}"#,
        crate::up_link::LinkRefusal::InstalledStartOver.as_str()
    );
    assert_eq!(
        read_end(false, result.as_bytes()),
        Ended::InstalledStartOver
    );
    let mut person = Script {
        enters: 5,
        shown: Vec::new(),
    };
    let mut runs = 0;
    let state = drive(
        &mut person,
        || {
            runs += 1;
            Ok(Ended::InstalledStartOver)
        },
        || Ok((Facts::default(), None)),
    );
    assert_eq!(state, State::InstalledStartOver);
    assert_eq!(state.code(), "installed_start_over");
    assert_eq!(runs, 1);
}

/// An install `up` refused to change ends as foreign, whose line says to run the commands `up`
/// printed above, then `up --start-over`, as those commands say (#901);
/// nothing runs `up` again (#901, D545). With the marker kept, the facts alone would only
/// say "run up". The `--json` state is the same `foreign`.
#[test]
fn a_refused_agent_folder_is_foreign_and_never_moved_or_retried() {
    let mut person = Script {
        enters: 5,
        shown: Vec::new(),
    };
    let mut runs = 0;
    let state = drive(
        &mut person,
        || {
            runs += 1;
            Ok(Ended::ForeignAgent)
        },
        || {
            Ok((
                Facts {
                    settling: true,
                    ..Facts::default()
                },
                None,
            ))
        },
    );
    assert_eq!(state, State::ForeignSettle);
    assert_eq!(state.code(), "foreign");
    assert_eq!(runs, 1);
    let text = State::ForeignSettle.text(Some("https://example.org"));
    assert!(
        text.ends_with("Run the commands above, which keep its keys and any Secrets, then run sudo infraternal up https://example.org --start-over."),
        "{text}"
    );
    // No other flag, and no step of its own: the commands are `up`'s.
    assert_eq!(text.matches("--").count(), 1, "{text}");
    for word in ["uninstall", "rm ", "Remove", "sudo mv", "systemctl"] {
        assert!(!text.contains(word), "{text}");
    }
}

/// A join `up` reports while the service isn't active is not "joined" (#901).
#[test]
fn a_join_without_an_active_service_is_unhealthy() {
    let mut person = Script {
        enters: 1,
        shown: Vec::new(),
    };
    let committed = Facts {
        settling: false,
        journal: true,
        committed: true,
        installed: true,
        enrolled: true,
        elsewhere: false,
        foreign: false,
        packaged: false,
        active: false,
    };
    let state = drive(&mut person, || Ok(Ended::Joined), || Ok((committed, None)));
    assert_eq!(state, State::Unhealthy);
    let mut person = Script {
        enters: 1,
        shown: Vec::new(),
    };
    // Facts that can't be read after a join are unreadable, never joined (#901).
    let state = drive(
        &mut person,
        || Ok(Ended::Joined),
        || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
    );
    assert_eq!(state, State::Unreadable);
}

/// Any other end, including a real unreachable server, shows `up`'s message and ends the
/// step; only the typed server-not-ready end retries (#1073).
#[test]
fn another_end_shows_ups_message_and_reads_the_state() {
    let mut person = Script {
        enters: 1,
        shown: Vec::new(),
    };
    let state = drive(
        &mut person,
        || Ok(Ended::Other("Could not reach the server.".to_owned())),
        || Ok((Facts::default(), None)),
    );
    assert_eq!(state, State::Pending);
    assert_eq!(person.shown[1], "Could not reach the server.");
}

/// An end this doesn't know, over an install `up` didn't make, is foreign from the disk,
/// and setup prints that read's commands itself, right after `up`'s message and above the
/// line that says to run them: the line never points at commands setup didn't print. A
/// foreign read without commands contradicts itself and is unreadable (#901).
#[test]
fn an_unknown_end_over_a_foreign_install_prints_the_commands_it_read() {
    let foreign = Facts {
        foreign: true,
        ..Facts::default()
    };
    assert_eq!(classify(foreign), Some(State::Foreign));
    let mut person = Script {
        enters: 1,
        shown: Vec::new(),
    };
    let state = drive(
        &mut person,
        || Ok(Ended::Other("m".to_owned())),
        || Ok((foreign, Some("sudo mv a b".to_owned()))),
    );
    assert_eq!(state, State::Foreign);
    assert_eq!(person.shown[1..], ["m", "sudo mv a b"]);
    assert!(
        State::Foreign
            .text(Some(ORIGIN))
            .contains("Run the commands above")
    );
    let mut person = Script {
        enters: 1,
        shown: Vec::new(),
    };
    let state = drive(
        &mut person,
        || Ok(Ended::Other("m".to_owned())),
        || Ok((foreign, None)),
    );
    assert_eq!(state, State::Unreadable);
    assert_eq!(person.shown[1..], ["m"]);
}

/// A join `up` refused over an install it didn't make, whatever its refusal named: when
/// setup's own read afterwards finds commands, setup prints them, so "the commands above"
/// are ones it showed (an actionable read after a name-only refusal included); a name-only
/// read or one with nothing to act on prints nothing and never says "commands above" (#901).
#[test]
fn a_foreign_refusal_prints_the_commands_setup_read_itself() {
    use super::super::install::{Unmade, manual::Rerun, unmade_now};
    let owner = nix::unistd::geteuid().as_raw();
    let root = PrivateRoot::new();
    root.folders("var/lib/infraternal/agent/node-identity");
    let finding = unmade_now(&root.0, owner, Rerun::StartOver);
    let Ok(Unmade::Commands(steps)) = &finding else {
        panic!("an agent folder up prints commands for: {finding:?}");
    };
    let mut person = Script {
        enters: 0,
        shown: Vec::new(),
    };
    assert_eq!(
        super::foreign_settle(&mut person, &finding),
        State::ForeignSettle
    );
    assert_eq!(person.shown, std::slice::from_ref(steps));
    for quiet in [
        Ok(Unmade::Named),
        Ok(Unmade::Nothing),
        Err(io::Error::other("unreadable")),
    ] {
        let mut person = Script {
            enters: 0,
            shown: Vec::new(),
        };
        let state = super::foreign_settle(&mut person, &quiet);
        assert!(person.shown.is_empty(), "{quiet:?}");
        assert!(
            !state.text(Some(ORIGIN)).contains("commands above"),
            "{quiet:?}"
        );
    }
}

/// JSON carries the state and a skip's reason, nothing else.
#[test]
fn json_carries_state_codes_only() {
    use serde_json::json;
    assert_eq!(State::Joined.json(), json!({ "state": "joined" }));
    assert_eq!(State::StartOver.json(), json!({ "state": "start_over" }));
    assert_eq!(
        State::Skipped(Skip::Relayed).json(),
        json!({ "state": "skipped", "reason": "relayed" })
    );
    assert_eq!(
        State::Skipped(Skip::NoOrigin).json(),
        json!({ "state": "skipped", "reason": "no_origin" })
    );
}

/// A per-user `server init` ends with the `up` command that will work (#1123): the program
/// it names is one `up` accepts, run without sudo, since `up` as root refuses a program in
/// the person's home; with no such program it names `infraternal up`, which says how to get
/// one.
#[test]
fn a_per_user_server_names_an_up_command_that_works() {
    assert_eq!(
        super::per_user_text(
            Some("https://example.org"),
            Some("/home/person/infraternal")
        ),
        "To open terminals on this computer, run /home/person/infraternal up https://example.org in a terminal here, without sudo: it asks for administrator access itself."
    );
    let fallback = "To open terminals on this computer, run infraternal up https://example.org in a terminal here, without sudo: it checks its own program before it asks for administrator access, and says how to get a fresh copy if it can't use this one.";
    assert_eq!(
        super::per_user_text(Some("https://example.org"), None),
        fallback
    );
    assert_eq!(Skip::PerUser.text(Some("https://example.org")), fallback);
    assert!(!fallback.contains("sudo infraternal"));
}

/// Every line a person reads says "device" or "computer", never host or machine, has no
/// middle dot, and each skip names its own `up <address>` path (TASTE, D469).
#[test]
fn copy_says_device_and_names_the_next_command() {
    let address = Some("https://example.org");
    let skips = [
        Skip::PerUser,
        Skip::NoOrigin,
        Skip::NoTerminal,
        Skip::Relayed,
        Skip::UntrustedProgram,
    ];
    for skip in skips {
        let text = skip.text(address);
        assert!(
            text.contains("infraternal up https://example.org"),
            "{text}"
        );
    }
    // A start-over names the address, as `up` takes it (#901).
    let start_over = State::StartOver.text(address);
    assert!(
        start_over.ends_with("To join it again as a new device, run sudo infraternal up https://example.org --start-over."),
        "{start_over}"
    );
    // No step in Devices: nothing there can remove a device yet (#801 slice c, #1008), and a
    // way out must be one the person can carry out (D545).
    for state in [State::StartOver, State::OtherServer] {
        let text = state.text(address);
        assert!(!text.contains("Devices"), "{text}");
    }
    // The trusted-terminal lines are part of the prompt before Enter (#901).
    // `up` and `server init` print one shared text, slice a's (#901 own-device paper §6.1).
    assert!(crate::up_link::TRUSTED_TERMINAL.contains("a terminal you trust"));
    let states = [
        State::Joined,
        State::Pending,
        State::StartOver,
        State::InstalledStartOver,
        State::Unhealthy,
        State::OtherServer,
        State::Foreign,
        State::ForeignSettle,
        State::ForeignNamed,
        State::PackagedAgent,
        State::Unreadable,
    ];
    // Another tool's unit is the person's call: no command.
    super::super::install::assert_no_command(&State::PackagedAgent.text(address));
    let lines = states
        .iter()
        .map(|state| state.text(address))
        .chain(skips.iter().map(|skip| skip.text(address)));
    for line in lines {
        let lower = line.to_lowercase();
        assert!(
            !lower.contains("host") && !lower.contains("machine"),
            "{line}"
        );
        let middle_dot = char::from_u32(0xB7).unwrap();
        assert!(!line.contains(middle_dot), "{line}");
    }
}

/// The joined line claims no device name: the device keeps none of its own, and one worked
/// out from the host name could differ from the name the server gave it, so the line says
/// where to find it instead (#901).
#[test]
fn the_joined_line_claims_no_device_name() {
    let text = State::Joined.text(Some(ORIGIN));
    assert_eq!(
        text,
        "This computer is now a device of this server; you'll find it in Devices."
    );
}

/// A device of another server is moved here only by `up`'s trusted-copy commands: the
/// uninstall removes `/usr/local/bin/infraternal`, so no step after it looks `infraternal` up
/// on the search path, and both the uninstall and the join run the checked copy by its path.
/// An origin that can't be one shell word ends the list with the line that prints the copy's
/// path; a device the installer gives no copy for gets `up`'s uninstall then Add device
/// (#901).
#[test]
fn another_servers_device_moves_here_only_through_a_checked_copy() {
    let text = State::OtherServer.text(Some(ORIGIN));
    assert!(
        text.contains(r#"sudo "$copy" uninstall --agent --system"#),
        "{text}"
    );
    assert!(
        text.contains(&format!(r#"sudo "$copy" up {ORIGIN}"#)),
        "{text}"
    );
    assert!(!text.contains("sudo infraternal"), "{text}");
    assert!(!text.contains("Devices"), "{text}");
    let unusable = State::OtherServer.text(Some("https://a$(id).example"));
    assert!(
        unusable.contains(r#"sudo "$copy" uninstall --agent --system"#),
        "{unusable}"
    );
    assert!(
        unusable.contains(super::super::TRUSTED_COPY_RUN),
        "{unusable}"
    );
    assert!(!unusable.contains("sudo infraternal"), "{unusable}");
    assert!(!unusable.contains("$(id)"), "{unusable}");
    super::super::TEST_ARCH.set(Some("aarch64"));
    let elsewhere = State::OtherServer.text(Some(ORIGIN));
    super::super::TEST_ARCH.set(None);
    assert!(
        elsewhere.ends_with(super::super::UNINSTALL_THEN_ADD_DEVICE),
        "{elsewhere}"
    );
}

/// An origin valid in a URL but holding shell syntax never reaches a printed command: every
/// line names `<address>` instead, as `up` does for an address that can't be one shell word,
/// and an IPv6 origin is quoted as `up` quotes it (#901).
#[test]
fn a_host_with_shell_characters_is_never_printed_in_a_command() {
    let origin = device_origin(Some("https://a$(id).example")).unwrap();
    assert_eq!(origin, "https://a$(id).example", "the URL parser keeps it");
    let states = [
        State::Joined,
        State::Pending,
        State::StartOver,
        State::InstalledStartOver,
        State::Unhealthy,
        State::OtherServer,
        State::Foreign,
        State::ForeignSettle,
        State::ForeignNamed,
        State::PackagedAgent,
        State::Unreadable,
    ];
    let skips = [
        Skip::PerUser,
        Skip::NoOrigin,
        Skip::NoTerminal,
        Skip::Relayed,
        Skip::UntrustedProgram,
    ];
    let lines = states
        .iter()
        .map(|state| state.text(Some(origin.as_str())))
        .chain(skips.iter().map(|skip| skip.text(Some(origin.as_str()))));
    for line in lines {
        assert!(!line.contains("a$(id)"), "{line}");
    }
    for line in [
        State::Pending.text(Some(origin.as_str())),
        State::Foreign.text(Some(origin.as_str())),
        Skip::NoTerminal.text(Some(origin.as_str())),
    ] {
        assert!(line.contains("sudo infraternal up <address>"), "{line}");
    }
    assert!(
        State::StartOver
            .text(Some(origin.as_str()))
            .contains("sudo infraternal up <address> --start-over"),
    );
    let quoted = State::Pending.text(Some("https://[2001:db8::1]"));
    assert!(
        quoted.contains("sudo infraternal up 'https://[2001:db8::1]' "),
        "{quoted}"
    );
    // No origin at all names the placeholder too.
    assert!(
        Skip::NoOrigin
            .text(None)
            .contains("sudo infraternal up <address>")
    );
}

/// Non-interactive `server init` without `--public-origin` keeps the existing device-skip line
/// and adds one line naming the `--public-origin` flag (#1053, Q12).
#[test]
fn no_origin_skip_text_keeps_existing_line_and_names_public_origin_flag() {
    let text = Skip::NoOrigin.text(None);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text:?}");
    assert_eq!(
        lines[0],
        "This computer was not set up as a device: the server has no public address. Once it has one, run sudo infraternal up <address> in a terminal here."
    );
    let second = lines[1];
    assert!(
        second.contains("--public-origin"),
        "second line must name --public-origin: {second:?}"
    );
}

/// Write a program file at `relative` under `root`, mode `mode` whatever the umask, its
/// folders made by [`PrivateRoot::folders`]. Its path.
fn program_at(root: &PrivateRoot, relative: &str, mode: u32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = root.0.join(relative);
    if let Some(parent) = std::path::Path::new(relative).parent() {
        root.folders(parent.to_str().unwrap());
    }
    std::fs::write(&path, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

/// [`super::up_program`] under `root`, for this test's own account in the place of root, with
/// `/usr/local/bin/infraternal` there and `own` as this process's program.
fn program_under(root: &PrivateRoot, own: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
    super::up_program(
        &root.0,
        &root.0.join("usr/local/bin/infraternal"),
        own,
        nix::unistd::geteuid().as_raw(),
    )
}

/// The real path of `path`, as [`super::up_program`] gives it back.
fn real(path: &std::path::Path) -> std::path::PathBuf {
    std::fs::canonicalize(path).unwrap()
}

/// Setup runs the published `/usr/local/bin/infraternal` as `up` when it is there and proven,
/// by the real path of the image it leads to, the program `sudo infraternal up` finds; its
/// own program only when nothing is published there (#901).
#[test]
fn setup_runs_the_published_program_as_up() {
    let root = PrivateRoot::new();
    let own = program_at(&root, "opt/own/infraternal", 0o755);
    assert_eq!(program_under(&root, Some(own.as_path())), Some(real(&own)));
    let image = program_at(&root, "usr/local/lib/infraternal/infraternal", 0o755);
    root.folders("usr/local/bin");
    std::os::unix::fs::symlink(&image, root.0.join("usr/local/bin/infraternal")).unwrap();
    assert_eq!(
        program_under(&root, Some(own.as_path())),
        Some(real(&image))
    );
    assert_eq!(program_under(&root, None), Some(real(&image)));
}

/// A published `/usr/local/bin/infraternal` another account could change is never run as
/// root, nor passed over for setup's own program: the image group or others may write, one
/// in a folder they may write, a plain file they may write, and a link out of the root all
/// skip the device as an untrusted program (#901).
#[test]
fn setup_never_runs_a_published_program_another_account_can_change() {
    use std::os::unix::fs::PermissionsExt as _;
    // The image itself is writable by its group.
    let root = PrivateRoot::new();
    let own = program_at(&root, "opt/own/infraternal", 0o755);
    let image = program_at(&root, "usr/local/lib/infraternal/infraternal", 0o775);
    root.folders("usr/local/bin");
    let link = root.0.join("usr/local/bin/infraternal");
    std::os::unix::fs::symlink(&image, &link).unwrap();
    assert_eq!(program_under(&root, Some(own.as_path())), None);
    // A sound image in a folder others may write.
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        program_under(&root, Some(own.as_path())),
        Some(real(&image))
    );
    let folder = root.0.join("usr/local/lib/infraternal");
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(program_under(&root, Some(own.as_path())), None);
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A plain file at the published path that others may write.
    std::fs::remove_file(&link).unwrap();
    std::fs::write(&link, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert_eq!(program_under(&root, Some(own.as_path())), None);
    // A link that leaves the root.
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &link).unwrap();
    assert_eq!(program_under(&root, Some(own.as_path())), None);
}

/// With nothing published, setup's own program runs only when proven: one another account
/// could change, or in a folder others may write, skips the device, as does an own program
/// that can't be read at all (#901).
#[test]
fn setup_never_runs_its_own_program_when_another_account_can_change_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = PrivateRoot::new();
    let own = program_at(&root, "opt/own/infraternal", 0o755);
    assert_eq!(program_under(&root, Some(own.as_path())), Some(real(&own)));
    std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert_eq!(program_under(&root, Some(own.as_path())), None);
    std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
    let folder = root.0.join("opt/own");
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(program_under(&root, Some(own.as_path())), None);
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(program_under(&root, None), None);
    assert_eq!(
        program_under(&root, Some(root.0.join("opt/own/missing").as_path())),
        None
    );
}

/// The folders that hold `/usr/local/bin/infraternal` decide what it names, so one another
/// account may write skips the device even when the link leads to a sound image of root's:
/// that account could have pointed it there. The same image through sound folders runs
/// (#901).
#[test]
fn setup_never_runs_a_published_link_from_a_folder_another_account_can_change() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = PrivateRoot::new();
    let own = program_at(&root, "opt/own/infraternal", 0o755);
    let image = program_at(&root, "usr/local/lib/infraternal/infraternal", 0o755);
    let bin = root.folders("usr/local/bin");
    std::os::unix::fs::symlink(&image, bin.join("infraternal")).unwrap();
    assert_eq!(
        program_under(&root, Some(own.as_path())),
        Some(real(&image))
    );
    // `usr/local/bin` holds only the link, so only the selector's own check sees it; the two
    // above it hold the image too.
    for folder in ["usr/local/bin", "usr/local", "usr"] {
        let path = root.0.join(folder);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(program_under(&root, Some(own.as_path())), None, "{folder}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert_eq!(
        program_under(&root, Some(own.as_path())),
        Some(real(&image))
    );
}
