//! Relayed-session detection through real process chains (#801 L1, #901 review r5 P1-1).
//!
//! Each case starts a shell that carries (or lacks) the session marker. That shell runs this
//! test binary again as a child whose environment was scrubbed on the way: by `env -i`, as
//! sudo's `env_reset` does, or by a real `sudo -n`. The child reports what
//! [`session_is_relayed`] says and whether its own environment still held the marker. The
//! shell does not `exec` the child, so it stays alive as the ancestor that holds the marker,
//! as a relayed shell does while `sudo infraternal up` runs.

use super::*;

/// The variable that tells the child half it was started by a parent here.
const CHILD: &str = "INFRATERNAL_RELAYED_CHILD";

/// The child half's full test name, for `--exact`.
const CHILD_TEST: &str = "relayed_session::tests::child_reports_what_it_sees";

/// What the child saw: whether it found a relayed session, and whether its own environment
/// still held the marker.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    /// What [`session_is_relayed`] said in the child.
    relayed: bool,
    /// Whether the child's own environment still held the marker.
    own_marker: bool,
}

/// Run the child through `sh -c '<through> … ; exit $?'`, with the marker set on the shell
/// or not, and read its report. `through` is the command that scrubs the environment and
/// sets only [`CHILD`].
fn child_through(through: &str, marker: Option<&str>) -> Seen {
    let program = std::env::current_exe().unwrap();
    let script = format!(
        "{through} {CHILD}=1 \"$0\" --exact {CHILD_TEST} --ignored --nocapture --test-threads=1; exit $?"
    );
    let mut command = std::process::Command::new("sh");
    command.arg("-c").arg(script).arg(&program);
    match marker {
        Some(value) => command.env(MARKER, value),
        None => command.env_remove(MARKER),
    };
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child failed: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    // The test harness prints the child's test name on the same line, before the report.
    let line = stdout
        .lines()
        .find_map(|line| {
            line.split_once("relayed-session-report ")
                .map(|(_, report)| report)
        })
        .unwrap_or_else(|| panic!("the child sent no report:\n{stdout}"));
    let field = |name: &str| {
        line.split(' ')
            .find_map(|pair| pair.strip_prefix(name))
            .unwrap_or_else(|| panic!("no {name} in {line}"))
            == "true"
    };
    Seen {
        relayed: field("relayed="),
        own_marker: field("own-marker="),
    }
}

/// The child half: report what this process sees. It returns at once unless a parent here
/// started it.
#[test]
#[ignore = "Child-only fixture: started by the relayed_session tests through a scrubbing shell"]
fn child_reports_what_it_sees() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    println!(
        "relayed-session-report relayed={} own-marker={}",
        session_is_relayed(),
        marks(std::env::var_os(MARKER).as_deref())
    );
}

/// A relayed shell that scrubs its child's environment the way sudo's `env_reset` does: the
/// child no longer holds the marker, and still finds the relayed session through its
/// ancestor. Without the marker anywhere the child finds none.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_scrubbed_environment_still_finds_the_relayed_shell() {
    assert_eq!(
        child_through("env -i", Some("fixture")),
        Seen {
            relayed: true,
            own_marker: false,
        }
    );
    // When the tests themselves run in a relayed terminal, every child is relayed, rightly.
    if !session_is_relayed() {
        assert_eq!(
            child_through("env -i", None),
            Seen {
                relayed: false,
                own_marker: false,
            }
        );
    }
}

/// An empty marker is not a relayed session, in this process or in an ancestor.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn an_empty_marker_is_not_a_relayed_session() {
    assert!(!marks(Some(OsStr::new(""))));
    if !session_is_relayed() {
        assert_eq!(
            child_through("env -i", Some("")),
            Seen {
                relayed: false,
                own_marker: false,
            }
        );
    }
}

/// A `KERN_PROCARGS2` record as macOS lays it out: the argument count, the executable path,
/// NUL padding, the arguments, then the environment.
fn record(arguments: &[&str], environment: &[&str]) -> Vec<u8> {
    let mut record = i32::try_from(arguments.len())
        .unwrap()
        .to_ne_bytes()
        .to_vec();
    record.extend_from_slice(b"/usr/local/bin/infraternal\0\0\0\0");
    for item in arguments.iter().chain(environment) {
        record.extend_from_slice(item.as_bytes());
        record.push(0);
    }
    record
}

/// The macOS record parser finds a set marker in the environment, and nowhere else: not in
/// an argument, not empty, not after the environment's end, not in a record shorter than its
/// own count.
#[test]
fn the_startup_record_marks_only_from_its_environment() {
    let set = "INFRATERNAL_SESSION=fixture";
    assert!(record_marks(&record(&["sh"], &["HOME=/", set])));
    assert!(!record_marks(&record(&["env", set, "up"], &["HOME=/"])));
    assert!(!record_marks(&record(&["sh"], &["INFRATERNAL_SESSION="])));
    assert!(!record_marks(&record(&["sh"], &["HOME=/", "", set])));
    assert!(!record_marks(&record(&["sh"], &["INFRATERNAL_SESSIONS=x"])));
    // More arguments counted than the record holds: no environment to search.
    let mut short = record(&["sh"], &[set]);
    short[..4].copy_from_slice(&3_i32.to_ne_bytes());
    assert!(!record_marks(&short));
    let mut negative = record(&["sh"], &[set]);
    negative[..4].copy_from_slice(&(-1_i32).to_ne_bytes());
    assert!(!record_marks(&negative));
    assert!(!record_marks(&[]));
    assert!(!record_marks(&1_i32.to_ne_bytes()));
}

/// The parent field is read after the last `)`, so a command name with spaces and
/// parentheses does not shift it.
#[cfg(target_os = "linux")]
#[test]
fn the_parent_is_read_after_the_command_name() {
    let own = linux::parent_of(std::process::id()).unwrap();
    assert_eq!(own, std::os::unix::process::parent_id());
}

/// The real thing: a relayed shell runs the child through `sudo -n` with sudo's default
/// `env_reset`. The child runs as root without the marker, and still finds the relayed
/// session. Run it where `sudo -n` needs no password:
/// `cargo test -p infraternal --bin infraternal sudo_with_env_reset -- --ignored`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[ignore = "needs passwordless sudo -n with the default env_reset; a VM row runs it (#801)"]
fn sudo_with_env_reset_still_finds_the_relayed_shell() {
    assert_eq!(
        child_through("sudo -n env", Some("fixture")),
        Seen {
            relayed: true,
            own_marker: false,
        }
    );
}
