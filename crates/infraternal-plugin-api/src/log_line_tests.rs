//! The log-line time format, the stamped and plain line shapes, and which standard error
//! counts as the process's own log file (#843).
use super::{Rfc3339Millis, civil_from_days, render};
use std::time::Duration;

/// Known instants, checked against `date -u -d @<seconds>`: the epoch, the owner's raw
/// `power event Wake at 1796840230334` from a real agent.log, leap days in a century leap
/// year and an ordinary one, the last millisecond of a non-leap February, and the end of the
/// four-digit years.
#[test]
fn times_show_as_utc_rfc3339_with_milliseconds() {
    let cases = [
        (0, "1970-01-01T00:00:00.000Z"),
        (1_796_840_230_334, "2026-12-09T18:17:10.334Z"),
        (951_782_400_123, "2000-02-29T00:00:00.123Z"),
        (1_709_164_799_999, "2024-02-28T23:59:59.999Z"),
        (1_709_164_800_000, "2024-02-29T00:00:00.000Z"),
        (1_677_628_799_999, "2023-02-28T23:59:59.999Z"),
        (1_677_628_800_000, "2023-03-01T00:00:00.000Z"),
        (4_102_444_800_000, "2100-01-01T00:00:00.000Z"),
        (253_402_300_799_999, "9999-12-31T23:59:59.999Z"),
    ];
    for (millis, shown) in cases {
        assert_eq!(
            Rfc3339Millis::from_unix_millis(millis).to_string(),
            shown,
            "{millis}"
        );
    }
}

/// Every day from the epoch to 2400 follows the previous one: the day of the month goes up
/// by one, or the month or year rolls over to day 1, with month lengths and leap years right.
#[test]
fn calendar_days_follow_each_other() {
    let mut previous = civil_from_days(0);
    assert_eq!(previous, (1970, 1, 1));
    for days in 1..(430 * 366) {
        let next = civil_from_days(days);
        let (year, month, day) = previous;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let length = match month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        let expected = if day < length {
            (year, month, day + 1)
        } else if month < 12 {
            (year, month + 1, 1)
        } else {
            (year + 1, 1, 1)
        };
        assert_eq!(next, expected, "day {days}");
        previous = next;
    }
}

/// Sub-millisecond parts are cut, not rounded, so a line never shows a time later than it
/// was written.
#[test]
fn sub_millisecond_parts_are_cut() {
    let time = Rfc3339Millis(Duration::new(1_796_840_230, 334_999_999));
    assert_eq!(time.to_string(), "2026-12-09T18:17:10.334Z");
}

/// A stamped line is the time, one space and the message, and a message that holds
/// newlines gets the time on each of its lines, so every line in the file can be sorted and
/// filtered by time on its own.
#[test]
fn stamped_lines_start_with_the_time() {
    let stamp = Rfc3339Millis::from_unix_millis(1_796_840_230_334);
    assert_eq!(
        render(stamp, format_args!("relay {} carries again", 0)),
        "2026-12-09T18:17:10.334Z relay 0 carries again\n"
    );
    assert_eq!(
        render(
            Rfc3339Millis::from_unix_millis(0),
            format_args!("first\nsecond")
        ),
        "1970-01-01T00:00:00.000Z first\n1970-01-01T00:00:00.000Z second\n"
    );
}

/// A regular file counts as the process's own log file; a pipe (a parent reading the
/// output), a socket (journald's stream), and a character device (`/dev/null`, a terminal)
/// do not.
#[cfg(unix)]
#[test]
fn only_a_regular_file_is_a_log_file() {
    use super::is_regular_file;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;

    let path = std::env::temp_dir().join(format!("log-line-{}.log", std::process::id()));
    let file = std::fs::File::create(&path).unwrap();
    assert!(is_regular_file(file.as_fd()));
    drop(file);
    std::fs::remove_file(&path).unwrap();

    let (reader, writer) = std::io::pipe().unwrap();
    assert!(!is_regular_file(writer.as_fd()));
    drop(reader);

    let (socket, _peer) = UnixStream::pair().unwrap();
    assert!(!is_regular_file(socket.as_fd()));

    let null = std::fs::File::options()
        .write(true)
        .open("/dev/null")
        .unwrap();
    assert!(!is_regular_file(null.as_fd()));
}

/// A message that ends in a newline gets no extra stamped empty line, and an empty line inside
/// a message gets the time with no space after it, so no stamped line ends in a space.
#[test]
fn trailing_and_empty_lines_carry_no_bare_stamp() {
    let stamp = Rfc3339Millis::from_unix_millis(0);
    assert_eq!(
        render(stamp, format_args!("done\n")),
        "1970-01-01T00:00:00.000Z done\n"
    );
    assert_eq!(
        render(stamp, format_args!("first\n\nthird")),
        "1970-01-01T00:00:00.000Z first\n1970-01-01T00:00:00.000Z\n1970-01-01T00:00:00.000Z third\n"
    );
    assert_eq!(
        render(stamp, format_args!("")),
        "1970-01-01T00:00:00.000Z\n"
    );
}

/// `log_line!()` takes no arguments, as `eprintln!()` does, and writes an empty line.
#[test]
fn log_line_takes_no_arguments() {
    crate::log_line!();
}

/// Environment variable that turns one of the panic-header tests below into its child run.
const PANIC_CHILD: &str = "INFRATERNAL_LOG_LINE_PANIC_CHILD";

/// Run the test `name` again in a child process whose standard error is a regular file, so
/// `init` turns stamping on there, and return what the child wrote to standard error. The
/// child is expected to panic. `RUST_BACKTRACE=0` keeps a backtrace out of the output, so
/// the tests can check it line by line.
#[cfg(unix)]
fn panicking_child(name: &str) -> String {
    let path = std::env::temp_dir().join(format!("log-line-{name}-{}.log", std::process::id()));
    let file = std::fs::File::create(&path).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("log_line::tests::{name}"),
            "--nocapture",
            "--test-threads=1",
        ])
        .env(PANIC_CHILD, name)
        .env("RUST_BACKTRACE", "0")
        .stdout(std::process::Stdio::null())
        .stderr(file)
        .status()
        .unwrap();
    let written = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(!status.success(), "the child must panic: {written}");
    written
}

/// Check, line by line, what a child that panicked with "child panic" wrote: with `header`, a
/// first line of exactly the 24-byte time, a space and `panic in thread <test thread>`; then
/// the usual panic text from the hook that was there before (an optional empty line,
/// `thread '<test thread>' ... panicked at ...` and the message); then at most the note on
/// how to see a backtrace.
#[cfg(unix)]
fn assert_panic_lines(written: &str, name: &str, header: bool) {
    let thread = format!("log_line::tests::{name}");
    let mut lines = written.lines();
    if header {
        let first = lines.next().unwrap_or_default();
        let (stamp, rest) = first.split_at_checked(24).unwrap_or(("", first));
        assert!(
            stamp.len() == 24
                && stamp.ends_with('Z')
                && stamp.as_bytes()[10] == b'T'
                && stamp.as_bytes()[19] == b'.',
            "line 0 starts with an RFC 3339 millisecond time: {written}"
        );
        assert_eq!(rest, format!(" panic in thread {thread}"), "{written}");
    }
    // The standard hook starts its text with an empty line.
    let mut panicked = lines.next().unwrap_or_default();
    if panicked.is_empty() {
        panicked = lines.next().unwrap_or_default();
    }
    assert!(
        panicked.starts_with(&format!("thread '{thread}'")) && panicked.contains("panicked at"),
        "the previous hook's line follows: {written}"
    );
    assert_eq!(lines.next(), Some("child panic"), "{written}");
    let rest: Vec<&str> = lines.collect();
    assert!(
        rest.is_empty() || (rest.len() == 1 && rest[0].starts_with("note: ")),
        "nothing else is written: {written}"
    );
}

/// Calling `init` twice installs the stamped panic header once, not twice.
#[cfg(unix)]
#[test]
fn a_second_init_keeps_one_panic_header() {
    const NAME: &str = "a_second_init_keeps_one_panic_header";
    if std::env::var(PANIC_CHILD).as_deref() == Ok(NAME) {
        super::init();
        super::init();
        assert!(super::stamped(), "standard error is a file in the child");
        panic!("child panic");
    }
    assert_panic_lines(&panicking_child(NAME), NAME, true);
}

/// Once stamping is off again (a later `init` found standard error is no file), a panic writes
/// no stamped header.
#[cfg(unix)]
#[test]
fn no_panic_header_once_stamping_is_off() {
    const NAME: &str = "no_panic_header_once_stamping_is_off";
    if std::env::var(PANIC_CHILD).as_deref() == Ok(NAME) {
        super::init();
        assert!(super::stamped(), "standard error is a file in the child");
        super::STAMP.store(false, std::sync::atomic::Ordering::Relaxed);
        panic!("child panic");
    }
    assert_panic_lines(&panicking_child(NAME), NAME, false);
}
