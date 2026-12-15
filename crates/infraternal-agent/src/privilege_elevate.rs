//! Becomes root once with the person's password, to start the relay of a root upgrade (D274, D376, #399).
//!
//! A rootless infraternal agent can be upgraded to the root one. The person
//! proves they may become root on this host. The way in is detected and has
//! no menu (D274): sudo without a password (consent only), then sudo or doas
//! with their own password, then su with the root password. This module runs
//! that one command under a fresh pseudo-terminal, because doas and su only
//! read a password from a terminal. That terminal is private
//! (`infraternal_shim::private_pty`): no other process of this account can
//! open it, so none can read the line before the command does (J569 P1-2). It types the password once when asked,
//! and reports exactly one of: the relay started, the password was wrong, the
//! person may not become root this way, or nothing answered in time.
//!
//! What runs as root is only [`snippet`]: a few lines of `/bin/sh` that copy
//! this infraternal agent's binary into a fresh root-owned directory, check
//! its SHA-256 against the digest the server vouches for, and only then run
//! the copy as the relay. An attacker who controls this account can replace
//! the binary on disk, but can't make root run their bytes.
//!
//! Each try costs the host exactly one failed login: on a second prompt the
//! whole process group is killed at once, instead of letting sudo ask three
//! times. The password itself is never in argv, the environment, a file or a
//! log; it lives in a wiping buffer and is written once to the terminal.
use std::{
    io,
    os::fd::{AsFd, OwnedFd},
    path::Path,
    process::Stdio,
    time::Duration,
};

/// How this person becomes root here, in the order D274 tries them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// sudo allows this account without a password. Consent only, no field.
    SudoNoPassword,
    /// sudo with the person's own password.
    Sudo,
    /// doas with the person's own password.
    Doas,
    /// su with the root password.
    Su,
}

impl Way {
    /// The word the server, the browser and the messages use.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::SudoNoPassword | Self::Sudo => "sudo",
            Self::Doas => "doas",
            Self::Su => "su",
        }
    }
}

/// The result of one try.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The command became root and the snippet ran (the relay is starting).
    Started,
    /// su can't run a command here: root's login shell isn't a POSIX shell
    /// (often `nologin`). Nothing was typed (J415 B11).
    RootShell,
    /// The password was refused. Counts toward D376's two tries.
    Wrong,
    /// This account may not become root this way (not in sudoers, no doas rule).
    Denied,
    /// The binary on disk didn't match the server's digest; nothing ran as root.
    Mismatch,
    /// No prompt, or no answer, within the bound.
    Timeout,
    /// The command ended for some other reason.
    Failed,
}

/// What the driver should do after reading more of the terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Keep reading.
    Wait,
    /// The prompt is showing: type the password now (once).
    Type,
    /// The answer is known; stop the command.
    Done(Outcome),
}

/// The exit code and line the snippet uses when the digest doesn't match.
pub const MISMATCH_CODE: i32 = 70;
/// The line the snippet prints just before it starts the relay.
pub const STARTED_LINE: &str = "INFRATERNAL_PRIVILEGE_STARTED";
/// The line the snippet prints first, as soon as root's shell runs it.
///
/// It splits every try in two. Before it, only the elevation command (sudo, doas or su) has
/// spoken, so a failure after the password is typed is that command refusing the password.
/// After it, the password was right and root is running the snippet, so any failure is the
/// snippet's (a read-only or full disk, a missing tool) and never counts toward D376's two
/// tries (#795).
pub const ROOT_LINE: &str = "INFRATERNAL_PRIVILEGE_ROOT";
/// The line the snippet prints when the binary isn't the one the server vouches for.
pub const MISMATCH_LINE: &str = "INFRATERNAL_DIGEST_MISMATCH";
/// Bytes of terminal output kept to recognise prompts and refusals.
const TAIL: usize = 1024;

/// Reads the elevation command's terminal and decides each step.
///
/// It keeps only the last [`TAIL`] bytes, and looks only for fixed prompts
/// and refusal phrases with the locale forced to `C`. The sudo prompt is a
/// random marker set with `-p`, so nothing a host prints can fake it.
pub struct Transcript {
    way: Way,
    marker: Vec<u8>,
    typed: bool,
    /// Root's shell printed [`ROOT_LINE`]: the password was right and the snippet runs.
    rooted: bool,
    /// Wiped when dropped: should a terminal ever echo, the password could
    /// pass through here (J415 B3).
    tail: zeroize::Zeroizing<Vec<u8>>,
}

impl Transcript {
    /// Start reading for `way`; `marker` is the sudo prompt set with `-p`.
    #[must_use]
    pub fn new(way: Way, marker: &str) -> Self {
        Self {
            way,
            marker: marker.as_bytes().to_vec(),
            typed: false,
            rooted: false,
            tail: zeroize::Zeroizing::new(Vec::new()),
        }
    }

    /// Note that the password has been typed. Any prompt after this means it
    /// was wrong.
    pub fn typed(&mut self) {
        self.typed = true;
        self.tail.clear();
    }

    /// Whether this try counts toward D376's two: the password was typed and
    /// root never ran the snippet. A password root accepted is never counted,
    /// even when the snippet then fails (#795).
    #[must_use]
    pub const fn spent(&self) -> bool {
        self.typed && !self.rooted
    }

    /// Read more terminal output and decide what to do.
    ///
    /// The phrases are looked for before the tail is cut back to [`TAIL`]
    /// bytes, so one read longer than that (sudo quoting the whole snippet in
    /// "is not allowed to execute '...'") still shows its phrase (#795).
    pub fn feed(&mut self, bytes: &[u8]) -> Step {
        self.tail.extend_from_slice(bytes);
        let step = self.decide();
        if self.tail.len() > TAIL {
            let excess = self.tail.len() - TAIL;
            self.tail.drain(..excess);
        }
        step
    }

    /// Decide the next step from everything read so far.
    fn decide(&mut self) -> Step {
        // Only root's shell prints any of the snippet's three lines, so each
        // one proves root ran. Note that first: one read may carry the root
        // line together with the started or mismatch line, and the try must
        // never count as spent after root (#795).
        if [ROOT_LINE, STARTED_LINE, MISMATCH_LINE]
            .iter()
            .any(|line| contains(&self.tail, line.as_bytes()))
        {
            self.rooted = true;
        }
        if contains(&self.tail, STARTED_LINE.as_bytes()) {
            return Step::Done(Outcome::Started);
        }
        if contains(&self.tail, MISMATCH_LINE.as_bytes()) {
            return Step::Done(Outcome::Mismatch);
        }
        if self.rooted {
            // Root's own output: no prompt, refusal or denial phrase in it is
            // the elevation command's, so only the exit decides (#795).
            return Step::Wait;
        }
        if self.denied() {
            return Step::Done(Outcome::Denied);
        }
        if self.typed && self.refused() {
            return Step::Done(Outcome::Wrong);
        }
        if self.prompting() {
            return if self.typed || self.way == Way::SudoNoPassword {
                // A second prompt, or a prompt where none should come.
                Step::Done(if self.typed {
                    Outcome::Wrong
                } else {
                    Outcome::Failed
                })
            } else {
                Step::Type
            };
        }
        Step::Wait
    }

    /// The answer when the command exits before the snippet reported.
    #[must_use]
    pub fn exited(&self, code: Option<i32>) -> Outcome {
        if code == Some(MISMATCH_CODE) && contains(&self.tail, MISMATCH_LINE.as_bytes()) {
            Outcome::Mismatch
        } else if self.rooted {
            // The password was right and root ran the snippet, which then
            // failed (a read-only or full disk, a missing tool): the snippet's
            // fault, never a try spent (#795).
            Outcome::Failed
        } else if self.denied() {
            Outcome::Denied
        } else if self.typed {
            // Root never ran the snippet, so the elevation command ended it:
            // sudo, doas and su all exit non-zero after a refused password,
            // and the phrase may be missing when the terminal closed first.
            Outcome::Wrong
        } else {
            Outcome::Failed
        }
    }

    /// The tail ends with this way's password prompt.
    fn prompting(&self) -> bool {
        let text = trim_end(&self.tail);
        match self.way {
            Way::SudoNoPassword | Way::Sudo => text.ends_with(trim_end(&self.marker)),
            // doas: "doas (kayg@host) password:", su: "Password:".
            Way::Doas | Way::Su => text.ends_with(b"assword:"),
        }
    }

    /// A refused-password phrase is in the tail (locale `C`).
    fn refused(&self) -> bool {
        [
            &b"Sorry, try again"[..],
            b"Authentication failure",
            b"Authentication failed",
            b"incorrect password",
        ]
        .iter()
        .any(|phrase| contains(&self.tail, phrase))
    }

    /// A phrase saying this account may not use this way at all.
    fn denied(&self) -> bool {
        [
            &b"is not in the sudoers file"[..],
            b"is not allowed to execute",
            b"may not run sudo",
            b"Operation not permitted",
            // P3-5: pam_wheel and similar account checks refuse after the
            // password ("su: Permission denied"); an expired password needs
            // a change this flow can't make. Neither is a wrong password.
            b"Permission denied",
            b"Authentication token expired",
            b"password has expired",
            b"change your password immediately",
        ]
        .iter()
        .any(|phrase| contains(&self.tail, phrase))
    }
}

/// `haystack` contains `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// `bytes` without trailing spaces, tabs, carriage returns and newlines.
fn trim_end(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .map_or(0, |i| i + 1);
    &bytes[..end]
}

/// The `/bin/sh` program root runs: verify the binary, then start the relay.
///
/// Arguments (all public): `$1` this infraternal agent's binary, `$2` the
/// SHA-256 the server vouches for, `$3` the relay socket, `$4` the account's
/// uid. It copies the binary into a fresh 0700 directory that only root can
/// write, hashes *the copy*, and runs it only on a match, so a file swapped
/// after the check is never run. The relay removes that directory when it
/// exits. The relay's stdin stays the terminal: it reads its one-time token
/// from there (see [`elevate`]).
///
/// That directory is made in `/run` (cleared at boot), unless `/run` is
/// mounted `noexec`, as Debian and Ubuntu mount it: then nothing could run
/// from there, so it goes in `/var/lib` (#795). Both are root-owned and
/// writable by root only; the choice reads `/proc/mounts` with shell
/// builtins, the last `/run` mount (the one on top) deciding.
///
/// Its first act is to print [`ROOT_LINE`], so the driver can tell the
/// elevation command's refusals from the snippet's own failures. The snippet
/// travels in argv, and sudo repeats argv in some refusals ("is not allowed to
/// execute '...'"), so it prints each of its three lines from two halves:
/// none of them is ever written whole in the snippet, and only a running
/// snippet can show one.
///
/// Root first leaves the account's working directory (`cd /`, J465 P2-4),
/// sweeps relay copies older than any live relay's lifetime that killed
/// tries left in either place, and copies only a regular file that isn't a
/// link, so a FIFO or a link to an endless device can't hang root or fill
/// the disk (P3-1); either refusal reads as a digest mismatch.
#[must_use]
pub fn snippet() -> String {
    use crate::privilege_relay_host::ROOT_PATH;
    format!(
        r#"set -eu
printf '%s_%s\n' INFRATERNAL_PRIVILEGE ROOT
cd /
umask 077
PATH={ROOT_PATH}
export PATH LANG=C LC_ALL=C
base=/run
while read -r _ point _ options _; do
    [ "$point" = /run ] || continue
    case ",$options," in *,noexec,*) base=/var/lib ;; *) base=/run ;; esac
done < /proc/mounts
for old in /run/infraternal-privilege.* /var/lib/infraternal-privilege.*; do
    [ -d "$old" ] && [ ! -L "$old" ] && [ -n "$(find "$old" -maxdepth 0 -mmin +20)" ] && rm -rf -- "$old"
done
[ -f "$1" ] && [ ! -L "$1" ] || {{ printf '%s_%s\n' INFRATERNAL_DIGEST MISMATCH; exit {MISMATCH_CODE}; }}
dir=$(mktemp -d "$base/infraternal-privilege.XXXXXXXX")
cp -- "$1" "$dir/relay"
if [ "$(sha256sum "$dir/relay" | cut -c1-64)" != "$2" ]; then
    rm -rf -- "$dir"
    printf '%s_%s\n' INFRATERNAL_DIGEST MISMATCH
    exit {MISMATCH_CODE}
fi
chmod 0700 "$dir/relay"
[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t "$dir/relay" 2>/dev/null || :
printf '%s_%s\n' INFRATERNAL_PRIVILEGE STARTED
exec "$dir/relay" __privilege-relay --socket "$3" --uid "$4" --dir "$dir" >/dev/null 2>&1
"#
    )
}

/// Where sudo may live, in the order tried. NixOS has no `/usr/bin/sudo`: its setuid copy is
/// the root-owned wrapper in `/run/wrappers/bin`, so that comes last (#795).
pub const SUDO_PATHS: [&str; 4] = [
    "/usr/bin/sudo",
    "/bin/sudo",
    "/usr/local/bin/sudo",
    "/run/wrappers/bin/sudo",
];
/// Where doas may live, in the order tried; see [`SUDO_PATHS`] for the NixOS wrapper.
pub const DOAS_PATHS: [&str; 4] = [
    "/usr/bin/doas",
    "/bin/doas",
    "/usr/local/bin/doas",
    "/run/wrappers/bin/doas",
];
/// Where su may live, in the order tried; see [`SUDO_PATHS`] for the NixOS wrapper.
pub const SU_PATHS: [&str; 3] = ["/bin/su", "/usr/bin/su", "/run/wrappers/bin/su"];

/// The command for `way`, by absolute path, ready to run `snippet` with its
/// four public arguments. `None` when the tool isn't installed.
#[must_use]
pub fn command(way: Way, marker: &str, words: [&str; 4]) -> Option<(String, Vec<String>)> {
    let first = |paths: &[&str]| {
        paths
            .iter()
            .find(|path| Path::new(path).exists())
            .map(|path| (*path).to_owned())
    };
    let script = snippet();
    let mut tail = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        script.clone(),
        "infraternal-privilege".to_owned(),
    ];
    tail.extend(words.iter().map(|word| (*word).to_owned()));
    match way {
        Way::SudoNoPassword => {
            let sudo = first(&SUDO_PATHS)?;
            let mut argv = vec!["-n".to_owned(), "--".to_owned()];
            argv.extend(tail);
            Some((sudo, argv))
        }
        Way::Sudo => {
            let sudo = first(&SUDO_PATHS)?;
            // -k: always check the password, never a cached timestamp, so each
            // try is a real check. -p: our own prompt, which nothing can fake.
            let mut argv = vec![
                "-k".to_owned(),
                "-p".to_owned(),
                marker.to_owned(),
                "--".to_owned(),
            ];
            argv.extend(tail);
            Some((sudo, argv))
        }
        Way::Doas => {
            let doas = first(&DOAS_PATHS)?;
            let mut argv = vec!["--".to_owned()];
            argv.extend(tail);
            Some((doas, argv))
        }
        Way::Su => {
            let su = first(&SU_PATHS)?;
            // su passes one string to root's shell, so quote each word.
            let line = tail
                .iter()
                .map(|word| quote(word))
                .collect::<Vec<_>>()
                .join(" ");
            Some((su, vec!["root".to_owned(), "-c".to_owned(), line]))
        }
    }
}

/// How long to wait for a prompt's terminal to turn echo off (B3).
const ECHO_WAIT: Duration = Duration::from_secs(3);

/// Wait up to `wait` for the terminal behind `master` to have echo off.
async fn echo_off(master: &OwnedFd, wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match nix::sys::termios::tcgetattr(master) {
            Ok(modes)
                if !modes
                    .local_flags
                    .contains(nix::sys::termios::LocalFlags::ECHO) =>
            {
                return true;
            }
            Ok(_) if tokio::time::Instant::now() < deadline => {
                // sleep: polling the terminal's modes; there is no event for a mode change.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            _ => return false,
        }
    }
}

/// Lowercase hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Whether root's login shell (from `passwd`, the text of `/etc/passwd`) is
/// one `su root -c` can run a command with. `nologin`, `false` and other
/// non-POSIX shells can't (J415 B11).
#[must_use]
pub fn root_shell_is_posix(passwd: &str) -> bool {
    passwd
        .lines()
        .find(|line| line.starts_with("root:"))
        .and_then(|line| line.rsplit(':').next())
        .and_then(|shell| shell.rsplit('/').next())
        .is_some_and(|name| {
            ["sh", "bash", "dash", "ash", "ksh", "mksh", "zsh", "busybox"].contains(&name)
        })
}

/// Single-quote `word` for `/bin/sh`.
fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// What one try came to.
pub struct Try {
    /// The answer.
    pub outcome: Outcome,
    /// Whether the password reached the prompt, so PAM may have counted the
    /// try even when the outcome isn't [`Outcome::Wrong`] (J415 B2). False
    /// once root ran the snippet: that password was right, so a later
    /// failure spends no try (#795).
    pub typed: bool,
    /// The running relay, on [`Outcome::Started`].
    pub elevated: Option<Elevated>,
}

/// A command that became root and is now the relay. Keep it alive for as
/// long as the relay should run: dropping it closes the terminal, which hangs
/// up the session, and kills the command.
pub struct Elevated {
    /// The elevation command (sudo, doas or su, then the relay).
    pub child: tokio::process::Child,
    /// The terminal's master side; the session ends when it closes.
    pub terminal: infraternal_shim::readiness::Registration<OwnedFd>,
}

/// Run `way` under a fresh pseudo-terminal and type `secret` at its prompt.
///
/// The command starts in its own session with the terminal as its
/// controlling terminal, set up in the forked child before it executes
/// sudo, doas or su (`private_pty::lead_session`, J701 F1), with an empty
/// environment apart from `PATH` and the `C` locale. The whole session is
/// killed on any answer but [`Outcome::Started`], and in every case after
/// `bound`. On `Started` the command keeps running: it *is* the relay now,
/// and `token` has been typed to it (64 hex digits, echo off), which the
/// relay then requires as the first frame on its socket (J415 B5).
///
/// # Errors
/// Only when the terminal or the command can't be set up at all.
pub async fn elevate(
    way: Way,
    secret: Option<&[u8]>,
    token: &[u8; 32],
    words: [&str; 4],
    bound: Duration,
) -> io::Result<Try> {
    // P3-5: the terminal reads a line, and its line editing acts on control
    // bytes (a newline ends the line early, ^U erases it, ^C interrupts). A
    // password with such a byte can't arrive intact, so it is refused before
    // anything runs, instead of being sent mangled and spending a try.
    if secret.is_some_and(|secret| secret.iter().any(|byte| *byte < 0x20 || *byte == 0x7f)) {
        return Ok(Try {
            outcome: Outcome::Failed,
            typed: false,
            elevated: None,
        });
    }
    if way == Way::Su
        && !root_shell_is_posix(&std::fs::read_to_string("/etc/passwd").unwrap_or_default())
    {
        return Ok(Try {
            outcome: Outcome::RootShell,
            typed: false,
            elevated: None,
        });
    }
    let marker = format!("[infraternal-{:032x}] ", uuid::Uuid::new_v4().as_u128());
    let (program, argv) =
        command(way, &marker, words).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    run(way, &program, &argv, &marker, secret, token, bound).await
}

/// The part of [`elevate`] after the command is chosen: open the private
/// terminal, run `program` with `argv` on it and answer its prompt for `way`
/// (`marker` is the sudo prompt). Split out so a test can run a stand-in
/// program through exactly this code without starting PAM (#798).
async fn run(
    way: Way,
    program: &str,
    argv: &[String],
    marker: &str,
    secret: Option<&[u8]>,
    token: &[u8; 32],
    bound: Duration,
) -> io::Result<Try> {
    // J569 P1-2: a terminal that no other process of this account can open,
    // so nothing but the elevation command can read the line typed to it.
    // A terminal someone tried to get into is refused before anything runs,
    // and nothing is typed: no try is spent.
    let pty = match infraternal_shim::private_pty::open() {
        Ok(pty) => pty,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(Try {
                outcome: Outcome::Failed,
                typed: false,
                elevated: None,
            });
        }
        Err(error) => return Err(error),
    };
    let flags =
        nix::fcntl::fcntl(&pty.master, nix::fcntl::FcntlArg::F_GETFL).map_err(io::Error::from)?;
    let flags = nix::fcntl::OFlag::from_bits_retain(flags) | nix::fcntl::OFlag::O_NONBLOCK;
    nix::fcntl::fcntl(&pty.master, nix::fcntl::FcntlArg::F_SETFL(flags))
        .map_err(io::Error::from)?;
    let slave = |fd: &OwnedFd| fd.try_clone().map(Stdio::from);
    // J701 F1: sudo, doas or su is executed directly, and the forked copy of
    // this process takes the session and the controlling terminal itself, so
    // no ordinary (dumpable) program ever holds the terminal.
    let mut command = std::process::Command::new(program);
    command
        .args(argv)
        .env_clear()
        .env("PATH", crate::privilege_relay_host::ROOT_PATH)
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(slave(&pty.slave)?)
        .stdout(slave(&pty.slave)?)
        .stderr(slave(&pty.slave)?);
    infraternal_shim::private_pty::lead_session(&mut command);
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()?;
    drop(pty.slave);
    let session = child
        .id()
        .and_then(|pid| i32::try_from(pid).ok())
        .map(nix::unistd::Pid::from_raw);
    // The shim's audited readiness wrapper owns the descriptor for the
    // reactor (tokio's own safe constructors are deprecated as unsound).
    let master = infraternal_shim::readiness::Registration::new(pty.master)?;
    let mut transcript = Transcript::new(way, marker);
    let outcome = tokio::time::timeout(bound, async {
        let mut buffer = [0u8; 512];
        loop {
            let mut ready = tokio::select! {
                ready = master.readable() => ready?,
                status = child.wait() => {
                    return Ok::<_, io::Error>(transcript.exited(status?.code()));
                }
            };
            let read = match ready
                .try_io(|fd| nix::unistd::read(fd.as_fd(), &mut buffer).map_err(io::Error::from))
            {
                Ok(Ok(0) | Err(_)) => {
                    // EIO: the last holder of the terminal closed it.
                    let status = child.wait().await?;
                    return Ok(transcript.exited(status.code()));
                }
                Ok(Ok(read)) => read,
                Err(_would_block) => continue,
            };
            match transcript.feed(&buffer[..read]) {
                Step::Wait => {}
                Step::Done(outcome) => return Ok(outcome),
                Step::Type => {
                    let Some(secret) = secret else {
                        return Ok(Outcome::Failed);
                    };
                    // B3: su (Linux-PAM's conversation) prints its prompt
                    // before it turns echo off. Typing before that would echo
                    // the password back, or lose it. Wait for echo to be off;
                    // a terminal that never turns it off gets no password.
                    if !echo_off(master.get_ref(), ECHO_WAIT).await {
                        return Ok(Outcome::Failed);
                    }
                    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(secret.len() + 1));
                    line.extend_from_slice(secret);
                    line.push(b'\n');
                    nix::unistd::write(master.get_ref(), &line).map_err(io::Error::from)?;
                    transcript.typed();
                }
            }
        }
    })
    .await
    .unwrap_or(Ok(Outcome::Timeout));
    // J729 (J727 P3-2): an I/O error in the loop (reading the terminal, waiting for the
    // command, typing the password) must end the try the same way every other path does,
    // with the hangup and the refused-kill retry, never by dropping the child.
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            end_session(child, master, session).await;
            return Err(error);
        }
    };
    let typed = transcript.spent();
    if outcome == Outcome::Started {
        // B5: type the relay's one-time token to its terminal, with echo off
        // on our side. The relay reads it, then requires it as the first
        // frame on the socket, which proves the listener is this process.
        if let Ok(mut modes) = nix::sys::termios::tcgetattr(master.get_ref()) {
            modes
                .local_flags
                .remove(nix::sys::termios::LocalFlags::ECHO);
            let _ = nix::sys::termios::tcsetattr(
                master.get_ref(),
                nix::sys::termios::SetArg::TCSANOW,
                &modes,
            );
        }
        let mut line = zeroize::Zeroizing::new(hex(token).into_bytes());
        line.push(b'\n');
        if let Err(error) = nix::unistd::write(master.get_ref(), &line) {
            end_session(child, master, session).await;
            return Err(io::Error::from(error));
        }
        return Ok(Try {
            outcome,
            typed,
            elevated: Some(Elevated {
                child,
                terminal: master,
            }),
        });
    }
    end_session(child, master, session).await;
    Ok(Try {
        outcome,
        typed,
        elevated: None,
    })
}

/// How long [`end_session`] waits for the elevation command to exit once its
/// terminal is hung up. A command that is hung up and killed exits in
/// milliseconds; this only stops a stuck one from holding the try open.
const REAP_BOUND: Duration = Duration::from_secs(5);

/// End a try that didn't start the relay: hang up the terminal, kill the
/// session, and wait a bounded time for the command to exit (J716 A).
///
/// Why the hangup comes first: sudo (and possibly doas or su) runs with real
/// uid 0 for part of its life, and then this account may not signal it, so
/// `killpg` fails with `EPERM` exactly when the try needs to end. Closing
/// the master is different: the kernel hangs up the session's terminal and
/// signals its leader itself, with no permission check, and a pending read
/// of the password fails at once. So the master is closed first; `killpg`
/// then ends whatever in the session it may still signal (anything that
/// ignored the hangup). Each wait is bounded so a try always ends: when the
/// kill was refused and the command outlives the first wait, the kill is
/// tried once more (sudo is back at the account's uid outside its short
/// root-uid windows), and a command still running after that is left to
/// `kill_on_drop` and tokio's reaper of orphaned children.
///
/// A cancelled try (the caller drops the `elevate` future) gets the same
/// hangup: `master` is declared after `child` in `run`, so it is
/// dropped, and the terminal hung up, before the child's `kill_on_drop`.
async fn end_session(
    mut child: tokio::process::Child,
    master: infraternal_shim::readiness::Registration<OwnedFd>,
    session: Option<nix::unistd::Pid>,
) {
    drop(master);
    let kill = || {
        session.map_or(Ok(()), |session| {
            nix::sys::signal::killpg(session, nix::sys::signal::Signal::SIGKILL)
        })
    };
    // Ok or ESRCH: killed, or already gone. EPERM: a member runs with real
    // uid 0 right now and only the hangup reaches it; any other error leaves
    // the hangup as the only way too.
    let refused = !matches!(kill(), Ok(()) | Err(nix::errno::Errno::ESRCH));
    if tokio::time::timeout(REAP_BOUND, child.wait()).await.is_ok() || !refused {
        return;
    }
    if kill().is_ok() {
        let _ = tokio::time::timeout(REAP_BOUND, child.wait()).await;
    }
}

#[cfg(test)]
mod tests {
    //! Prompts, refusals and the one-try rule, from real transcripts (locale C).
    use super::*;
    use std::os::unix::process::CommandExt as _;

    /// A stand-in for the random sudo prompt marker.
    const MARK: &str = "[infraternal-0123] ";

    /// The two tests that watch every password terminal and child of this
    /// process take turns here. Each one's own tries are exactly what the
    /// other forbids (a terminal another process of the account opened, or a
    /// non-setuid child holding the terminal), so run side by side they would
    /// fail each other (#798). Nothing else shares this.
    static PASSWORD_TERMINAL_WATCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Feed `chunks` in order and collect each step.
    fn steps(way: Way, chunks: &[&str], type_after_first: bool) -> Vec<Step> {
        let mut transcript = Transcript::new(way, MARK);
        let mut out = Vec::new();
        for chunk in chunks {
            let step = transcript.feed(chunk.as_bytes());
            if step == Step::Type && type_after_first {
                transcript.typed();
            }
            out.push(step);
        }
        out
    }

    /// B11: su needs root's login shell to run a command; nologin can't.
    #[test]
    fn su_needs_a_posix_root_shell() {
        assert!(root_shell_is_posix("root:x:0:0:root:/root:/bin/bash\n"));
        assert!(root_shell_is_posix(
            "daemon:x:1:1::/:/usr/sbin/nologin\nroot:x:0:0::/root:/bin/sh\n"
        ));
        assert!(!root_shell_is_posix(
            "root:x:0:0::/root:/usr/sbin/nologin\n"
        ));
        assert!(!root_shell_is_posix("root:x:0:0::/root:/usr/bin/fish\n"));
        assert!(!root_shell_is_posix(""));
    }

    /// The token is typed as 64 lowercase hex digits.
    #[test]
    fn tokens_are_typed_as_hex() {
        assert_eq!(hex(&[0, 0xab, 0x10]), "00ab10");
    }

    /// sudo: our marker asks once; a second marker or "Sorry, try again" after
    /// typing is a wrong password, never a second chance.
    #[test]
    fn sudo_types_once_and_a_second_prompt_is_wrong() {
        assert_eq!(steps(Way::Sudo, &[MARK], true), [Step::Type]);
        assert_eq!(
            steps(Way::Sudo, &[MARK, "\r\n", MARK], true),
            [Step::Type, Step::Wait, Step::Done(Outcome::Wrong)]
        );
        assert_eq!(
            steps(Way::Sudo, &[MARK, "\r\nSorry, try again.\r\n"], true),
            [Step::Type, Step::Done(Outcome::Wrong)]
        );
        assert_eq!(
            steps(
                Way::Sudo,
                &[MARK, "\r\nINFRATERNAL_PRIVILEGE_STARTED\r\n"],
                true
            ),
            [Step::Type, Step::Done(Outcome::Started)]
        );
    }

    /// P3-5: an account check that refuses after the password (`pam_wheel`'s
    /// "Permission denied") or an expired password is not a wrong password.
    #[test]
    fn account_refusals_after_the_password_are_denials() {
        for refusal in [
            "\r\nsu: Permission denied\r\n",
            "\r\nsu: Authentication token expired\r\n",
            "\r\nYou are required to change your password immediately (administrator enforced)\r\n",
        ] {
            assert_eq!(
                steps(Way::Su, &["Password: ", refusal], true),
                [Step::Type, Step::Done(Outcome::Denied)],
                "{refusal}"
            );
        }
    }

    /// P3-5: a password the terminal's line editing would split or erase is
    /// refused before anything runs, so no try is spent.
    #[tokio::test]
    async fn a_password_with_control_bytes_spends_no_try() {
        for secret in [&b"pass\nword"[..], b"pass\x15word", b"pass\x03", b"\x7f"] {
            let tried = elevate(
                Way::Sudo,
                Some(secret),
                &[0; 32],
                [
                    "/nonexistent",
                    &"0".repeat(64),
                    "/nonexistent.sock",
                    "65534",
                ],
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(tried.outcome, Outcome::Failed);
            assert!(!tried.typed);
        }
    }

    /// A host can't fake our sudo prompt: "Password:" alone is not it.
    #[test]
    fn only_the_marker_is_a_sudo_prompt() {
        assert_eq!(
            steps(Way::Sudo, &["[sudo] password for kayg: "], true),
            [Step::Wait]
        );
    }

    /// doas and su prompts, their refusals, and denial phrases.
    #[test]
    fn doas_and_su_prompts_and_refusals() {
        assert_eq!(
            steps(
                Way::Doas,
                &[
                    "doas (kayg@build-01) password: ",
                    "\r\ndoas: Authentication failed\r\n"
                ],
                true
            ),
            [Step::Type, Step::Done(Outcome::Wrong)]
        );
        assert_eq!(
            steps(
                Way::Su,
                &["Password: ", "\r\nsu: Authentication failure\r\n"],
                true
            ),
            [Step::Type, Step::Done(Outcome::Wrong)]
        );
        assert_eq!(
            steps(Way::Doas, &["doas: Operation not permitted\r\n"], true),
            [Step::Done(Outcome::Denied)]
        );
        assert_eq!(
            steps(
                Way::Sudo,
                &[MARK, "\r\nkayg is not in the sudoers file.\r\n"],
                true
            ),
            [Step::Type, Step::Done(Outcome::Denied)]
        );
    }

    /// Passwordless sudo must never prompt; a prompt there is a failure, and
    /// nothing is typed.
    #[test]
    fn passwordless_sudo_never_types() {
        assert_eq!(
            steps(Way::SudoNoPassword, &[MARK], true),
            [Step::Done(Outcome::Failed)]
        );
        assert_eq!(
            steps(
                Way::SudoNoPassword,
                &["INFRATERNAL_PRIVILEGE_STARTED\r\n"],
                true
            ),
            [Step::Done(Outcome::Started)]
        );
    }

    /// The exit code decides when the terminal closed before any phrase.
    #[test]
    fn exits_without_a_phrase() {
        let mut transcript = Transcript::new(Way::Su, MARK);
        assert_eq!(transcript.exited(Some(1)), Outcome::Failed);
        transcript.typed();
        assert_eq!(transcript.exited(Some(1)), Outcome::Wrong);
        let mut mismatch = Transcript::new(Way::Sudo, MARK);
        mismatch.feed(b"INFRATERNAL_DIGEST_MISMATCH\r\n");
        assert_eq!(mismatch.exited(Some(MISMATCH_CODE)), Outcome::Mismatch);
    }

    /// What root's shell prints first, as the snippet does it.
    const ROOT: &str = "\r\nINFRATERNAL_PRIVILEGE_ROOT\r\n";

    /// Without the root line, a failure after the password is the elevation
    /// command refusing it: a wrong password, counted toward D376 (#795).
    #[test]
    fn a_failure_before_root_ran_is_a_wrong_password() {
        let mut refused = Transcript::new(Way::Su, MARK);
        refused.typed();
        refused.feed(b"\r\nsu: Authentication failure\r\n");
        assert_eq!(refused.exited(Some(1)), Outcome::Wrong);
        // A PAM module's message that says "not found" is still the
        // elevation command speaking, so it still counts.
        let mut pam = Transcript::new(Way::Sudo, MARK);
        pam.typed();
        assert_eq!(
            pam.feed(b"\r\nsudo: pam_sss: user record not found\r\n"),
            Step::Wait
        );
        assert_eq!(pam.exited(Some(1)), Outcome::Wrong);
        // Exit 127 before the root line: root never ran the snippet.
        let mut missing = Transcript::new(Way::Su, MARK);
        missing.typed();
        missing.feed(b"\r\nsh: 1: /bin/sh: not found\r\n");
        assert_eq!(missing.exited(Some(127)), Outcome::Wrong);
    }

    /// After the root line, the password was right: any failure of the
    /// snippet (a full or read-only disk, a missing tool, exit 127) is a
    /// failure and spends no try, whatever it prints (#795).
    #[test]
    fn a_failure_after_root_ran_is_not_a_wrong_password() {
        for (way, output, code) in [
            (
                Way::Sudo,
                "cp: error writing '/var/lib/infraternal-privilege.Ab12Cd34/relay': No space left on device\r\n",
                1,
            ),
            (
                Way::Su,
                "mktemp: failed to create directory via template '/var/lib/infraternal-privilege.XXXXXXXX': Read-only file system\r\n",
                1,
            ),
            (Way::Doas, "/bin/sh: 6: mktemp: not found\r\n", 127),
            // Phrases that would mean a refusal or a denial before root ran.
            (
                Way::Su,
                "Password: Sorry, try again\r\nPermission denied\r\n",
                1,
            ),
        ] {
            let mut transcript = Transcript::new(way, MARK);
            transcript.typed();
            assert_eq!(transcript.feed(ROOT.as_bytes()), Step::Wait, "{output}");
            assert_eq!(transcript.feed(output.as_bytes()), Step::Wait, "{output}");
            assert_eq!(transcript.exited(Some(code)), Outcome::Failed, "{output}");
        }
        let mut accepted = Transcript::new(Way::Su, MARK);
        accepted.typed();
        assert!(accepted.spent());
        accepted.feed(ROOT.as_bytes());
        assert!(!accepted.spent(), "a password root accepted spends no try");
        // Passwordless sudo: root ran, then failed; still no wrong password.
        let mut quiet = Transcript::new(Way::SudoNoPassword, MARK);
        quiet.feed(ROOT.as_bytes());
        assert_eq!(quiet.exited(Some(1)), Outcome::Failed);
        // Root's line and the started line in one read: root ran, so even a
        // relay that fails after that spends no try.
        let mut fast = Transcript::new(Way::Sudo, MARK);
        fast.typed();
        assert_eq!(
            fast.feed(b"\r\nINFRATERNAL_PRIVILEGE_ROOT\r\nINFRATERNAL_PRIVILEGE_STARTED\r\n"),
            Step::Done(Outcome::Started)
        );
        assert!(!fast.spent(), "root ran, so the try is not spent");
        let mut mismatch = Transcript::new(Way::Su, MARK);
        mismatch.typed();
        mismatch.feed(b"\r\nINFRATERNAL_PRIVILEGE_ROOT\r\nINFRATERNAL_DIGEST_MISMATCH\r\n");
        assert!(!mismatch.spent());
        // The root line may arrive split across two reads.
        let mut split = Transcript::new(Way::Sudo, MARK);
        split.typed();
        split.feed(b"\r\nINFRATERNAL_PRIV");
        split.feed(b"ILEGE_ROOT\r\n");
        assert_eq!(split.exited(Some(1)), Outcome::Failed);
    }

    /// The snippet rides in argv, and sudo repeats argv in some refusals, so
    /// no line the driver trusts may appear whole in it (#795).
    #[test]
    fn the_snippet_never_spells_its_own_lines() {
        let script = snippet();
        for line in [ROOT_LINE, STARTED_LINE, MISMATCH_LINE] {
            assert!(!script.contains(line), "{line}");
        }
        // A refusal quoting the whole command is a denial, not a start.
        let mut refusal = Transcript::new(Way::Sudo, MARK);
        refusal.typed();
        let quoted = format!(
            "\r\nSorry, user kayg is not allowed to execute '/bin/sh -c {script}' as root on host.\r\n"
        );
        assert_eq!(refusal.feed(quoted.as_bytes()), Step::Done(Outcome::Denied));
    }

    /// The sudo command checks the password every time and runs the snippet
    /// with its four public arguments; no secret is ever in argv.
    #[test]
    fn commands_carry_only_public_arguments() {
        if let Some((program, argv)) =
            command(Way::Sudo, MARK, ["/bin/true", "ab", "/tmp/s", "1000"])
        {
            assert!(program.ends_with("/sudo"));
            assert_eq!(&argv[..4], ["-k", "-p", MARK, "--"]);
            assert_eq!(
                &argv[argv.len() - 4..],
                ["/bin/true", "ab", "/tmp/s", "1000"]
            );
        }
        if let Some((_, argv)) = command(Way::Su, MARK, ["/bin/true", "ab", "/tmp/s'x", "1000"]) {
            assert_eq!(&argv[..2], ["root", "-c"]);
            assert!(argv[2].ends_with(r"'/tmp/s'\''x' '1000'"), "{}", argv[2]);
        }
    }

    /// The snippet refuses a binary whose copy doesn't hash to the digest,
    /// and removes its directory. Runs the real program, as this account, with
    /// `/run` swapped for a scratch directory.
    #[test]
    fn the_snippet_runs_nothing_on_a_digest_mismatch() {
        the_snippet_mismatch_case();
    }

    /// The snippet as the tests run it: its root-only directory moved under
    /// `scratch`, and the relay's `exec` replaced by printing the working
    /// directory, so a matching digest shows where root would run.
    fn test_snippet(scratch: &Path) -> String {
        relocated(scratch, "/dev/null").replace("exec \"$dir/relay\"", "pwd; : \"$dir/relay\"")
    }

    /// The snippet with its two root-only places moved under `scratch`
    /// (`/run`'s to `scratch/p.*`, `/var/lib`'s to `scratch/q.*`) and its
    /// mount table read from `mounts` (`/dev/null`: no `/run` mount, so `p`).
    fn relocated(scratch: &Path, mounts: &str) -> String {
        let s = scratch.display();
        snippet()
            .replace(
                "\"$base/infraternal-privilege.XXXXXXXX\"",
                "\"$base.XXXXXXXX\"",
            )
            .replace("base=/var/lib ;;", &format!("base={s}/q ;;"))
            .replace("base=/run", &format!("base={s}/p"))
            .replace("/run/infraternal-privilege", &format!("{s}/p"))
            .replace("/var/lib/infraternal-privilege", &format!("{s}/q"))
            .replace("< /proc/mounts", &format!("< {mounts}"))
    }

    /// #795: with `/run` mounted `noexec` (Debian, Ubuntu) the relay's copy
    /// goes where it can run; otherwise it stays in `/run`. The last `/run`
    /// mount decides, as it is the one on top.
    #[test]
    fn the_snippet_avoids_a_noexec_run() {
        let scratch = std::env::temp_dir().join(format!("j795-noexec-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let where_root_runs = |table: &str| {
            let mounts = scratch.join("mounts");
            std::fs::write(&mounts, table).unwrap();
            // The relay's `exec` becomes printing the directory root would run it from.
            let program = relocated(&scratch, &mounts.display().to_string())
                .replace("exec \"$dir/relay\"", "echo \"$dir\"; : \"$dir/relay\"");
            let output = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    &program,
                    "sh",
                    "/bin/true",
                    &digest_of("/bin/true"),
                    "/nonexistent",
                    "1",
                ])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let shown = String::from_utf8(output.stdout).unwrap();
            let directory = shown.lines().last().unwrap().to_owned();
            let _ = std::fs::remove_dir_all(&directory);
            directory
        };
        let noexec = "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,mode=755 0 0\n";
        let exec = "tmpfs /run tmpfs rw,nosuid,nodev,relatime,mode=755 0 0\n";
        let under = |name: &str| format!("{}/{name}.", scratch.display());
        assert!(where_root_runs(noexec).starts_with(&under("q")));
        assert!(where_root_runs(exec).starts_with(&under("p")));
        assert!(where_root_runs(&format!("{noexec}{exec}")).starts_with(&under("p")));
        assert!(where_root_runs(&format!("{exec}{noexec}")).starts_with(&under("q")));
        // A `noexec` mount elsewhere doesn't count.
        assert!(
            where_root_runs("tmpfs /run/user/1000 tmpfs rw,noexec 0 0\n").starts_with(&under("p"))
        );
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// Hex SHA-256 of a file, as the server vouches for it.
    fn digest_of(path: &str) -> String {
        use sha2::Digest as _;
        hex(&sha2::Sha256::digest(std::fs::read(path).unwrap()))
    }

    /// J465 P2-4: the snippet leaves the account's working directory before
    /// root does anything.
    #[test]
    fn the_snippet_runs_from_the_root_directory() {
        let scratch = std::env::temp_dir().join(format!("j416-cwd-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &test_snippet(&scratch), "sh", "/bin/true"])
            .arg(digest_of("/bin/true"))
            .args(["/nonexistent", "1"])
            .current_dir(&scratch)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(text.lines().any(|line| line == "/"), "{text}");
        // #795: root's first output is the root line, before anything can fail.
        assert_eq!(text.lines().next(), Some(ROOT_LINE), "{text}");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// J465 P3-1: root copies only a regular file. A FIFO (or a link to an
    /// endless device) in the account's home is refused at once, instead of
    /// hanging root or filling `/run`; nothing is left behind.
    #[test]
    fn the_snippet_refuses_a_binary_that_is_not_a_regular_file() {
        let scratch = std::env::temp_dir().join(format!("j416-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let fifo = scratch.join("relay-fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let link = scratch.join("relay-link");
        std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
        for binary in [&fifo, &link] {
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", &test_snippet(&scratch), "sh"])
                .arg(binary)
                .args([&"0".repeat(64), "/nonexistent", "1"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0)
                .spawn()
                .unwrap();
            let group = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break Some(status);
                }
                if std::time::Instant::now() > deadline {
                    // The whole group: a hung `cp` must not outlive the test.
                    let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
                    let _ = child.wait();
                    break None;
                }
                // sleep: poll the child under a 5 s bound.
                std::thread::sleep(Duration::from_millis(20));
            };
            assert!(
                status.is_some_and(|status| !status.success()),
                "{}",
                binary.display()
            );
        }
        let left: Vec<_> = std::fs::read_dir(&scratch)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("p."))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// J465 P3-1: a copy left by an earlier killed try (older than any live
    /// relay) is swept when the snippet next runs.
    #[test]
    fn the_snippet_sweeps_stale_copies() {
        let scratch = std::env::temp_dir().join(format!("j416-sweep-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let stale = scratch.join("p.STALE001");
        std::fs::create_dir(&stale).unwrap();
        std::fs::write(stale.join("relay"), b"old").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::open(&stale)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let fresh = scratch.join("p.FRESH001");
        std::fs::create_dir(&fresh).unwrap();
        let _ = std::process::Command::new("/bin/sh")
            .args(["-c", &test_snippet(&scratch), "sh", "/bin/true"])
            .args([&"0".repeat(64), "/nonexistent", "1"])
            .output()
            .unwrap();
        assert!(!stale.exists());
        assert!(fresh.exists());
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The digest-mismatch case, shared with the original test name.
    fn the_snippet_mismatch_case() {
        let scratch = std::env::temp_dir().join(format!("j410-snippet-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let program = relocated(&scratch, "/dev/null");
        let output = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &program,
                "sh",
                "/bin/true",
                &"0".repeat(64),
                "/nonexistent",
                "1",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(MISMATCH_CODE));
        // Root's line comes first (#795), then the refusal.
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            format!("{ROOT_LINE}\n{MISMATCH_LINE}")
        );
        assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0);
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    /// J569 P1 (#399, D274, D376): the terminal the password is typed to must
    /// be private to the infraternal agent.
    ///
    /// `elevate` types the opened password to an `openpty` terminal. Its
    /// `/dev/pts/N` belongs to the account (mode 0620), so any other process
    /// of that account can open it by path and `read` the line before su,
    /// sudo or doas does: no ptrace needed, so the agent being non-dumpable
    /// doesn't help. On the su path the line is the *root* password, and
    /// `choose` takes that path exactly when the account is not an admin. A
    /// local race on hd01 won 19 of 20 times against a reader already blocked
    /// with echo off (`/tmp/j569/ptyrace.py`, J569 evidence).
    ///
    /// The terminal is made by `elevate`'s own code ([`run`]), the same for
    /// every way, so the test runs a stand-in for su there: a `/bin/sh` that
    /// notes which terminal it got, prints su's prompt and waits. Nothing
    /// starts PAM and nothing runs as root, so the host's authentication log
    /// and any lockout counter stay untouched (real su logged a failed
    /// attempt for each try). With no secret, the try stops at the prompt.
    ///
    /// Meanwhile a thread of this account opens every new terminal device it
    /// can. Other tests (in this binary or beside it in the pool) open their
    /// own, ordinary terminals at the same time, and device numbers are
    /// reused, so an open counts only when it hit the stand-in's terminal
    /// while that try was running: the terminal is allocated to the try for
    /// that whole time, so nothing else can have its number (#798). No such
    /// open may succeed, and every try must have reported its terminal, so a
    /// check that saw nothing can't pass.
    #[tokio::test]
    async fn another_process_of_the_account_cannot_open_the_password_terminal() {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;
        let _watch = PASSWORD_TERMINAL_WATCH.lock().await;
        let notes = std::env::temp_dir().join(format!(
            "infraternal-pty-probe-{:032x}",
            uuid::Uuid::new_v4().as_u128()
        ));
        std::fs::create_dir(&notes).unwrap();
        let uid = nix::unistd::getuid().as_raw();
        let names = || -> std::collections::HashSet<std::ffi::OsString> {
            std::fs::read_dir("/dev/pts").map_or_default(|entries| {
                entries
                    .filter_map(|entry| entry.ok().map(|e| e.file_name()))
                    .collect()
            })
        };
        let before = names();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let watching = stop.clone();
        let scanner = std::thread::spawn(move || {
            let mut opened = Vec::new();
            while !watching.load(Ordering::Acquire) {
                for name in names() {
                    if before.contains(&name) || name == "ptmx" {
                        continue;
                    }
                    let path = std::path::Path::new("/dev/pts").join(&name);
                    if std::fs::metadata(&path).is_ok_and(|m| m.uid() == uid)
                        && std::fs::OpenOptions::new()
                            .read(true)
                            .custom_flags(nix::libc::O_NOCTTY | nix::libc::O_NONBLOCK)
                            .open(&path)
                            .is_ok()
                    {
                        opened.push((Instant::now(), path));
                    }
                }
                std::thread::yield_now();
            }
            opened
        });
        // Each try's terminal, with the time span the try held it.
        let mut tries = Vec::new();
        for index in 0..3 {
            let note = notes.join(index.to_string());
            let argv = vec![
                "-c".to_owned(),
                "tty > \"$1\"; printf 'Password: '; read line".to_owned(),
                "su-stand-in".to_owned(),
                note.to_string_lossy().into_owned(),
            ];
            let started = Instant::now();
            let attempt = run(
                Way::Su,
                "/bin/sh",
                &argv,
                "",
                None,
                &[0; 32],
                Duration::from_secs(5),
            )
            .await;
            let ended = Instant::now();
            assert!(attempt.is_ok_and(|done| done.elevated.is_none()));
            let terminal = std::fs::read_to_string(&note).unwrap_or_default();
            assert!(
                terminal.starts_with("/dev/"),
                "try {index} never reported its terminal ({terminal:?}); the check did not run"
            );
            tries.push((started, ended, std::path::PathBuf::from(terminal.trim())));
        }
        stop.store(true, Ordering::Release);
        let opened = scanner.join().unwrap();
        std::fs::remove_dir_all(&notes).unwrap();
        let breached: Vec<_> = opened
            .iter()
            .filter(|(at, path)| {
                tries.iter().any(|(started, ended, terminal)| {
                    path == terminal && started <= at && at <= ended
                })
            })
            .collect();
        assert!(
            breached.is_empty(),
            "another process of this account opened the password terminal {breached:?}"
        );
    }

    /// Whether `way` reaches its password prompt on this host, so a test can
    /// drive it with no secret and stop there without anything running as
    /// root. su needs a POSIX root shell; sudo and doas must be installed
    /// and must *not* let this account in without a password (then the
    /// snippet would run as root, which a test must never cause).
    fn prompts_here(way: Way) -> bool {
        let Some((program, _)) = command(way, MARK, ["", "", "", ""]) else {
            return false;
        };
        match way {
            Way::Su => {
                root_shell_is_posix(&std::fs::read_to_string("/etc/passwd").unwrap_or_default())
            }
            Way::Sudo | Way::Doas => std::process::Command::new(program)
                .args(["-n", "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| !status.success()),
            Way::SudoNoPassword => false,
        }
    }

    /// J716 A (#399, D274, D376): a sudo try ends within its bound, even when
    /// sudo can't be signalled.
    ///
    /// sudo spends part of its life with real uid 0, and then this account
    /// may not signal it: the `killpg` after the prompt fails with `EPERM`.
    /// `elevate` must still end the try (by hanging up the terminal) instead
    /// of waiting for sudo to give up on its own, which took more than 16
    /// minutes in J716's runs. With a wrong password the same kill happens
    /// at the second prompt, so a hang here is a "wrong password" that never
    /// reaches the person (D376).
    ///
    /// No secret is used: sudo stops at its prompt, nothing reaches PAM, and
    /// nothing runs as root. The limit is generous (it checks that the try
    /// ends, not how fast). sudo may take seconds before it prompts (on a
    /// host whose resolver stalls, it looks up the host name first), so a try
    /// may end at the prompt (`Failed`, no secret) or at the bound
    /// (`Timeout`); both kill sudo while it may run with real uid 0.
    #[tokio::test]
    async fn a_sudo_try_ends_within_its_bound() {
        /// The try's own bound, as `elevate` gets it.
        const BOUND: Duration = Duration::from_secs(15);
        /// Far past the bound plus the waits for the command to exit.
        const LIMIT: Duration = Duration::from_secs(60);
        if !prompts_here(Way::Sudo) {
            eprintln!("no sudo that prompts this account here; nothing to check");
            return;
        }
        for round in 0..3 {
            let attempt = tokio::time::timeout(
                LIMIT,
                elevate(
                    Way::Sudo,
                    None,
                    &[0; 32],
                    [
                        "/nonexistent/j723",
                        &"0".repeat(64),
                        "/nonexistent/j723.sock",
                        "65534",
                    ],
                    BOUND,
                ),
            )
            .await;
            let Ok(done) = attempt else {
                panic!(
                    "try {round}: elevate on sudo was still running after {LIMIT:?} (bound {BOUND:?})"
                );
            };
            let done = done.unwrap();
            assert!(done.elevated.is_none());
            assert!(
                matches!(done.outcome, Outcome::Failed | Outcome::Timeout),
                "try {round}: {:?}",
                done.outcome
            );
        }
    }

    /// J716 A, the real thing (#399, D376): a wrong sudo password is reported
    /// as wrong, within the bound the infraternal agent uses.
    ///
    /// This one reaches PAM and spends one failed login, so it never runs by
    /// default: it is ignored, and it also needs
    /// `INFRATERNAL_WRONG_PASSWORD_PROOF=1`. Run it as a throwaway account
    /// that is allowed sudo, with a password nobody types here, for example:
    /// `sudo -u <throwaway> env INFRATERNAL_WRONG_PASSWORD_PROOF=1 <test
    /// binary> --ignored --exact
    /// privilege_elevate::tests::a_wrong_sudo_password_is_reported_as_wrong`.
    /// The password typed is a fixed wrong one, so no secret is involved.
    #[tokio::test]
    #[ignore = "reaches PAM: run by hand as a throwaway account (see the doc comment)"]
    async fn a_wrong_sudo_password_is_reported_as_wrong() {
        /// The infraternal agent's own bound for one try (`ELEVATE_BOUND`).
        const BOUND: Duration = Duration::from_secs(60);
        if std::env::var_os("INFRATERNAL_WRONG_PASSWORD_PROOF").is_none_or(|on| on != "1") {
            eprintln!("INFRATERNAL_WRONG_PASSWORD_PROOF is not 1; nothing to check");
            return;
        }
        assert!(prompts_here(Way::Sudo), "no sudo that prompts this account");
        let started = std::time::Instant::now();
        let done = tokio::time::timeout(
            BOUND * 2,
            elevate(
                Way::Sudo,
                Some(b"infraternal-j723-not-the-password"),
                &[0; 32],
                [
                    "/nonexistent/j723",
                    &"0".repeat(64),
                    "/nonexistent/j723.sock",
                    "65534",
                ],
                BOUND,
            ),
        )
        .await
        .expect("elevate never returned")
        .unwrap();
        eprintln!(
            "WRONG_PASSWORD_PROOF outcome={:?} typed={} elapsed_ms={}",
            done.outcome,
            done.typed,
            started.elapsed().as_millis()
        );
        assert_eq!(done.outcome, Outcome::Wrong);
        assert!(done.typed);
        assert!(done.elevated.is_none());
        assert!(
            started.elapsed() < BOUND,
            "the answer came only at the bound"
        );
    }

    /// The children of this process right now, from every thread's
    /// `/proc/self/task/<tid>/children` list.
    fn children() -> Vec<u32> {
        let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
            return Vec::new();
        };
        tasks
            .filter_map(Result::ok)
            .filter_map(|task| std::fs::read_to_string(task.path().join("children")).ok())
            .flat_map(|list| {
                list.split_whitespace()
                    .filter_map(|pid| pid.parse().ok())
                    .collect::<Vec<u32>>()
            })
            .collect()
    }

    /// Whether `pid` holds a private terminal (a pts node of mode 000, which
    /// only `private_pty` makes), as far as this account can see. `None` when
    /// its descriptor table is closed to this account, which is exactly when
    /// another process of the account can't reach its descriptors either.
    fn holds_a_private_terminal(pid: u32) -> Option<bool> {
        use std::os::unix::fs::MetadataExt as _;
        let table = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
        Some(table.filter_map(Result::ok).any(|fd| {
            std::fs::read_link(fd.path()).is_ok_and(|to| to.starts_with("/dev/pts/"))
                && std::fs::metadata(fd.path()).is_ok_and(|node| {
                    nix::sys::stat::Mode::from_bits_truncate(node.mode()).is_empty()
                })
        }))
    }

    /// Whether `pid`, seen holding the private terminal while its program
    /// already reads as a setuid elevation command, closes its descriptor
    /// table (or exits) within `deadline`: `true` means it settled closed.
    ///
    /// `execve` of a setuid program points `/proc/<pid>/exe` at the new
    /// program before it marks the process undumpable and switches its
    /// credentials, so for a moment the table is still this account's to
    /// read, with the terminal inherited across the exec (J785, #525: the
    /// check failed at load ~65, when the scheduler stretches that moment).
    /// That moment is the same process this account just forked, so it is no
    /// wider than the fork-before-exec window the check already accepts. A
    /// setuid program that really stays reachable keeps its table open and
    /// still fails at the deadline.
    fn settles_closed(pid: u32, deadline: Duration) -> bool {
        let until = std::time::Instant::now() + deadline;
        loop {
            if holds_a_private_terminal(pid) != Some(true) {
                return true;
            }
            if std::time::Instant::now() >= until {
                return false;
            }
            // sleep: the kernel finishes a setuid exec on its own schedule; there is no event to wait on.
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// How many tries a way gets beyond its usual count while the scanner of
    /// [`only_the_agent_and_the_setuid_command_hold_the_password_terminal`]
    /// has not yet seen its program. A try types nothing, so more of them
    /// spend no password attempt.
    const EXTRA_TRIES: u32 = 20;

    /// J701 F1 (#399, D274, D376): the only processes that ever hold the
    /// password terminal are the infraternal agent (with its own fork before
    /// exec) and the setuid elevation command: su, sudo and doas, each one
    /// that is installed and prompts this account (J716 C).
    ///
    /// The private terminal stops new opens, but not a copy of a descriptor
    /// taken from a process that already holds one. Any ordinary program the
    /// account executes with the terminal open (such as `setsid --ctty`
    /// before it executes su) is dumpable, so another process of the account
    /// could take the descriptor through ptrace or `pidfd_getfd`.
    ///
    /// This is a structural check, not an attack: while the real su, sudo
    /// and doas paths run (no secret, so each stops at its prompt and
    /// nothing reaches PAM),
    /// a thread keeps reading `/proc/<pid>/fd` of every child of this
    /// process. Reading another process's descriptor table needs the same
    /// access as reaching its descriptors, and Yama's ptrace policy doesn't
    /// narrow it, so the check means the same under every `ptrace_scope`.
    /// Any child whose table it can read and that holds the terminal must be
    /// running this very binary (the fork before exec), judged by its program
    /// read just before and just after its table; after the setuid program
    /// is executed the table must be closed (a setuid program caught in the
    /// middle of its exec gets a moment to close it, see [`settles_closed`]). It also checks it saw each
    /// program it ran, so a scanner that sees nothing can't pass. It covers
    /// direct children only; the setuid program's own children run as root.
    ///
    /// Seeing each program is a race the scanner can lose: a try with no
    /// secret ends at the prompt, so sudo may live only milliseconds, and at
    /// high load the scanner thread can sleep through all of a way's tries
    /// (#1068: "never saw sudo" at load 27). So a way keeps getting tries,
    /// up to [`EXTRA_TRIES`] more, until the scanner reports it seen; the
    /// final check still requires every way seen. A name counts as seen only
    /// when it was read BEFORE a probe of that child's table, so seeing a
    /// program always means its table was checked after it was named. When
    /// the name changes across a probe (the fork before exec became the
    /// setuid program), the child is probed again under the new name, and
    /// only then is that name counted.
    ///
    /// The check runs alone, in its own copy of this test binary (#1068, #885).
    /// Every descriptor of the password terminal is close-on-exec from the
    /// moment it exists, but a fork copies close-on-exec descriptors too, and
    /// the kernel closes them only partway through `execve`: after it points
    /// `/proc/<pid>/exe` at the new program and before it renames the process.
    /// So when another test in this process runs `/bin/sh` while a try holds
    /// the terminal, the scanner can read that child for an instant as
    /// "<test thread> (/usr/bin/dash)" with the terminal still open, and
    /// fail. That moment is not reachable in the infraternal agent: the child
    /// keeps the agent's non-dumpable flag until after those descriptors are
    /// closed, and `pidfd_getfd` waits for the exec to finish. Here the test
    /// binary is dumpable, which is why the scanner can read its children at
    /// all. Alone, the only children are this check's own, so the rule stays
    /// as strict as before.
    #[tokio::test]
    async fn only_the_agent_and_the_setuid_command_hold_the_password_terminal() {
        use std::sync::atomic::{AtomicBool, Ordering};
        /// Set in the copy of the test binary that runs the check alone.
        const ALONE: &str = "INFRATERNAL_PASSWORD_TERMINAL_CHECK_ALONE";
        /// This test's full name, for `--exact`.
        const NAME: &str = "privilege_elevate::tests::only_the_agent_and_the_setuid_command_hold_the_password_terminal";
        let _watch = PASSWORD_TERMINAL_WATCH.lock().await;
        if std::env::var_os(ALONE).is_none() {
            let output = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--test-threads=1"])
                .env(ALONE, "1")
                .output()
                .await
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "the check failed in its own process:\n{stdout}{stderr}"
            );
            // An exit 0 that ran nothing (a wrong name) must not pass.
            assert!(
                stdout.contains(&format!("test {NAME} ... ok")) && stdout.contains(" 1 passed;"),
                "the check did not run in its own process:\n{stdout}{stderr}"
            );
            return;
        }
        // J716 C: every way in that prompts here, not only su. They share
        // the spawn code, but each setuid program is checked for itself.
        let ways: Vec<Way> = [Way::Su, Way::Sudo, Way::Doas]
            .into_iter()
            .filter(|way| prompts_here(*way))
            .collect();
        if ways.is_empty() {
            eprintln!("no su, sudo or doas that prompts this account here; nothing to check");
            return;
        }
        assert!(
            std::path::Path::new(&format!(
                "/proc/self/task/{}/children",
                nix::unistd::gettid()
            ))
            .exists(),
            "this kernel has no /proc children lists; the check can't run"
        );
        let own = std::fs::read_link("/proc/self/exe").unwrap();
        // The setuid programs these ways run, as `/proc/<pid>/exe` names
        // them (symlinks resolved), for the mid-exec case in `settles_closed`.
        let setuid_programs: Vec<std::path::PathBuf> = ways
            .iter()
            .filter_map(|way| command(*way, MARK, ["", "", "", ""]))
            .filter_map(|(program, _)| std::fs::canonicalize(program).ok())
            .collect();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let watching = stop.clone();
        // The names the scanner has seen, shared so a way can get more tries
        // until it shows up here.
        let seen = std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
        let seeing = seen.clone();
        let scanner = std::thread::spawn(move || {
            let mut reachable_holders = std::collections::BTreeSet::new();
            while !watching.load(Ordering::Acquire) {
                for pid in children() {
                    let comm = || {
                        std::fs::read_to_string(format!("/proc/{pid}/comm"))
                            .map_or_default(|name| name.trim().to_owned())
                    };
                    let mut name = comm();
                    // A child renames itself once, at its exec; the bound
                    // only guards against a child that keeps renaming.
                    for _ in 0..4 {
                        // The program is read before and after the descriptor
                        // table: a child may execute su (and close to this
                        // account) in between, which leaves no name to read.
                        // Either name, when readable, must be this binary.
                        let program = || std::fs::read_link(format!("/proc/{pid}/exe")).ok();
                        let before = program();
                        if holds_a_private_terminal(pid) == Some(true) {
                            for exe in [before, program()].into_iter().flatten() {
                                // A setuid command caught mid-exec closes its
                                // table moments later; one that stays open fails.
                                if exe != own
                                    && !(setuid_programs.contains(&exe)
                                        && settles_closed(pid, Duration::from_secs(10)))
                                {
                                    reachable_holders.insert(format!("{name} ({})", exe.display()));
                                }
                            }
                        }
                        // `name` was read before the probe just made, so it
                        // may count as seen.
                        let after = comm();
                        seeing
                            .lock()
                            .unwrap()
                            .insert(std::mem::replace(&mut name, after));
                        if name.is_empty() || seeing.lock().unwrap().contains(&name) {
                            break;
                        }
                    }
                }
            }
            reachable_holders
        });
        for way in &ways {
            // su prompts at once. sudo may take seconds (it can look up the
            // host name first), so it gets fewer, longer tries.
            let (tries, bound) = if *way == Way::Su {
                (10, Duration::from_secs(5))
            } else {
                (3, Duration::from_secs(15))
            };
            let mut made = 0;
            loop {
                let attempt = elevate(
                    *way,
                    None,
                    &[0; 32],
                    [
                        "/nonexistent/j702",
                        &"0".repeat(64),
                        "/nonexistent/j702.sock",
                        "65534",
                    ],
                    bound,
                )
                .await;
                assert!(attempt.is_ok_and(|done| done.elevated.is_none()));
                made += 1;
                let saw = seen.lock().unwrap().contains(way.word());
                if made >= tries && (saw || made >= tries + EXTRA_TRIES) {
                    break;
                }
            }
        }
        stop.store(true, Ordering::Release);
        let reachable_holders = scanner.join().unwrap();
        let seen = seen.lock().unwrap();
        assert!(
            reachable_holders.is_empty(),
            "a program this account can reach held the password terminal: {reachable_holders:?}"
        );
        for way in ways {
            assert!(
                seen.contains(way.word()),
                "the scanner never saw {}: {seen:?}",
                way.word()
            );
        }
    }
}
