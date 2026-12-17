//! The server's own computer as a device: the last part of `sudo infraternal server init
//! --system` (#901 G2, D512, own-device paper §4.4, §4.6, §6.1).
//!
//! After the server's own install has finished and been reported, `server init` sets up the
//! computer it runs on as an ordinary device, D, with exactly the code
//! `sudo infraternal up <address>` runs. It does that by running `up` itself as a child
//! process, so there is no second installer and nothing reaches the server that `up` would
//! not send:
//!
//! - **The origin is the operator's.** D gets only the `--public-origin` the operator typed,
//!   canonicalised by the roster's [`join_link::canonical_origin`], the same function that
//!   feeds the link and its digest. An origin made from the listener (`0.0.0.0`) is never
//!   used; without a usable origin D is skipped ([`device_origin`]).
//! - **The link stays on the terminal.** `up` writes the link and its QR code only to
//!   `/dev/tty`. Its stdin and stderr here are that terminal, and its stdout, which carries
//!   only `up`'s JSON result, comes back to this process. Nothing in that result, and nothing
//!   this module prints or returns, carries the link, the user code or the secret.
//! - **The request starts on Enter.** A join request lives ten minutes, and setup can take
//!   thirty, so no request exists until the person presses Enter at setup's last step. An
//!   expired request asks for Enter again, and the next `up` makes a new request with the
//!   same durable keys in `join/`.
//! - **"Installed" means committed, enrolled with this server and healthy** ([`classify`]).
//!   The enrolled server comes from `up`'s own reader, so a device of another server is
//!   never called joined. A re-run of `server init` reads D's state first and changes
//!   nothing that is already settled.
//! - **A failure here never undoes the server.** Every outcome is a [`State`] that
//!   `server init` reports beside the server's own result.

use std::fs::File;
use std::io::{self, BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use infraternal_roster::join_link;
use serde_json::{Value, json};

use crate::up_link::{LinkEndKind, LinkRefusal, LinkSituation, TRUSTED_TERMINAL, check_link_mode};
use crate::up_link_helper::{InstallState, JOIN_DATA, SETTLING};

/// Why `server init` did not set up the server's computer as a device. Each one has its own
/// complete `up <address>` path for later (#901 own-device paper §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Skip {
    /// A per-user `server init` installs no machine-wide device.
    PerUser,
    /// No `--public-origin`, or one that isn't a usable HTTPS origin (§4.4).
    NoOrigin,
    /// No controlling terminal to show the link on (cloud-init, CI, a service).
    NoTerminal,
    /// The terminal passes through the server, which would see the link (contract §4).
    Relayed,
    /// No program setup could run as `up` is proven root's: `/usr/local/bin/infraternal`, or
    /// this process's own program when that isn't there, could be changed by an account other
    /// than root (`up_program`). Setup runs nothing as root it can't prove (#901).
    UntrustedProgram,
}

impl Skip {
    /// The stable `reason` code in `server init --json`.
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::PerUser => "per_user",
            Self::NoOrigin => "no_origin",
            Self::NoTerminal => "no_terminal",
            Self::Relayed => "relayed",
            Self::UntrustedProgram => "untrusted_program",
        }
    }

    /// What the person reads, naming the command that sets the device up later. `origin` is
    /// the server's canonical origin ([`device_origin`]), or `None` when there is none; the
    /// command names it only as [`command_word`] gives it.
    pub(crate) fn text(self, origin: Option<&str>) -> String {
        let address = command_word(origin);
        match self {
            Self::PerUser => per_user_text(origin, None),
            Self::NoOrigin => format!(
                "This computer was not set up as a device: the server has no public address. Once it has one, run sudo infraternal up {address} in a terminal here.\nPass --public-origin <https-address> to infraternal server init to set it up automatically."
            ),
            Self::NoTerminal => format!(
                "This computer was not set up as a device: there is no terminal here to show its link. Run sudo infraternal up {address} in a terminal on this computer."
            ),
            Self::Relayed => format!(
                "This terminal passes through your server, so it can't show this computer's link. Run sudo infraternal up {address} over SSH or at the console."
            ),
            // `up` run as the person checks its own program before it asks for administrator
            // access, and prints how to get a fresh copy when it refuses one, so this way out
            // works whichever program the person's search path finds (D545).
            Self::UntrustedProgram => format!(
                "This computer was not set up as a device: the infraternal program here can be changed by an account other than root, so setup won't run it as root. Run infraternal up {address} in a terminal here, without sudo: it checks its own program before it asks for administrator access, and says how to get a fresh copy if it can't use this one."
            ),
        }
    }
}

/// The line a per-user `server init` ends with (#1123): the `up` command that adds this
/// computer as a device, naming a program `up` accepts.
///
/// `program` is this program's path as one shell word, when `up` started from it by this
/// account would take it (`up::program_for`): `up` run as the person checks its own program,
/// then asks sudo itself. Run with sudo, the person is root and a program in their home is
/// refused, which is why the line says "without sudo". `None` when `up` would refuse this
/// program or its path needs quoting: the line names `infraternal up` without sudo, which
/// says how to get a copy it can use.
pub(crate) fn per_user_text(origin: Option<&str>, program: Option<&str>) -> String {
    let address = command_word(origin);
    match program {
        Some(program) => format!(
            "To open terminals on this computer, run {program} up {address} in a terminal here, without sudo: it asks for administrator access itself."
        ),
        None => format!(
            "To open terminals on this computer, run infraternal up {address} in a terminal here, without sudo: it checks its own program before it asks for administrator access, and says how to get a fresh copy if it can't use this one."
        ),
    }
}

/// Where the server's computer stands as a device after `server init` (#901 own-device paper §4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// Committed, enrolled with this very server, and its service is active.
    Joined,
    /// Not joined yet: no request was made, or the last one ended. The durable keys, if any,
    /// stay in `join/`, and `sudo infraternal up <address>` continues.
    Pending,
    /// A failed first start made a link, so its keys can't be kept:
    /// `sudo infraternal up <address> --start-over` joins it again as a new device, with a new
    /// ID and keys, so the earlier record can't be used by anything (its cleanup is #1008).
    /// Never done automatically, and no step in Devices: nothing there can remove it yet.
    StartOver,
    /// `up` refused because this computer already has a finished install and the join asked to
    /// start over ([`LinkRefusal::InstalledStartOver`]). `server init` never asks `up` to start
    /// over, so this is a guard: should `up` ever end this way, the line is `up`'s own next
    /// step, never an unknown end (#901).
    InstalledStartOver,
    /// The install once finished, but its service isn't active now or it holds no enrollment.
    Unhealthy,
    /// The install finished, but its enrollment names another server: never reported as
    /// joined to this one (#901).
    OtherServer,
    /// An infraternal agent install `up` didn't make (no journal records it): an agent folder,
    /// a unit or its link, or a drop-in for the agent's unit, found by `server init` or refused
    /// by `up`. It may hold Secrets, so nothing here or in `up` moves it (#901,
    /// D545). `up`'s own commands that move it into a root-only folder the person keeps
    /// ([`opening`], from the same read that found it) are printed on the lines before the
    /// text, so the two never disagree; the person runs them, then `up`.
    Foreign,
    /// [`Self::Foreign`] as `up` refused it for a join settle's marker (the agent folder this
    /// join didn't make, `Ended::ForeignAgent`). `up`'s recovery printed its commands for a
    /// rerun with `--start-over`: once they move the folder, the marker is all that is left,
    /// which only `--start-over` goes on from (#901). So the line names that
    /// flag too, and the `--json` state is the same `foreign`.
    ForeignSettle,
    /// [`Self::ForeignSettle`] where `up` only named what it found and printed no command for
    /// it (a shared drop-in, a folder on the way another account may change): there are no
    /// commands above to run, so the line says so and asks the person to deal with it first
    /// (#901). Told apart after `up` ends by one read of the same paths `up` judged
    /// (`install::unmade_now`).
    ForeignNamed,
    /// An agent unit outside /etc/systemd/system (/run, /usr/lib or /lib): a package or
    /// another tool owns it. Like `up`'s refusal for it, the text names it with no command:
    /// whether to remove it is the person's call. Once it's gone, `server init`
    /// or `up` goes on. `up`'s preflight prints the commands for a foreign install first, so
    /// this state comes after [`Self::Foreign`], in the same order.
    PackagedAgent,
    /// D's install records couldn't be read (a locked or invalid journal, an unreadable
    /// folder). Never read as foreign: `up`'s root helper reads them itself and says why
    /// (#901 own-device paper §4.6).
    Unreadable,
    /// Not attempted; see [`Skip`].
    Skipped(Skip),
}

impl State {
    /// The stable `state` code in `server init --json`.
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Joined => "joined",
            Self::Pending => "pending",
            Self::StartOver => "start_over",
            Self::InstalledStartOver => "installed_start_over",
            Self::Unhealthy => "unhealthy",
            Self::OtherServer => "other_server",
            Self::Foreign | Self::ForeignSettle => "foreign",
            Self::ForeignNamed => "foreign_named",
            Self::PackagedAgent => "packaged_agent",
            Self::Unreadable => "unreadable",
            Self::Skipped(_) => "skipped",
        }
    }

    /// `data.device` of `server init --json`: the state and, for a skip, its reason. Never
    /// the link, the user code or the secret.
    pub(crate) fn json(self) -> Value {
        match self {
            Self::Skipped(skip) => json!({ "state": self.code(), "reason": skip.code() }),
            _ => json!({ "state": self.code() }),
        }
    }

    /// The line `server init` ends with, for a person. `origin` is the server's canonical
    /// origin ([`device_origin`]), or `None` when there is none; every command here names it
    /// only as [`command_word`] gives it, so the line never carries text a shell would read
    /// as more than the address.
    ///
    /// The joined line names no device: the device keeps no name of its own (its enrollment
    /// holds its ID and the server), and a name worked out here could differ from the one the
    /// server gave it, so the line says where to find it instead (#901).
    pub(crate) fn text(self, origin: Option<&str>) -> String {
        let address = command_word(origin);
        match self {
            Self::Joined => {
                "This computer is now a device of this server; you'll find it in Devices.".to_owned()
            }
            Self::Pending => format!(
                "This computer isn't a device yet. Run sudo infraternal up {address} in a terminal here to add it."
            ),
            Self::StartOver => format!(
                "This computer couldn't finish joining. To join it again as a new device, run sudo infraternal up {address} --start-over."
            ),
            // `up`'s own next step, as its result names it for this server: the commands it
            // printed above when the address can stand in a command, else how to run it again.
            Self::InstalledStartOver => {
                let refusal = super::Failure::Link(LinkRefusal::InstalledStartOver);
                let next = super::named_next(refusal, origin.unwrap_or_default())
                    .unwrap_or_else(|| refusal.text().1.to_owned());
                format!(
                    "This computer already has an infraternal install, so it wasn't added as a device. {next}"
                )
            }
            Self::Unhealthy => "This computer was added as a device, but its service isn't running. Run sudo systemctl status infraternal-agent.service.".to_owned(),
            Self::OtherServer => format!(
                "This computer is already a device of another server, so it wasn't added here. {}",
                other_server_steps(origin)
            ),
            // The commands above are `up`'s own (D545); "the same infraternal up command" in
            // their first line is the one named here.
            Self::Foreign => format!(
                "This computer has an infraternal agent install that this setup didn't make, so it wasn't added as a device and nothing was changed. Run the commands above, which keep its keys and any Secrets, then run sudo infraternal up {address}."
            ),
            Self::ForeignSettle => format!(
                "This computer has an infraternal agent install that this setup didn't make, so it wasn't added as a device and nothing was changed. Run the commands above, which keep its keys and any Secrets, then run sudo infraternal up {address} --start-over."
            ),
            // `up` printed a name and no command, so nothing here says "the commands above".
            Self::ForeignNamed => format!(
                "This computer has an infraternal agent install that this setup didn't make, so it wasn't added as a device and nothing was changed. infraternal up named it above and gave no command for it, since it may belong to other software. Once you've dealt with it, run sudo infraternal up {address} --start-over."
            ),
            // Another tool's install, so no command, as `up` says for it.
            Self::PackagedAgent => "This computer already has an infraternal agent service that a package or another tool installed, so it wasn't added as a device. Setup didn't make it, so whether to stop or remove it is your call; setup won't touch it.".to_owned(),
            Self::Unreadable => format!(
                "This computer's install records couldn't be read, so it wasn't added as a device. Run sudo infraternal up {address} in a terminal here; it finishes or says what's wrong."
            ),
            Self::Skipped(skip) => skip.text(origin),
        }
    }
}

/// The way out for [`State::OtherServer`]: `up`'s own trusted-copy commands, which get a
/// fresh copy where no other account can change it, uninstall the other server's install with
/// that copy, then join this server with it (`installed_start_over_steps`). The uninstall
/// removes `/usr/local/bin/infraternal`, so no later step may name `infraternal` on the
/// search path; every one runs the checked copy by its path (#901).
///
/// Where the origin can't be one shell word ([`command_word`]), the list stops after the
/// uninstall with `up`'s line that prints the copy's path, and the text says to run it with
/// this server's address. Where the installer gives no fresh copy, it is `up`'s uninstall
/// with the device's own program, and nothing after it (#1140).
fn other_server_steps(origin: Option<&str>) -> String {
    if super::fresh_copy_commands().is_none() {
        return super::UNINSTALL_WITHOUT_FRESH_COPY.to_owned();
    }
    if let Some(word) = origin.and_then(super::command_address) {
        return format!(
            "To add it here as a new device instead: {}",
            super::installed_start_over_steps(&word)
        );
    }
    let mut commands = Vec::from(super::TRUSTED_COPY_COMMANDS.map(str::to_owned));
    commands.push(r#"sudo "$copy" uninstall --agent --system"#.to_owned());
    commands.push(super::TRUSTED_COPY_RUN.to_owned());
    format!(
        "To add it here as a new device instead, run these commands. They make a new folder only you can open, get a fresh copy there, which the installer checks, check that no other account can change either, then uninstall this install with that copy. They stop at the first one that fails, and the last one prints the copy's path: run that path's up with this server's address.\n{}",
        super::chained(&commands)
    )
}

/// The server's address as the commands here print it: `up`'s own word for it
/// ([`super::command_address`], one shell word, an IPv6 literal in quotes), or `<address>`
/// when the origin is missing or can't be one, as `up`'s own generic steps name it.
///
/// An origin is valid in a URL long before it is safe in a pasted root command: a host such
/// as `a$(id).example` parses, and printed raw it would run (#901). So nothing here prints
/// the origin itself in a command.
fn command_word(origin: Option<&str>) -> String {
    origin
        .and_then(super::command_address)
        .unwrap_or_else(|| "<address>".to_owned())
}

/// The origin D joins, from the operator's `--public-origin` only (#901 own-device paper §4.4).
///
/// It is the roster's canonical form ([`join_link::canonical_origin`]: HTTPS, lower-case
/// host, the port only when it isn't 443, no path), so the link and its digest use exactly
/// it. The unspecified addresses `0.0.0.0` and `[::]` name no computer and are refused, as is
/// a missing origin: the server's fallback origin made from its listener is never used.
///
/// # Errors
/// [`Skip::NoOrigin`] when there is no usable origin.
pub(crate) fn device_origin(public_origin: Option<&str>) -> Result<String, Skip> {
    let origin = join_link::canonical_origin(public_origin.ok_or(Skip::NoOrigin)?)
        .map_err(|_| Skip::NoOrigin)?;
    let parsed = url::Url::parse(&origin).map_err(|_| Skip::NoOrigin)?;
    match parsed.host() {
        Some(url::Host::Ipv4(address)) if address.is_unspecified() => Err(Skip::NoOrigin),
        Some(url::Host::Ipv6(address)) if address.is_unspecified() => Err(Skip::NoOrigin),
        Some(_) => Ok(origin),
        None => Err(Skip::NoOrigin),
    }
}

/// What is on disk and in the service manager about D, read by root.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts, each read from its own place"
)]
pub(crate) struct Facts {
    /// Slice a's settle marker exists: an install was cut off between its pin and its
    /// commit, or an undo failed. Only the root helper's recovery may judge it.
    pub(crate) settling: bool,
    /// `up`'s install journal holds records, finished or not.
    pub(crate) journal: bool,
    /// The journal records a committed install (`up` commits after the first start).
    pub(crate) committed: bool,
    /// The agent folder or the agent's unit file exists.
    pub(crate) installed: bool,
    /// With no journal: `up` would print commands for an install it didn't make
    /// (`install::state_and_unmade`).
    pub(crate) foreign: bool,
    /// With no journal: an agent unit sits in /run, /usr/lib or /lib/systemd/system.
    pub(crate) packaged: bool,
    /// The agent folder holds the device's identity, and its enrollment names this server.
    /// Read only for a committed install.
    pub(crate) enrolled: bool,
    /// The committed install's enrollment names another server (#901).
    pub(crate) elsewhere: bool,
    /// `infraternal-agent.service` is active.
    pub(crate) active: bool,
}

/// D's settled state, or `None` when `up` has to run: nothing is installed yet, or an
/// unfinished install that `up` itself settles (#901 own-device paper §4.6 "Install states").
///
/// A pending join (durable keys in `join/`, a rolled-back first start) is `None` too: `up`
/// reuses its keys, and the root helper reports a start-over itself.
///
/// The settle marker comes first: with it, an identity in the agent folder may be a cut-off
/// install the root helper recovers, not a foreign agent, so every marked state goes to `up`
/// (#901 own-device paper §4.6 "settling").
pub(crate) const fn classify(facts: Facts) -> Option<State> {
    if facts.settling {
        return None;
    }
    if facts.committed {
        if facts.elsewhere {
            return Some(State::OtherServer);
        }
        return Some(if facts.installed && facts.enrolled && facts.active {
            State::Joined
        } else {
            State::Unhealthy
        });
    }
    if facts.journal {
        return None;
    }
    // Without a journal, in `up`'s preflight order (D545): the commands for an install `up`
    // didn't make, then a unit a package owns.
    if facts.foreign {
        return Some(State::Foreign);
    }
    if facts.packaged {
        return Some(State::PackagedAgent);
    }
    None
}

/// Read [`Facts`] alone under the filesystem `root` for the server at `origin`, with the
/// journal's expected `owner`: the test's own account where tests install through the real
/// installer under a private root. Setup itself reads the facts and their commands together
/// (`read_facts_and_steps`), so it is for tests only.
///
/// # Errors
/// The journal, a folder or the enrollment could not be read.
#[cfg(test)]
pub(crate) fn read_facts_owned(
    root: &Path,
    owner: u32,
    origin: &str,
    active: impl FnOnce() -> bool,
) -> io::Result<Facts> {
    read_facts_and_steps(root, owner, origin, active).map(|(facts, _)| facts)
}

/// One read of D: its [`Facts`], and `up`'s commands for an install it didn't make when the
/// facts call it foreign (`read_facts_and_steps`), so whatever prints the commands prints
/// the very ones the state was judged on.
pub(crate) type Reading = io::Result<(Facts, Option<String>)>;

/// A [`Reading`] as [`settle`] takes it, and its commands, if any.
fn split(reading: Reading) -> (io::Result<Facts>, Option<String>) {
    match reading {
        Ok((facts, steps)) => (Ok(facts), steps),
        Err(error) => (Err(error), None),
    }
}

/// Read [`Facts`] under the filesystem `root` (`/` in production) for the server at `origin`
/// (canonical, as [`device_origin`] gives it), with the journal's expected `owner` (root in
/// production; `active` asks the service manager), and `up`'s commands for an install it
/// didn't make when the facts call it foreign: both from one read of the journal and one
/// scan of the paths, so the commands printed are exactly what the foreign state was judged
/// on (#901).
///
/// # Errors
/// The journal, a folder or the enrollment could not be read, or `up` would only name what
/// it found, with no command.
fn read_facts_and_steps(
    root: &Path,
    owner: u32,
    origin: &str,
    active: impl FnOnce() -> bool,
) -> Reading {
    // The marker is probed before the journal or any folder: with it, only the root helper's
    // recovery may judge the install, and a locked or invalid journal must not decide first
    // (#901).
    if exists(&root.join(JOIN_DATA.trim_start_matches('/')).join(SETTLING))? {
        let facts = Facts {
            settling: true,
            ..Facts::default()
        };
        return Ok((facts, None));
    }
    // The journal is validated before "no records" is believed: a directory, a symlink, or a
    // file that isn't root's private regular file is an error (unreadable), never an absent
    // journal that would make the agent folder look foreign (#901). An empty valid
    // journal is what a finished rollback leaves (`Journal::clear`): no records. The commands
    // for an install `up` didn't make come from the same read, so the two can't disagree.
    let (install, unmade) = super::install::state_and_unmade(root, owner)?;
    let steps = match unmade {
        super::install::Unmade::Nothing => None,
        super::install::Unmade::Commands(steps) => Some(steps),
        // A path `up` only names, with no command, is nothing setup can hand over as commands
        // to run. It reads as unreadable, and `up`, which the line says to run, names it
        // itself.
        super::install::Unmade::Named => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "an install path up names with no command",
            ));
        }
    };
    let journal = install != InstallState::Absent;
    let committed = install == InstallState::Committed;
    let agent = root.join(super::SERVICE_DATA.trim_start_matches('/'));
    let unit = root.join(UNIT_FILE);
    let installed = exists(&agent)? || exists(&unit)?;
    // Only an install no journal records can be foreign, so only then is it judged (`steps`
    // is `None` otherwise), by `up`'s own list of what it would print commands for, so the
    // two never disagree (D545).
    let packaged = !journal && {
        let mut found = false;
        for unit in PACKAGED_UNITS {
            found |= exists(&root.join(unit))?;
        }
        found
    };
    let foreign = steps.is_some();
    // Which server the device joined comes from `up`'s own reader, so the two never disagree
    // (#901). It is read only for a committed install: before the commit no
    // state depends on it, and an unsafe enrollment there is `up`'s to report. An enrollment
    // that can't be read makes the facts unreadable, never joined.
    let (enrolled, elsewhere) = if committed {
        match super::link_flow::enrolled_origin(root)? {
            // Both sides in the roster's canonical form, so a trailing dot or a case
            // difference never reads as another server (#901).
            Some(enrolled)
                if join_link::canonical_origin(&enrolled).ok().as_deref() == Some(origin) =>
            {
                (exists(&agent.join(IDENTITY_FOLDER))?, false)
            }
            Some(_) => (false, true),
            None => (false, false),
        }
    } else {
        (false, false)
    };
    let facts = Facts {
        settling: false,
        journal,
        committed,
        installed,
        enrolled,
        elsewhere,
        foreign,
        packaged,
        active: installed && active(),
    };
    Ok((facts, steps))
}

/// D's settled state from a read of its facts: `None` when `up` has to run, and
/// [`State::Unreadable`] when the facts couldn't be read, never [`State::Foreign`].
pub(crate) fn settle(facts: &io::Result<Facts>) -> Option<State> {
    match facts {
        Ok(facts) => classify(*facts),
        Err(_) => Some(State::Unreadable),
    }
}

/// What setup knows before it hands the computer to `up`: D's settled state ([`settle`], `None`
/// when `up` has to run), and the text it prints above that state's line, `up`'s commands for
/// an install it didn't make, only when the state is [`State::Foreign`], whose line says to
/// run them. Both come from one read (`read_facts_and_steps`); [`opened`] prints them.
pub(crate) fn opening(
    root: &Path,
    owner: u32,
    origin: &str,
    active: impl FnOnce() -> bool,
) -> (Option<State>, Option<String>) {
    let (facts, steps) = split(read_facts_and_steps(root, owner, origin, active));
    let state = settle(&facts);
    let above = if state == Some(State::Foreign) {
        steps
    } else {
        None
    };
    (state, above)
}

/// [`opening`], with the text above the line said to `person`: what [`set_up`] does at the
/// terminal before it runs `up`, so a test that hands it its own [`Person`] reads exactly
/// what a person would see (#901, D545). D's settled state, `None` when `up` has to run.
pub(crate) fn opened(
    person: &mut impl Person,
    root: &Path,
    owner: u32,
    origin: &str,
    active: impl FnOnce() -> bool,
) -> Option<State> {
    let (state, above) = opening(root, owner, origin, active);
    if let Some(above) = above {
        person.say(&above);
    }
    state
}

/// The agent's unit file under the filesystem root, as `up` writes it.
const UNIT_FILE: &str = "etc/systemd/system/infraternal-agent.service";

/// Where a package or another tool would put the agent's unit: never written by `up`.
const PACKAGED_UNITS: [&str; 3] = [
    "run/systemd/system/infraternal-agent.service",
    "usr/lib/systemd/system/infraternal-agent.service",
    "lib/systemd/system/infraternal-agent.service",
];

/// The device identity's folder inside the agent folder, as the root helper moves it there.
const IDENTITY_FOLDER: &str = "node-identity";

/// Whether `path` exists, without following a final link.
fn exists(path: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// How one `up` run ended, from its exit status and JSON result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    /// `up` finished: the device joined and its service started.
    Joined,
    /// The request ended without a join, and how (slice a's `LinkEndKind`); a new request
    /// may follow.
    Link(LinkEndKind),
    /// The root helper refused: the person must start over (slice a's R1 rule).
    StartOver,
    /// `up` refused to start over on a finished install ([`State::InstalledStartOver`]).
    InstalledStartOver,
    /// `up` found an install it didn't make, changed nothing and printed the commands that
    /// move it aside (`LinkRefusal::ForeignAgentFolder`, `AgentInstalled` or
    /// `UnknownAgentUnit`; #901, D545).
    ForeignAgent,
    /// The server is reachable but its device connections are not set up yet, so it refused
    /// the agent link from the browser (the signed-in owner must finish "Set up device connections").
    ServerNotReady,
    /// Any other end, with `up`'s own one-line message for the person.
    Other(String),
}

/// What setup says for a result of `up` that contradicts itself ([`read_end`]).
const CONTRADICTORY_END: &str =
    "infraternal up gave a result that contradicts itself, so setup can't tell how it ended.";

/// Read how a child `up --json` ended. `stdout` is its whole standard output, which holds
/// only its JSON result.
///
/// Both halves of the envelope are read before either is believed: a join is a success exit
/// with `ok: true` and no `data.link` or `data.device_connections` end, and a link or
/// server-not-ready end is a failure that doesn't say `ok: true`. A result that claims both,
/// or a success exit without `ok: true`, is [`Ended::Other`], as is any code this doesn't
/// know: unknown stays unknown, and is never read as a join (#901).
pub(crate) fn read_end(success: bool, stdout: &[u8]) -> Ended {
    let result: Option<Value> = serde_json::from_slice(stdout).ok();
    let ok = result.as_ref().and_then(|value| value["ok"].as_bool());
    let link = result
        .as_ref()
        .and_then(|value| value["data"]["link"].as_str());
    let device_connections = result
        .as_ref()
        .and_then(|value| value["data"]["device_connections"].as_str());
    if link.is_some() && device_connections.is_some() {
        return Ended::Other(CONTRADICTORY_END.to_owned());
    }
    if (link.is_some() || device_connections.is_some()) && (success || ok == Some(true)) {
        return Ended::Other(CONTRADICTORY_END.to_owned());
    }
    if success && ok == Some(true) {
        return Ended::Joined;
    }
    if device_connections == Some("not_ready") {
        return Ended::ServerNotReady;
    }
    let ends = [
        LinkEndKind::Expired,
        LinkEndKind::CommitUnknown,
        LinkEndKind::Ended,
    ];
    if let Some(kind) = ends.into_iter().find(|kind| link == Some(kind.as_str())) {
        return Ended::Link(kind);
    }
    match link {
        Some(code) if code == LinkRefusal::StartOver.as_str() => Ended::StartOver,
        Some(code) if code == LinkRefusal::InstalledStartOver.as_str() => Ended::InstalledStartOver,
        Some(code)
            if code == LinkRefusal::ForeignAgentFolder.as_str()
                || code == LinkRefusal::AgentInstalled.as_str()
                || code == LinkRefusal::UnknownAgentUnit.as_str() =>
        {
            Ended::ForeignAgent
        }
        _ => Ended::Other(
            result
                .as_ref()
                .and_then(|value| value["message"].as_str())
                .unwrap_or("The device join could not be completed.")
                .to_owned(),
        ),
    }
}

/// The person at the controlling terminal: the only place the join steps are shown.
pub(crate) trait Person {
    /// Show `line`, then wait for Enter. `false` when the terminal closed.
    fn enter(&mut self, line: &str) -> bool;
    /// Show `line`.
    fn say(&mut self, line: &str);
}

/// Wait for the person, run `up` once per Enter, and settle D's state (#901 own-device paper §4.6).
///
/// `join` runs one `up`; `facts` reads D's state again after it, with the commands for an
/// install `up` didn't make ([`Reading`]). A request that ended without a join asks for
/// Enter again; a server whose device connections are not set up yet tells the person to
/// finish "Set up device connections" in the browser and waits for Enter again. Nothing here
/// starts a request on its own.
///
/// Where the state's line points at commands, they are ones setup prints itself, here, from
/// the read that judged the state: never output of `up`'s that setup only assumes was shown
/// (#901).
pub(crate) fn drive(
    person: &mut impl Person,
    mut join: impl FnMut() -> io::Result<Ended>,
    mut facts: impl FnMut() -> Reading,
) -> State {
    let mut prompt = "When setup asks for this computer, press Enter here.";
    loop {
        if !person.enter(prompt) {
            return State::Pending;
        }
        match join() {
            Ok(Ended::Joined) => {
                return match settle(&split(facts()).0) {
                    Some(State::Joined) => State::Joined,
                    Some(State::Unreadable) => State::Unreadable,
                    _ => State::Unhealthy,
                };
            }
            Ok(Ended::Link(LinkEndKind::Expired)) => {
                prompt = "This link expired. Press Enter for a new one.";
            }
            // After this computer signed, the server may have recorded it even though `up`
            // saw no commit (contract §7 step 6): say so before offering a new request.
            Ok(Ended::Link(LinkEndKind::CommitUnknown)) => {
                person.say(
                    "This device's approval may already have gone through. Check Devices on the server before you approve it again.",
                );
                prompt = "Press Enter to try again.";
            }
            Ok(Ended::Link(LinkEndKind::Ended)) => {
                prompt = "Your server ended this request. Press Enter for a new link.";
            }
            Ok(Ended::ServerNotReady) => {
                prompt = "Your server isn't ready to add devices yet. In the browser, finish \"Set up device connections\", then press Enter here.";
            }
            Ok(Ended::StartOver) => return State::StartOver,
            Ok(Ended::InstalledStartOver) => return State::InstalledStartOver,
            // `up` refused over an install it didn't make; the facts may only say "run up" (a
            // kept marker), so the state is foreign, whose line says to run the commands
            // above, then `up` with --start-over. `set_up` reads what is there and prints
            // those commands itself (`foreign_settle`).
            Ok(Ended::ForeignAgent) => return State::ForeignSettle,
            // An end this doesn't know is never a join, whatever the disk shows: the disk
            // may hold an earlier install, and only `up`'s own result says it finished now.
            // Every other settled state still reads from the disk (#901).
            Ok(Ended::Other(message)) => {
                person.say(&message);
                let (facts, steps) = split(facts());
                return match settle(&facts) {
                    Some(State::Joined) | None => State::Pending,
                    // The foreign line says to run the commands above: setup prints them
                    // itself, from this same read. A foreign state is only ever judged with
                    // commands, so none here is a read that disagrees with itself.
                    Some(State::Foreign) => steps.map_or(State::Unreadable, |steps| {
                        person.say(&steps);
                        State::Foreign
                    }),
                    Some(state) => state,
                };
            }
            Err(_) => {
                person.say("infraternal up could not be started.");
                return State::Pending;
            }
        }
    }
}

/// The controlling terminal as a [`Person`].
struct Terminal {
    /// `/dev/tty`, read and write.
    tty: File,
}

impl Person for Terminal {
    fn enter(&mut self, line: &str) -> bool {
        if writeln!(self.tty, "\n{line}").is_err() {
            return false;
        }
        let Ok(reader) = self.tty.try_clone() else {
            return false;
        };
        let mut answer = String::new();
        matches!(BufReader::new(reader).read_line(&mut answer), Ok(read) if read > 0)
    }

    fn say(&mut self, line: &str) {
        let _ = writeln!(self.tty, "{line}");
    }
}

/// Set up the server's computer as a device after `server init --system` installed the
/// server. `public_origin` is the operator's `--public-origin`. Returns D's state for the
/// server's result; it never fails the server's install.
pub(crate) fn set_up(public_origin: Option<&str>) -> State {
    let origin = match device_origin(public_origin) {
        Ok(origin) => origin,
        Err(skip) => return State::Skipped(skip),
    };
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty");
    // Slice a's check, the same one `up` makes: the marker in this process's environment or
    // in any ancestor's start-up environment, which `sudo`'s env_reset can't hide (#901
    // own-device paper §4.6; it is best effort, so the person runs this from a terminal they
    // trust).
    let relayed = crate::relayed_session::session_is_relayed();
    if let Err(refusal) = check_link_mode(LinkSituation {
        terminal: tty.is_ok(),
        relayed,
        holds_anchor: false,
        rejoin: false,
    }) {
        return State::Skipped(match refusal {
            LinkRefusal::RelayedSession => Skip::Relayed,
            _ => Skip::NoTerminal,
        });
    }
    let Ok(tty) = tty else {
        return State::Skipped(Skip::NoTerminal);
    };
    let root = Path::new("/");
    // Proven before anything is read or shown: setup runs `up` as root, so a program another
    // account could swap is never run (#901).
    let Some(program) = up_program(
        root,
        Path::new(super::PATH_BINARY),
        std::env::current_exe().ok().as_deref(),
        0,
    ) else {
        return State::Skipped(Skip::UntrustedProgram);
    };
    let mut person = Terminal { tty };
    // The foreign line says to run the commands above: `up`'s own, printed as `up` prints
    // them (D545), from the same read that judged the state.
    if let Some(state) = opened(&mut person, root, 0, &origin, service_active) {
        return state;
    }
    person.say(&format!(
        "\nTo finish setup, run this in a second terminal on this computer:\n\n  sudo infraternal server setup-token\n\nthen open {origin} and enter the token.\n\n{TRUSTED_TERMINAL}"
    ));
    let child_tty = person.tty.try_clone();
    let state = drive(
        &mut person,
        || {
            let tty = child_tty
                .as_ref()
                .map_err(|error| io::Error::from(error.kind()))?;
            run_up(&program, &origin, tty)
        },
        || read_facts_and_steps(root, 0, &origin, service_active),
    );
    if state == State::ForeignSettle {
        // `up` has ended and holds no lock, so the paths it judged can be read again.
        return foreign_settle(
            &mut person,
            &super::install::unmade_now(root, 0, super::install::manual::Rerun::StartOver),
        );
    }
    state
}

/// The end of a join `up` refused over an install it didn't make, from `finding`, one read
/// of what is there now (`foreign_end`). When that read has commands, setup prints them
/// to `person` itself, right above the line that says to run them: `up` may have only named
/// what it found, or found something else, and its result doesn't say which, so the line
/// never points at commands setup didn't print (#901).
fn foreign_settle(person: &mut impl Person, finding: &io::Result<super::install::Unmade>) -> State {
    if let Ok(super::install::Unmade::Commands(steps)) = finding {
        person.say(steps);
    }
    foreign_end(finding)
}

/// The state for a join `up` refused over an install it didn't make, from `finding`, what
/// is there now: [`State::ForeignSettle`] only when there are commands to run, which
/// [`foreign_settle`] prints; [`State::ForeignNamed`] when `up` could only name it, so there
/// are no commands. A look that finds nothing to act on disagrees with `up`'s refusal
/// (something changed in between), and one that can't be read says nothing sure: both are
/// [`State::Unreadable`], whose line says to run `up` here, which finishes or says what's
/// wrong, never a line that points at commands that may not be there (#901). `up`'s result
/// carries no name-only flag, so this second look is how the two are told apart (#1036).
fn foreign_end(finding: &io::Result<super::install::Unmade>) -> State {
    match finding {
        Ok(super::install::Unmade::Commands(_)) => State::ForeignSettle,
        Ok(super::install::Unmade::Named) => State::ForeignNamed,
        Ok(super::install::Unmade::Nothing) | Err(_) => State::Unreadable,
    }
}

/// Whether `infraternal-agent.service` is active, asked through the trusted `systemctl`.
fn service_active() -> bool {
    let Ok(systemctl) =
        super::trusted_tool(&super::SYSTEMCTL_CANDIDATES, super::Failure::NoSystemd)
    else {
        return false;
    };
    Command::new(systemctl)
        .args(["is-active", "--quiet", super::SERVICE_NAME])
        .env_clear()
        .env("PATH", super::HELPER_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Run `up <origin> --json` once, with `program`, the one [`up_program`] proved. Its stdin
/// and stderr are the terminal, where it shows the link; its stdout, which holds only its
/// JSON result, comes back here and is read by [`read_end`].
fn run_up(program: &Path, origin: &str, tty: &File) -> io::Result<Ended> {
    let output = Command::new(program)
        .arg("up")
        .arg(origin)
        .arg("--json")
        .stdin(tty.try_clone()?)
        .stderr(tty.try_clone()?)
        .stdout(Stdio::piped())
        .output()?;
    Ok(read_end(output.status.success(), &output.stdout))
}

/// The program setup runs as `up` under the filesystem `root` (`/` in production), as the
/// path it is proven at, or `None` when it can't be proven `owner`'s (root in production).
///
/// `path_binary` (`/usr/local/bin/infraternal` under `root`) comes first: a system server
/// install publishes it, and it is what `sudo infraternal up` finds in the person's search
/// path, so setup runs the program the printed commands name. Only when nothing is there does
/// setup fall back to `own`, this process's own program. A `path_binary` that is there but
/// can't be proven is never passed over for `own`: the printed commands would then name a
/// program setup refused (#901).
///
/// Setup runs `up` as root, before `up`'s own check of its program (`LocalExecutable`) runs,
/// so this check is root's own: see [`proven_program`].
fn up_program(root: &Path, path_binary: &Path, own: Option<&Path>, owner: u32) -> Option<PathBuf> {
    match std::fs::symlink_metadata(path_binary) {
        Ok(_) => proven_program(root, path_binary, owner),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            own.and_then(|own| proven_program(root, own, owner))
        }
        Err(_) => None,
    }
}

/// `program`'s real path under `root` when only `owner` can change it, else `None`.
///
/// The path is resolved once (a link such as `/usr/local/bin/infraternal` leads to its
/// image), then walked again from `root` one folder at a time, never following a link
/// (`pinned::walk`): every folder on the way must be `owner`'s and not writable by group or
/// others, and the program a regular file of `owner`'s that group and others can't write.
/// Once that holds, only `owner` can change what the path names, so running it by that path
/// runs what was checked.
///
/// The path setup was given (the selector, such as `/usr/local/bin/infraternal`) is checked
/// first, before it is resolved: its own folders must pass the same rule
/// ([`selector_proven`]). Otherwise an account that may write `/usr/local/bin` could point
/// the link at any program of `owner`'s, which the walk of the image alone would pass (#901).
///
/// Rejected: checking the program's own file only, which a folder another account can write
/// lets that account swap; and following the link at run time, which would run what the link
/// names then, not what was proven.
fn proven_program(root: &Path, program: &Path, owner: u32) -> Option<PathBuf> {
    let canonical_root = std::fs::canonicalize(root).ok()?;
    let top = super::pinned::open_root(&canonical_root, owner).ok()?;
    if !selector_proven(&top, root, &canonical_root, program, owner) {
        return None;
    }
    let root = canonical_root;
    let program = std::fs::canonicalize(program).ok()?;
    let relative = program.strip_prefix(&root).ok()?;
    let name = relative.file_name()?.to_str()?;
    let folders = relative.parent()?.to_str()?;
    let folder = if folders.is_empty() {
        top
    } else {
        super::pinned::walk(&top, folders, owner).ok().flatten()?
    };
    let found = super::pinned::stat_at(&folder, name).ok().flatten()?;
    (super::pinned::is(&found, nix::libc::S_IFREG)
        && found.st_uid == owner
        && found.st_mode & 0o022 == 0)
        .then_some(program)
}

/// Whether the folders that hold `selector`, the path setup was given, are all `owner`'s
/// and not writable by group or others, walked from `top` (the open `root`) one at a time
/// without following a link (`pinned::walk`). `selector` is under `root` as given, or under
/// its real path `canonical_root`.
///
/// What a path names is decided by its folders: whoever may write the folder holding a link
/// may point it anywhere. So the selector's own folders are held to the rule the resolved
/// image's are, and a folder on the way that is a link fails too, rather than being
/// resolved. A selector with no folder under the root has none to check (#901).
fn selector_proven(
    top: &super::pinned::Folder,
    root: &Path,
    canonical_root: &Path,
    selector: &Path,
    owner: u32,
) -> bool {
    let Ok(relative) = selector
        .strip_prefix(root)
        .or_else(|_| selector.strip_prefix(canonical_root))
    else {
        return false;
    };
    let Some(folders) = relative.parent().and_then(Path::to_str) else {
        return false;
    };
    folders.is_empty() || matches!(super::pinned::walk(top, folders, owner), Ok(Some(_)))
}

/// The origin, state, wait-loop and copy tests (#901 own-device paper §10.2).
#[cfg(test)]
#[path = "up_server_device_tests.rs"]
mod tests;
