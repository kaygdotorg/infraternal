//! What the service manager would really run for `up`'s two root units, the infraternal
//! agent's and the host firewall loader's, checked against what `up` writes before either
//! starts (#801 L1; #901). The firewall
//! loader unit a person wrote by hand, which `up` takes over and a rollback puts back and
//! restarts as root, gets the same proof against the one shape `up` accepts for it, before
//! the takeover and before the restart.
//!
//! The unit file's bytes are not enough: drop-ins can change what a service runs, or as
//! whom, without touching the file. Drop-ins for every service (`service.d`, `-.service.d`)
//! are common and harmless (some distributions ship one that only sets
//! `TimeoutStopFailureMode=`), so they are not refused for existing; instead the effective
//! unit must match an allow-list. Any other drop-in the manager applies is one for this unit
//! (`<unit>.service.d`) or for every `infraternal-` unit (`infraternal-.service.d`); `up`
//! writes neither, so either is refused and named, with no command: the prefix one is shared
//! by every infraternal service on the device, so it is never `up`'s to move.
//!
//! Every property that can change what code runs, or as whom, is read from the manager and
//! must equal ours exactly; an empty value counts as ours only where ours is empty:
//! the eight `Exec*` command lists (path, every argument, and whether a failure is ignored,
//! with no extra commands), who it runs as (`User`, `Group`, `DynamicUser`,
//! `SupplementaryGroups`, `PAMName`, the security labels), what it sees (`RootDirectory`,
//! `RootImage` and its options, `RootMStack`, `MountImages`, `ExtensionImages`,
//! `ExtensionDirectories`, `BindPaths`, `BindReadOnlyPaths`, `TemporaryFileSystem`,
//! `WorkingDirectory`, the namespace paths), what it is given (`Environment`,
//! `EnvironmentFiles`, `UnsetEnvironment`, `PassEnvironment`, `ExecSearchPath`, `OpenFile`,
//! every credential setting) and `FragmentPath`. The list follows the property history in
//! `org.freedesktop.systemd1(5)` as of systemd 262.
//!
//! The values are read with `busctl get-property`, not `systemctl show`: `busctl` prints
//! each value with its D-Bus type, strings quoted and escaped, so a command's arguments are
//! read one by one, and a property the manager doesn't know is an error. `systemctl show`
//! joins arguments with spaces and prints nothing alike for an empty list, an unknown
//! property and some set values, so it can't prove any of this.
//!
//! A property is asked for only from the systemd version that added it; an older manager
//! can't apply a setting it doesn't know. The version is the running manager's own `Version`
//! property, never the `systemctl` client's, which can differ after an upgrade that hasn't
//! re-executed the manager. Each "since" version is the one the property history gives, or
//! an earlier one where it is unsure: asking too early only refuses, asking too late would
//! miss a setting. Anything else fails closed: no answer, an answer that can't be read, a
//! version that isn't a number first, or a property the version should know and doesn't.
//! Each cause is named in the refusal.
//!
//! A refusal never prints an environment value or a credential: only their names and the
//! files they come from, since either can hold a secret.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::super::{
    HOST_FIREWALL_SERVICE, RELEASE_CLI_IMAGE, SERVICE_BINARY, SERVICE_DATA, SERVICE_NAME,
};

/// The manager's bus name.
const MANAGER: &str = "org.freedesktop.systemd1";
/// The manager's own object, which has its `Version`.
const MANAGER_OBJECT: &str = "/org/freedesktop/systemd1";
/// The manager's own interface.
const MANAGER_INTERFACE: &str = "org.freedesktop.systemd1.Manager";
/// The interface of a service's own settings.
const SERVICE_INTERFACE: &str = "org.freedesktop.systemd1.Service";
/// The interface every unit has.
const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
/// The oldest systemd this check can read: the one that added `DynamicUser=`.
const OLDEST: u32 = 232;
/// The drop-in folder names that apply to every service alike. Any other drop-in the
/// manager applies to one of `up`'s units is that unit's own or every `infraternal-` unit's.
const SHARED_DROP_INS: [&str; 2] = ["service.d", "-.service.d"];

/// A root unit whose effective form `up` proves: one of the two it publishes and starts, or
/// the hand-written firewall loader unit it takes over and may put back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::up) enum Unit {
    /// The infraternal agent's unit. `with_pre` for the units that run the `SELinux` label
    /// step first (every one but the oldest).
    Agent {
        /// Whether the unit has the label step.
        with_pre: bool,
    },
    /// The host firewall loader's unit, which runs as root before the network is up.
    Firewall,
    /// The system server's host firewall loader unit, which `up` keeps as it is on the server's
    /// own device (`server_firewall_unit`, #1063): the same unit, run from the server's
    /// proven CLI copy ([`RELEASE_CLI_IMAGE`]) instead of the agent's binary.
    ServerFirewall,
    /// The firewall loader unit a person wrote by hand, at the same path, that `up` takes
    /// over and a rollback restores: it may only load `/etc/nftables/infraternal-host.nft`
    /// with `nft`, after an optional `nft delete table inet infraternal_host` (the shape
    /// `host_firewall::known_hand_firewall_unit` accepts in the file), and nothing else.
    HandFirewall,
}

impl Unit {
    /// The unit's name.
    pub(in crate::up) fn service(self) -> &'static str {
        match self {
            Self::Agent { .. } => SERVICE_NAME,
            Self::Firewall | Self::ServerFirewall | Self::HandFirewall => HOST_FIREWALL_SERVICE,
        }
    }

    /// The unit's D-Bus object (its name escaped as the manager escapes unit names in object
    /// paths).
    fn object(self) -> &'static str {
        match self {
            Self::Agent { .. } => "/org/freedesktop/systemd1/unit/infraternal_2dagent_2eservice",
            Self::Firewall | Self::ServerFirewall | Self::HandFirewall => {
                "/org/freedesktop/systemd1/unit/infraternal_2dfirewall_2eservice"
            }
        }
    }

    /// The unit file `up` publishes for it (for the hand-written one, where it was).
    fn published(self) -> &'static str {
        match self {
            Self::Agent { .. } => "/etc/systemd/system/infraternal-agent.service",
            Self::Firewall | Self::ServerFirewall | Self::HandFirewall => {
                "/etc/systemd/system/infraternal-firewall.service"
            }
        }
    }

    /// Whether `listed`, the manager's command list `name`, is one this unit may run: exactly
    /// [`Unit::expected_exec`] for `up`'s own units, [`hand_runs`] for the hand-written one.
    fn runs(self, name: &str, listed: &[(String, Vec<String>, bool)]) -> bool {
        match self {
            Self::HandFirewall => hand_runs(name, listed),
            _ => listed == self.expected_exec(name),
        }
    }

    /// The command lists `up`'s unit has for `name`. Each is (path, arguments, failure
    /// ignored).
    fn expected_exec(self, name: &str) -> Vec<(String, Vec<String>, bool)> {
        let owned = |words: &[&str]| words.iter().map(|word| (*word).to_owned()).collect();
        match (self, name) {
            (Self::Agent { with_pre: true }, "ExecStartPre") => vec![(
                "/bin/sh".to_owned(),
                vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    format!("[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t {SERVICE_BINARY}"),
                ],
                true,
            )],
            (Self::Agent { .. }, "ExecStart") => vec![(
                SERVICE_BINARY.to_owned(),
                owned(&[SERVICE_BINARY, "agent", "run", "--data", SERVICE_DATA]),
                false,
            )],
            (Self::Firewall, "ExecStart") => vec![(
                SERVICE_BINARY.to_owned(),
                owned(&[SERVICE_BINARY, "__host-firewall-apply"]),
                false,
            )],
            (Self::ServerFirewall, "ExecStart") => vec![(
                RELEASE_CLI_IMAGE.to_owned(),
                owned(&[RELEASE_CLI_IMAGE, "__host-firewall-apply"]),
                false,
            )],
            _ => Vec::new(),
        }
    }
}

/// The rules file the hand-written firewall loader unit loads.
const HAND_RULES: &str = "/etc/nftables/infraternal-host.nft";

/// Whether the command list `name` of the hand-written firewall loader unit is one `up`
/// accepts: `ExecStart` exactly one `nft -f /etc/nftables/infraternal-host.nft`;
/// `ExecStartPre` none, or one `nft delete table inet infraternal_host`; every other list
/// empty. `nft` is any absolute path whose file name is `nft`, run under its own path as
/// its first argument; a failure may be ignored (`-`), as the file allows.
fn hand_runs(name: &str, listed: &[(String, Vec<String>, bool)]) -> bool {
    let nft = |(path, arguments, _): &(String, Vec<String>, bool), rest: &[&str]| {
        let program = Path::new(path);
        program.is_absolute()
            && program.file_name().is_some_and(|file| file == "nft")
            && arguments.first() == Some(path)
            && arguments.get(1..).is_some_and(|tail| tail == rest)
    };
    match (name, listed) {
        ("ExecStart", [command]) => nft(command, &["-f", HAND_RULES]),
        ("ExecStartPre", [command]) => {
            nft(command, &["delete", "table", "inet", "infraternal_host"])
        }
        ("ExecStart", _) => false,
        (_, listed) => listed.is_empty(),
    }
}

/// The command lists a service can run, each with the systemd version that added it.
const EXEC: [(&str, u32); 8] = [
    ("ExecCondition", 243),
    ("ExecStartPre", 0),
    ("ExecStart", 0),
    ("ExecStartPost", 0),
    ("ExecReload", 0),
    ("ExecReloadPost", 259),
    ("ExecStop", 0),
    ("ExecStopPost", 0),
];

/// The other settings that change what runs, as whom, or with what, which must all be empty
/// (or `false`) as in `up`'s units, each with the systemd version that added it (0: older
/// than [`OLDEST`]).
const EMPTY: [(&str, u32); 33] = [
    ("User", 0),
    ("Group", 0),
    ("DynamicUser", 232),
    ("SupplementaryGroups", 0),
    ("PAMName", 0),
    ("SELinuxContext", 0),
    ("AppArmorProfile", 0),
    ("SmackProcessLabel", 0),
    ("UserNamespacePath", 259),
    ("NetworkNamespacePath", 242),
    ("RootDirectory", 0),
    ("RootImage", 233),
    ("RootImageOptions", 247),
    ("RootMStack", 260),
    ("MountImages", 247),
    ("ExtensionImages", 248),
    ("ExtensionDirectories", 251),
    ("Environment", 0),
    ("EnvironmentFiles", 0),
    ("UnsetEnvironment", 235),
    ("PassEnvironment", 228),
    ("ExecSearchPath", 250),
    ("WorkingDirectory", 0),
    ("BindPaths", 233),
    ("BindReadOnlyPaths", 233),
    ("TemporaryFileSystem", 238),
    ("OpenFile", 253),
    ("LoadCredential", 247),
    ("LoadCredentialEncrypted", 250),
    ("SetCredential", 247),
    ("SetCredentialEncrypted", 250),
    ("ImportCredential", 254),
    ("ImportCredentialEx", 257),
];

/// Why the effective unit is not `up`'s, in words for the person.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::up) enum Disagreement {
    /// The manager couldn't be asked or its answer couldn't be read; the cause.
    Unreadable(String),
    /// A setting differs from `up`'s: its name, the value the manager reports, and the
    /// drop-ins that apply to every service on the device (one of which sets it, when there
    /// are any).
    Setting {
        /// The setting that differs.
        name: &'static str,
        /// The manager's answer for it, as `busctl` printed it, so the person can find the
        /// line that sets it (orch on r13c); for an environment or credential setting only
        /// the names and source files in it ([`redacted`]).
        value: String,
        /// Drop-ins for every service that apply to this unit.
        shared: Vec<PathBuf>,
    },
    /// A drop-in that is not for every service applies to the unit: one for the unit itself,
    /// or one for every unit whose name starts `infraternal-`. `up` writes neither.
    DropIn(PathBuf),
}

impl Disagreement {
    /// What `up` prints about `unit`: the cause with the exact setting and value, and for a
    /// shared drop-in that it affects every service on the device. Shared configuration
    /// belongs to whoever manages the device's services: it is named, never given a command
    /// (orch on r13c).
    pub(in crate::up) fn text(&self, unit: Unit) -> String {
        // The value is the manager's text; escaped so it can't break the line it is on.
        let shown = super::inspect::shown;
        let service = unit.service();
        let file = |path: &Path| {
            let file = shown(&path.to_string_lossy()).into_owned();
            match super::inspect::package_of(path) {
                Some(package) => format!("{file} (from the package {package})"),
                None => file,
            }
        };
        match self {
            Self::Unreadable(cause) => format!(
                "Couldn't confirm what the service manager would run for {service} ({cause}), so up stops here."
            ),
            Self::Setting {
                name,
                value,
                shared,
            } if shared.is_empty() => format!(
                "The service manager would run {service} with {name} set to {}, which infraternal up didn't write, so up stops here.",
                shown(value)
            ),
            Self::Setting {
                name,
                value,
                shared,
            } => {
                let files: Vec<String> = shared.iter().map(PathBuf::as_path).map(&file).collect();
                format!(
                    "The service manager would run {service} with {name} set to {}, which infraternal up didn't write, so up stops here. These drop-in files apply to it and to every other service on this device: {}. One of them sets {name}. They belong to whoever manages this device's services, so whether to change them is that person's call; infraternal up won't touch them.",
                    shown(value),
                    files.join(", ")
                )
            }
            Self::DropIn(path) if for_every_infraternal_unit(path) => format!(
                "The drop-in file {} changes how the service manager would run {service}, so up stops here. It applies to every service whose name starts with infraternal-, a server's too, so infraternal up won't move it; whether to change it is the call of whoever manages this device's services.",
                file(path.as_path())
            ),
            Self::DropIn(path) => format!(
                "The drop-in file {} changes how the service manager would run {service}, so up stops here. {}",
                file(path.as_path()),
                super::inspect::OTHER_SOFTWARE
            ),
        }
    }
}

/// Whether the drop-in at `path` sits in the folder for every unit whose name starts
/// `infraternal-`.
fn for_every_infraternal_unit(path: &Path) -> bool {
    path.parent()
        .and_then(Path::file_name)
        .is_some_and(|folder| folder == "infraternal-.service.d")
}

/// Whether `name` is a setting whose values can hold a secret: environment values and
/// credentials.
fn secret_bearing(name: &str) -> bool {
    matches!(
        name,
        "Environment" | "UnsetEnvironment" | "SetCredential" | "SetCredentialEncrypted"
    )
}

/// The manager's answer for `name` as a refusal may show it: unchanged for most settings;
/// for an environment setting only each variable's name (`NAME=…`), and for a set credential
/// only its name (`name=…`). Files and globs a setting reads from are shown, as they hold no
/// secret themselves. An answer that can't be taken apart shows nothing of its values.
pub(in crate::up) fn redacted(name: &str, answer: &str) -> String {
    const HIDDEN: &str = "(values not shown)";
    if !secret_bearing(name) {
        return answer.to_owned();
    }
    let Some(words) = words(answer) else {
        return HIDDEN.to_owned();
    };
    let names = match (name, words.as_slice()) {
        ("Environment" | "UnsetEnvironment", [kind, count, values @ ..])
            if kind == "as" && count.parse::<usize>().ok() == Some(values.len()) =>
        {
            values
                .iter()
                .map(|value| {
                    let value = value.trim_matches('"');
                    match value.split_once('=') {
                        Some((variable, _)) => format!("{variable}=…"),
                        None => value.to_owned(),
                    }
                })
                .collect::<Vec<_>>()
        }
        ("SetCredential" | "SetCredentialEncrypted", [kind, count, rest @ ..])
            if kind == "a(say)" =>
        {
            let Ok(count) = count.parse::<usize>() else {
                return HIDDEN.to_owned();
            };
            let mut rest = rest.iter();
            let mut names = Vec::new();
            for _ in 0..count {
                let (Some(id), Some(length)) = (rest.next(), rest.next()) else {
                    return HIDDEN.to_owned();
                };
                let Ok(length) = length.parse::<usize>() else {
                    return HIDDEN.to_owned();
                };
                names.push(format!("{}=…", id.trim_matches('"')));
                for _ in 0..length {
                    if rest.next().is_none() {
                        return HIDDEN.to_owned();
                    }
                }
            }
            names
        }
        _ => return HIDDEN.to_owned(),
    };
    if names.is_empty() {
        return HIDDEN.to_owned();
    }
    names.join(" ")
}

/// One `busctl` value, split into its words: the type, then the values, a quoted string
/// kept with its quotes. `None` when a quote isn't closed.
fn words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&next) = chars.peek() {
        if next == ' ' {
            chars.next();
            continue;
        }
        let mut word = String::new();
        if next == '"' {
            word.push(chars.next()?);
            loop {
                let next = chars.next()?;
                word.push(next);
                match next {
                    '\\' => word.push(chars.next()?),
                    '"' => break,
                    _ => {}
                }
            }
        } else {
            while let Some(&next) = chars.peek() {
                if next == ' ' {
                    break;
                }
                word.push(next);
                chars.next();
            }
        }
        words.push(word);
    }
    Some(words)
}

/// A quoted `busctl` string with no escapes in it, unquoted; any escape makes it a value
/// `up` never writes, so it reads as `None`.
fn plain(word: &str) -> Option<&str> {
    let inner = word.strip_prefix('"')?.strip_suffix('"')?;
    (!inner.contains('\\')).then_some(inner)
}

/// Read an `a(sasbttttuii)` command list: per command its path, arguments and whether a
/// failure is ignored. `None` when it isn't one.
fn command_list(words: &[String]) -> Option<Vec<(String, Vec<String>, bool)>> {
    let mut words = words.iter();
    if words.next()? != "a(sasbttttuii)" {
        return None;
    }
    let count: usize = words.next()?.parse().ok()?;
    let mut commands = Vec::with_capacity(count.min(16));
    for _ in 0..count {
        let path = plain(words.next()?)?.to_owned();
        let count_of_arguments: usize = words.next()?.parse().ok()?;
        let mut arguments = Vec::with_capacity(count_of_arguments.min(16));
        for _ in 0..count_of_arguments {
            arguments.push(plain(words.next()?)?.to_owned());
        }
        let ignore = match words.next()?.as_str() {
            "true" => true,
            "false" => false,
            _ => return None,
        };
        // Start and stop times, process ID, exit code and status: what it did, not what it is.
        for _ in 0..7 {
            words.next()?.parse::<i64>().ok()?;
        }
        commands.push((path, arguments, ignore));
    }
    words.next().is_none().then_some(commands)
}

/// Whether a `busctl` value is empty: an empty array, an empty string, `false`, or an unset
/// security label (`(bs) false ""`).
fn empty(words: &[String]) -> bool {
    match words {
        [kind, value] if kind.starts_with('a') => value == "0",
        [kind, value] if kind == "s" => value == "\"\"",
        [kind, value] if kind == "b" => value == "false",
        [kind, set, value] if kind == "(bs)" => set == "false" && value == "\"\"",
        _ => false,
    }
}

/// The systemd version from the manager's `Version` answer (`s "252.17-1.el9"`): the
/// number it starts with (after an optional `v`), which must be followed by the end or by
/// one of `.-~+_`. `None` for anything else, which refuses: the manual calls the text
/// informational, so a form this can't read is never guessed at.
pub(in crate::up) fn version(answer: &str) -> Option<u32> {
    let words = words(answer)?;
    let [kind, value] = words.as_slice() else {
        return None;
    };
    if kind != "s" {
        return None;
    }
    let text = plain(value)?;
    let text = text.strip_prefix('v').unwrap_or(text);
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, rest) = text.split_at(end);
    if number.is_empty() || !(rest.is_empty() || rest.starts_with(['.', '-', '~', '+', '_'])) {
        return None;
    }
    number.parse().ok()
}

/// Ask `busctl` for `names` on `interface` of `object`, one answer line per name.
fn ask(
    busctl: &Path,
    object: &str,
    interface: &str,
    names: &[&str],
) -> Result<Vec<String>, Disagreement> {
    let output = Command::new(busctl)
        .args(["--system", "get-property", MANAGER, object, interface])
        .args(names)
        .env_clear()
        .env("PATH", super::super::HELPER_PATH)
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| Disagreement::Unreadable(format!("busctl didn't run: {error}")))?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(Disagreement::Unreadable(format!(
            "the service manager didn't answer for {}: {}",
            names.join(", "),
            said.trim()
        )));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| Disagreement::Unreadable("busctl's answer isn't text".to_owned()))?;
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    if lines.len() != names.len() {
        return Err(Disagreement::Unreadable(format!(
            "busctl gave {} answers for {} settings",
            lines.len(),
            names.len()
        )));
    }
    Ok(lines)
}

/// Compare the manager's answers with `up`'s `unit`. `exec` and `settings` are the answer
/// lines for the names in [`EXEC`] and [`EMPTY`] this `version` knows, in that order;
/// `answers` is the answers for `FragmentPath` and `DropInPaths`.
pub(in crate::up) fn disagreement(
    unit: Unit,
    version: u32,
    exec: &[String],
    settings: &[String],
    answers: &[String],
) -> Option<Disagreement> {
    let unreadable = |what: &str| Some(Disagreement::Unreadable(format!("{what} can't be read")));
    let [fragment, drop_ins] = answers else {
        return unreadable("the unit's file list");
    };
    let shared = match words(drop_ins).as_deref() {
        Some([kind, count, paths @ ..])
            if kind == "as" && count.parse::<usize>().ok() == Some(paths.len()) =>
        {
            let mut shared = Vec::new();
            for path in paths {
                let Some(path) = plain(path) else {
                    return unreadable("DropInPaths");
                };
                let path = PathBuf::from(path);
                // Only a drop-in for every service is shared configuration; any other one is
                // the unit's own or every infraternal unit's.
                let folder = path.parent().and_then(Path::file_name);
                if !folder.is_some_and(|folder| SHARED_DROP_INS.iter().any(|name| folder == *name))
                {
                    return Some(Disagreement::DropIn(path));
                }
                shared.push(path);
            }
            shared
        }
        _ => return unreadable("DropInPaths"),
    };
    let setting = |name: &'static str, value: &str| {
        Some(Disagreement::Setting {
            name,
            value: redacted(name, value),
            shared: shared.clone(),
        })
    };
    match words(fragment).as_deref() {
        Some([kind, path]) if kind == "s" && plain(path) == Some(unit.published()) => {}
        Some(_) => return setting("FragmentPath", fragment),
        None => return unreadable("FragmentPath"),
    }
    let mut exec_answers = exec.iter();
    for &(name, since) in &EXEC {
        if version < since {
            continue;
        }
        let answer = exec_answers.next();
        let Some(listed) = answer
            .and_then(|answer| words(answer))
            .as_deref()
            .and_then(command_list)
        else {
            return unreadable(name);
        };
        if !unit.runs(name, &listed) {
            return setting(name, answer.map_or("", String::as_str));
        }
    }
    let mut answers = settings.iter();
    for &(name, since) in &EMPTY {
        if version < since {
            continue;
        }
        let answer = answers.next();
        let Some(value) = answer.and_then(|answer| words(answer)) else {
            return unreadable(name);
        };
        if !empty(&value) {
            return setting(name, answer.map_or("", String::as_str));
        }
    }
    if exec_answers.next().is_some() || answers.next().is_some() {
        return unreadable("the answers");
    }
    None
}

/// Ask the running manager what it would run for `unit`, through `busctl` (`systemctl`'s
/// sibling, already trusted, see [`busctl_beside`]) and check it ([`disagreement`]). The
/// version is the manager's own.
///
/// # Errors
/// The [`Disagreement`] as an error, its [`Disagreement::text`] the message.
pub(in crate::up) fn verify(busctl: &Path, unit: Unit) -> Result<(), Disagreement> {
    let answer = ask(busctl, MANAGER_OBJECT, MANAGER_INTERFACE, &["Version"])?;
    let version = answer
        .first()
        .and_then(|answer| version(answer))
        .ok_or_else(|| {
            Disagreement::Unreadable("the service manager's version can't be read".to_owned())
        })?;
    if version < OLDEST {
        return Err(Disagreement::Unreadable(format!(
            "systemd {version} is older than {OLDEST}"
        )));
    }
    let known = |since: &u32| version >= *since;
    let exec_names: Vec<&str> = EXEC
        .iter()
        .filter(|(_, since)| known(since))
        .map(|(name, _)| *name)
        .collect();
    let setting_names: Vec<&str> = EMPTY
        .iter()
        .filter(|(_, since)| known(since))
        .map(|(name, _)| *name)
        .collect();
    let exec = ask(busctl, unit.object(), SERVICE_INTERFACE, &exec_names)?;
    let settings = ask(busctl, unit.object(), SERVICE_INTERFACE, &setting_names)?;
    let answers = ask(
        busctl,
        unit.object(),
        UNIT_INTERFACE,
        &["FragmentPath", "DropInPaths"],
    )?;
    match disagreement(unit, version, &exec, &settings, &answers) {
        None => Ok(()),
        Some(disagreement) => Err(disagreement),
    }
}

/// [`verify`] for the code that reads errors as `io::Error`.
///
/// # Errors
/// The disagreement, as its text.
pub(in crate::up) fn verify_io(busctl: &Path, unit: Unit) -> io::Result<()> {
    verify(busctl, unit).map_err(|disagreement| io::Error::other(disagreement.text(unit)))
}

/// The `busctl` beside a trusted `systemctl`, if only root can replace it.
///
/// # Errors
/// No `busctl` there, or one another account could change.
pub(in crate::up) fn busctl_beside(systemctl: &Path) -> io::Result<PathBuf> {
    let busctl = systemctl.with_file_name("busctl");
    let path = busctl
        .to_str()
        .ok_or_else(|| io::Error::other("the service manager's folder isn't valid text"))?;
    super::super::trusted_program(&[path], 0).map_err(|_| {
        io::Error::other(format!(
            "{} is missing or can be changed by an account other than root, so infraternal up can't confirm what the service manager would run",
            busctl.display()
        ))
    })
}

/// The allow-list against the answers `busctl` gives, including the orch's two shared
/// drop-in rows, the firewall unit, and the manager's version.
#[cfg(test)]
mod tests {
    use super::{Disagreement, EMPTY, EXEC, Unit, disagreement, redacted, version};

    /// The agent's current unit.
    const AGENT: Unit = Unit::Agent { with_pre: true };

    /// The answer `busctl` gives for an empty value of `name`'s kind.
    fn empty_answer(name: &str) -> String {
        match name {
            "User"
            | "Group"
            | "RootDirectory"
            | "RootImage"
            | "WorkingDirectory"
            | "PAMName"
            | "UserNamespacePath"
            | "NetworkNamespacePath"
            | "RootMStack" => "s \"\"".to_owned(),
            "DynamicUser" => "b false".to_owned(),
            "SELinuxContext" | "AppArmorProfile" | "SmackProcessLabel" => {
                "(bs) false \"\"".to_owned()
            }
            "EnvironmentFiles" => "a(sb) 0".to_owned(),
            "BindPaths" | "BindReadOnlyPaths" => "a(ssbt) 0".to_owned(),
            "TemporaryFileSystem"
            | "LoadCredential"
            | "LoadCredentialEncrypted"
            | "RootImageOptions"
            | "ImportCredentialEx" => "a(ss) 0".to_owned(),
            "SetCredential" | "SetCredentialEncrypted" => "a(say) 0".to_owned(),
            "MountImages" => "a(ssba(ss)) 0".to_owned(),
            "ExtensionImages" => "a(sba(ss)) 0".to_owned(),
            "OpenFile" => "a(sst) 0".to_owned(),
            _ => "as 0".to_owned(),
        }
    }

    /// The manager's answers for `up`'s own `unit` on systemd `version`, the given drop-ins
    /// applying.
    fn ours(
        unit: Unit,
        version: u32,
        drop_ins: &[&str],
    ) -> (Vec<String>, Vec<String>, Vec<String>) {
        let bin = super::SERVICE_BINARY;
        let data = super::SERVICE_DATA;
        let exec = EXEC
            .iter()
            .filter(|(_, since)| version >= *since)
            .map(|(name, _)| match (unit, *name) {
                (Unit::Agent { with_pre: true }, "ExecStartPre") => format!(
                    "a(sasbttttuii) 1 \"/bin/sh\" 3 \"/bin/sh\" \"-c\" \"[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t {bin}\" true 0 0 0 0 0 0 0"
                ),
                (Unit::Agent { .. }, "ExecStart") => format!(
                    "a(sasbttttuii) 1 \"{bin}\" 5 \"{bin}\" \"agent\" \"run\" \"--data\" \"{data}\" false 0 0 0 0 0 0 0"
                ),
                (Unit::Firewall, "ExecStart") => format!(
                    "a(sasbttttuii) 1 \"{bin}\" 2 \"{bin}\" \"__host-firewall-apply\" false 0 0 0 0 0 0 0"
                ),
                (Unit::ServerFirewall, "ExecStart") => format!(
                    "a(sasbttttuii) 1 \"{image}\" 2 \"{image}\" \"__host-firewall-apply\" false 0 0 0 0 0 0 0",
                    image = super::RELEASE_CLI_IMAGE
                ),
                _ => "a(sasbttttuii) 0".to_owned(),
            })
            .collect();
        let settings = EMPTY
            .iter()
            .filter(|(_, since)| version >= *since)
            .map(|(name, _)| empty_answer(name))
            .collect();
        let quoted: Vec<String> = drop_ins.iter().map(|path| format!("\"{path}\"")).collect();
        let answers = vec![
            format!("s \"{}\"", unit.published()),
            format!("as {} {}", drop_ins.len(), quoted.join(" "))
                .trim_end()
                .to_owned(),
        ];
        (exec, settings, answers)
    }

    /// The position of `name` among the settings systemd `version` is asked for.
    fn at(version: u32, name: &str) -> usize {
        EMPTY
            .iter()
            .filter(|(_, since)| version >= *since)
            .position(|(known, _)| *known == name)
            .unwrap()
    }

    /// `up`'s own units pass, on a current systemd and on one that predates the newer
    /// settings (which it is then not asked for).
    #[test]
    fn our_own_units_pass() {
        for unit in [AGENT, Unit::Firewall] {
            for version in [232, 249, 252, 257, 262] {
                let (exec, settings, answers) = ours(unit, version, &[]);
                assert_eq!(
                    disagreement(unit, version, &exec, &settings, &answers),
                    None,
                    "{unit:?} {version}"
                );
            }
        }
    }

    /// The firewall unit gets the same proof as the agent's: it must come
    /// from the file `up` publishes, run only the firewall loader, and have no drop-in of its
    /// own; the agent's command is not the firewall's.
    #[test]
    fn the_firewall_unit_gets_the_same_proof() {
        let (exec, settings, answers) = ours(Unit::Firewall, 257, &[]);
        let (agent_exec, _, _) = ours(AGENT, 257, &[]);
        assert!(matches!(
            disagreement(Unit::Firewall, 257, &agent_exec, &settings, &answers),
            Some(Disagreement::Setting {
                name: "ExecStartPre" | "ExecStart",
                ..
            })
        ));
        let mut moved = answers.clone();
        moved[0] = "s \"/run/systemd/system/infraternal-firewall.service\"".to_owned();
        assert!(matches!(
            disagreement(Unit::Firewall, 257, &exec, &settings, &moved),
            Some(Disagreement::Setting {
                name: "FragmentPath",
                ..
            })
        ));
        let own = "/etc/systemd/system/infraternal-firewall.service.d/10-x.conf";
        let (exec, settings, answers) = ours(Unit::Firewall, 257, &[own]);
        let refused = disagreement(Unit::Firewall, 257, &exec, &settings, &answers).unwrap();
        assert_eq!(refused, Disagreement::DropIn(own.into()));
        let text = refused.text(Unit::Firewall);
        assert!(
            text.contains(own) && text.contains("infraternal-firewall.service"),
            "{text}"
        );
        super::super::inspect::assert_no_command(&text);
    }

    /// The system server's own firewall unit, which `up` keeps and restarts (#1063), gets the
    /// same proof against its own command: the release copy running `__host-firewall-apply`,
    /// from the unit's own file, with no drop-in of its own and no other command.
    #[test]
    fn the_servers_firewall_unit_gets_the_same_proof() {
        for version in [232, 249, 257, 262] {
            let (exec, settings, answers) = ours(Unit::ServerFirewall, version, &[]);
            assert_eq!(
                disagreement(Unit::ServerFirewall, version, &exec, &settings, &answers),
                None,
                "{version}"
            );
        }
        // Another executable: `up`'s own firewall command, or the server's run as `up`'s.
        let (exec, settings, answers) = ours(Unit::Firewall, 257, &[]);
        assert!(matches!(
            disagreement(Unit::ServerFirewall, 257, &exec, &settings, &answers),
            Some(Disagreement::Setting {
                name: "ExecStart",
                ..
            })
        ));
        let (exec, settings, answers) = ours(Unit::ServerFirewall, 257, &[]);
        assert!(disagreement(Unit::Firewall, 257, &exec, &settings, &answers).is_some());
        // One more command, before or after the loader.
        for extra in ["ExecStartPre", "ExecStartPost"] {
            let (mut exec, settings, answers) = ours(Unit::ServerFirewall, 257, &[]);
            let at = EXEC.iter().position(|(name, _)| *name == extra).unwrap();
            exec[at] =
                "a(sasbttttuii) 1 \"/bin/sh\" 2 \"/bin/sh\" \"-c\" false 0 0 0 0 0 0 0".to_owned();
            assert!(
                matches!(
                    disagreement(Unit::ServerFirewall, 257, &exec, &settings, &answers),
                    Some(Disagreement::Setting { name, .. }) if name == extra
                ),
                "{extra}"
            );
        }
        // A drop-in of its own, even in a folder `up`'s file checks don't list.
        let own = "/run/systemd/generator.late/infraternal-firewall.service.d/10-x.conf";
        let (exec, settings, answers) = ours(Unit::ServerFirewall, 257, &[own]);
        assert_eq!(
            disagreement(Unit::ServerFirewall, 257, &exec, &settings, &answers),
            Some(Disagreement::DropIn(own.into()))
        );
    }

    /// The hand-written firewall loader unit, which a rollback restores and restarts as root,
    /// gets the same proof against the one shape `up` accepts: `nft` loading
    /// the rules file, after an optional table delete, from the unit's own file, with no
    /// drop-in of its own, as in `/usr/local/lib/systemd/system`, and nothing else set.
    #[test]
    fn the_hand_written_firewall_unit_gets_the_same_proof() {
        let hand = |pre: bool, drop_ins: &[&str]| {
            let (mut exec, settings, answers) = ours(Unit::Firewall, 257, drop_ins);
            let nft = "/usr/sbin/nft";
            let at = |name: &str| EXEC.iter().position(|(known, _)| *known == name).unwrap();
            exec[at("ExecStart")] = format!(
                "a(sasbttttuii) 1 \"{nft}\" 3 \"{nft}\" \"-f\" \"/etc/nftables/infraternal-host.nft\" false 0 0 0 0 0 0 0"
            );
            if pre {
                exec[at("ExecStartPre")] = format!(
                    "a(sasbttttuii) 1 \"{nft}\" 5 \"{nft}\" \"delete\" \"table\" \"inet\" \"infraternal_host\" true 0 0 0 0 0 0 0"
                );
            }
            (exec, settings, answers)
        };
        for pre in [false, true] {
            let (exec, settings, answers) =
                hand(pre, &["/usr/lib/systemd/system/service.d/10-timeout.conf"]);
            assert_eq!(
                disagreement(Unit::HandFirewall, 257, &exec, &settings, &answers),
                None,
                "{pre}"
            );
        }
        // `up`'s own firewall unit is not the hand-written one, nor the other way round.
        let (exec, settings, answers) = ours(Unit::Firewall, 257, &[]);
        assert!(disagreement(Unit::HandFirewall, 257, &exec, &settings, &answers).is_some());
        let (exec, settings, answers) = hand(false, &[]);
        assert!(disagreement(Unit::Firewall, 257, &exec, &settings, &answers).is_some());
        // A drop-in of its own anywhere the manager reads one, a folder `up` never lists.
        let own = "/usr/local/lib/systemd/system/infraternal-firewall.service.d/10-x.conf";
        let (exec, settings, answers) = hand(true, &[own]);
        let refused = disagreement(Unit::HandFirewall, 257, &exec, &settings, &answers).unwrap();
        assert_eq!(refused, Disagreement::DropIn(own.into()));
        let text = refused.text(Unit::HandFirewall);
        assert!(text.contains(own), "{text}");
        super::super::inspect::assert_no_command(&text);
        // Another command, another rules file, or another setting.
        let (mut exec, settings, answers) = hand(false, &[]);
        let post = EXEC
            .iter()
            .position(|(name, _)| *name == "ExecStartPost")
            .unwrap();
        exec[post] =
            "a(sasbttttuii) 1 \"/bin/sh\" 2 \"/bin/sh\" \"-c\" false 0 0 0 0 0 0 0".to_owned();
        assert!(matches!(
            disagreement(Unit::HandFirewall, 257, &exec, &settings, &answers),
            Some(Disagreement::Setting {
                name: "ExecStartPost",
                ..
            })
        ));
        let (mut exec, settings, answers) = hand(false, &[]);
        let start = EXEC
            .iter()
            .position(|(name, _)| *name == "ExecStart")
            .unwrap();
        exec[start] = exec[start].replace("infraternal-host.nft", "other.nft");
        assert!(matches!(
            disagreement(Unit::HandFirewall, 257, &exec, &settings, &answers),
            Some(Disagreement::Setting {
                name: "ExecStart",
                ..
            })
        ));
        let (exec, mut settings, answers) = hand(false, &[]);
        settings[at(257, "User")] = "s \"nobody\"".to_owned();
        assert!(matches!(
            disagreement(Unit::HandFirewall, 257, &exec, &settings, &answers),
            Some(Disagreement::Setting { name: "User", .. })
        ));
    }

    /// A drop-in for every `infraternal-` unit is shared with a server's units: it is
    /// refused and named as shared, never as a file to move.
    #[test]
    fn the_prefix_drop_in_is_named_as_shared() {
        let prefix = "/etc/systemd/system/infraternal-.service.d/10-x.conf";
        for unit in [AGENT, Unit::Firewall] {
            let (exec, settings, answers) = ours(unit, 257, &[prefix]);
            let refused = disagreement(unit, 257, &exec, &settings, &answers).unwrap();
            assert_eq!(refused, Disagreement::DropIn(prefix.into()));
            let text = refused.text(unit);
            assert!(text.contains(prefix), "{text}");
            assert!(
                text.contains("every service whose name starts with infraternal-"),
                "{text}"
            );
            assert!(text.contains("won't move it"), "{text}");
            super::super::inspect::assert_no_command(&text);
        }
    }

    /// The orch's two rows (#901): a drop-in for every service that only sets
    /// `TimeoutStopFailureMode=` changes nothing read here and passes; one that sets
    /// `Environment=LD_PRELOAD=…` is refused, named, and said to affect every service. The
    /// variable's value is never shown.
    #[test]
    fn a_shared_drop_in_passes_unless_it_changes_what_runs() {
        let shared = "/usr/lib/systemd/system/service.d/10-x.conf";
        let (exec, settings, answers) = ours(AGENT, 257, &[shared]);
        assert_eq!(disagreement(AGENT, 257, &exec, &settings, &answers), None);
        let mut preloaded = settings;
        preloaded[at(257, "Environment")] = "as 1 \"LD_PRELOAD=/opt/x.so\"".to_owned();
        let refused = disagreement(AGENT, 257, &exec, &preloaded, &answers).unwrap();
        assert_eq!(
            refused,
            Disagreement::Setting {
                name: "Environment",
                value: "LD_PRELOAD=…".to_owned(),
                shared: vec![shared.into()]
            }
        );
        // The file, the exact setting, and whose call it is; no command (orch on r13c).
        let text = refused.text(AGENT);
        assert!(text.contains(shared), "{text}");
        assert!(text.contains("Environment set to LD_PRELOAD=…"), "{text}");
        assert!(!text.contains("/opt/x.so"), "{text}");
        assert!(text.contains("that person's call"), "{text}");
        super::super::inspect::assert_no_command(&text);
        assert!(
            text.contains("every other service on this device"),
            "{text}"
        );
        assert!(
            !text.contains("remove") && !text.contains("delete"),
            "{text}"
        );
    }

    /// Environment values and credentials never reach the text: only names, and the files
    /// and globs they come from; an answer that can't be taken apart shows no value at all.
    #[test]
    fn environment_and_credential_values_are_never_shown() {
        for (name, answer, shown) in [
            (
                "Environment",
                "as 2 \"TOKEN=hunter2\" \"A=b c\"",
                "TOKEN=… A=…",
            ),
            ("UnsetEnvironment", "as 1 \"KEY=hunter2\"", "KEY=…"),
            (
                "SetCredential",
                "a(say) 1 \"token\" 3 104 117 110",
                "token=…",
            ),
            (
                "SetCredentialEncrypted",
                "a(say) 1 \"token\" 2 1 2",
                "token=…",
            ),
            (
                "SetCredential",
                "a(say) 1 \"token\" 9 104",
                "(values not shown)",
            ),
            ("Environment", "as 1 \"TOKEN=hunter2", "(values not shown)"),
            ("Environment", "s \"hunter2\"", "(values not shown)"),
            (
                "LoadCredential",
                "a(ss) 1 \"x\" \"/etc/x\"",
                "a(ss) 1 \"x\" \"/etc/x\"",
            ),
            (
                "EnvironmentFiles",
                "a(sb) 1 \"/etc/env\" false",
                "a(sb) 1 \"/etc/env\" false",
            ),
        ] {
            assert_eq!(redacted(name, answer), shown, "{name} {answer}");
        }
        let (exec, mut settings, answers) = ours(AGENT, 257, &[]);
        settings[at(257, "SetCredentialEncrypted")] = "a(say) 1 \"key\" 3 9 9 9".to_owned();
        let refused = disagreement(AGENT, 257, &exec, &settings, &answers).unwrap();
        let text = refused.text(AGENT);
        assert!(
            text.contains("SetCredentialEncrypted set to key=…"),
            "{text}"
        );
        assert!(!text.contains("9 9 9"), "{text}");
    }

    /// Every command is compared whole: an extra command, another argument, an argument
    /// split differently, or a failure no longer ignored is refused.
    #[test]
    fn every_command_is_compared_whole() {
        let bin = super::SERVICE_BINARY;
        let data = super::SERVICE_DATA;
        let (exec, settings, answers) = ours(AGENT, 257, &[]);
        let start = EXEC
            .iter()
            .position(|(name, _)| *name == "ExecStart")
            .unwrap();
        for changed in [
            format!(
                "a(sasbttttuii) 2 \"{bin}\" 5 \"{bin}\" \"agent\" \"run\" \"--data\" \"{data}\" false 0 0 0 0 0 0 0 \"/opt/x\" 1 \"/opt/x\" false 0 0 0 0 0 0 0"
            ),
            format!(
                "a(sasbttttuii) 1 \"{bin}\" 6 \"{bin}\" \"agent\" \"run\" \"--data\" \"{data}\" \"--debug\" false 0 0 0 0 0 0 0"
            ),
            format!(
                "a(sasbttttuii) 1 \"{bin}\" 4 \"{bin}\" \"agent run\" \"--data\" \"{data}\" false 0 0 0 0 0 0 0"
            ),
            format!(
                "a(sasbttttuii) 1 \"{bin}\" 5 \"{bin}\" \"agent\" \"run\" \"--data\" \"{data}\" true 0 0 0 0 0 0 0"
            ),
        ] {
            let mut exec = exec.clone();
            exec[start] = changed.clone();
            assert_eq!(
                disagreement(AGENT, 257, &exec, &settings, &answers),
                Some(Disagreement::Setting {
                    name: "ExecStart",
                    value: changed,
                    shared: Vec::new()
                })
            );
        }
        // A command list systemd 259 added (`ExecReloadPost=`) is read from then on.
        let (exec, settings, answers) = ours(AGENT, 259, &[]);
        for name in ["ExecStopPost", "ExecReloadPost"] {
            let at = EXEC.iter().position(|(known, _)| *known == name).unwrap();
            let mut exec = exec.clone();
            exec[at] = "a(sasbttttuii) 1 \"/opt/x\" 1 \"/opt/x\" false 0 0 0 0 0 0 0".to_owned();
            assert_eq!(
                disagreement(AGENT, 259, &exec, &settings, &answers),
                Some(Disagreement::Setting {
                    name,
                    value: exec[at].clone(),
                    shared: Vec::new()
                })
            );
        }
    }

    /// Who it runs as, where, and with what is compared too, the settings a
    /// review named among them; and the unit must come from the file `up` publishes.
    #[test]
    fn who_and_where_it_runs_is_compared() {
        let (exec, settings, answers) = ours(AGENT, 262, &[]);
        for (name, value) in [
            ("User", "s \"nobody\""),
            ("DynamicUser", "b true"),
            ("RootDirectory", "s \"/srv/root\""),
            ("LoadCredential", "a(ss) 1 \"x\" \"/etc/x\""),
            ("ImportCredential", "as 1 \"x\""),
            ("ExecSearchPath", "as 1 \"/opt/bin\""),
            ("PAMName", "s \"login\""),
            ("ExtensionImages", "a(sba(ss)) 1 \"/opt/x.raw\" false 0"),
            ("ExtensionDirectories", "as 1 \"/opt/x\""),
            (
                "MountImages",
                "a(ssba(ss)) 1 \"/opt/x.raw\" \"/usr\" false 0",
            ),
            ("SELinuxContext", "(bs) false \"unconfined_t\""),
            ("NetworkNamespacePath", "s \"/run/netns/x\""),
            ("UserNamespacePath", "s \"/proc/1/ns/user\""),
            ("RootMStack", "s \"/opt/stack\""),
            ("OpenFile", "a(sst) 1 \"/etc/x\" \"x\" 0"),
            ("ImportCredentialEx", "a(ss) 1 \"x\" \"\""),
        ] {
            let mut changed = settings.clone();
            changed[at(262, name)] = value.to_owned();
            assert_eq!(
                disagreement(AGENT, 262, &exec, &changed, &answers),
                Some(Disagreement::Setting {
                    name,
                    value: value.to_owned(),
                    shared: Vec::new()
                }),
                "{name}"
            );
        }
        let mut moved = answers;
        moved[0] = "s \"/run/systemd/system/infraternal-agent.service\"".to_owned();
        assert_eq!(
            disagreement(AGENT, 262, &exec, &settings, &moved),
            Some(Disagreement::Setting {
                name: "FragmentPath",
                value: moved[0].clone(),
                shared: Vec::new()
            })
        );
    }

    /// Fails closed: a missing or extra answer, one that can't be read, or an escaped string
    /// (never in `up`'s unit) is refused with its cause named.
    #[test]
    fn an_answer_that_cant_be_read_fails_closed() {
        let (exec, settings, answers) = ours(AGENT, 257, &[]);
        let short = &settings[..settings.len() - 1];
        assert!(matches!(
            disagreement(AGENT, 257, &exec, short, &answers),
            Some(Disagreement::Unreadable(_))
        ));
        let mut long = settings.clone();
        long.push("as 0".to_owned());
        assert!(matches!(
            disagreement(AGENT, 257, &exec, &long, &answers),
            Some(Disagreement::Unreadable(_))
        ));
        let mut broken = exec.clone();
        broken[2] = "a(sasbttttuii) 1 \"/var/lib".to_owned();
        assert!(matches!(
            disagreement(AGENT, 257, &broken, &settings, &answers),
            Some(Disagreement::Unreadable(cause)) if cause.contains("ExecStart")
        ));
        let mut escaped = settings.clone();
        escaped[at(257, "User")] = "s \"\\\"\"".to_owned();
        assert!(disagreement(AGENT, 257, &exec, &escaped, &answers).is_some());
    }

    /// The version is the manager's `Version` property, read only when it starts with a
    /// number; anything else refuses.
    #[test]
    fn the_manager_version_is_read_strictly() {
        for (answer, read) in [
            ("s \"257.9-1\"", Some(257)),
            ("s \"252.17-1.el9_4\"", Some(252)),
            ("s \"255\"", Some(255)),
            ("s \"v258~rc1\"", Some(258)),
            ("s \"258+git\"", Some(258)),
            ("s \"systemd 257\"", None),
            ("s \"257rc\"", None),
            ("s \"\"", None),
            ("as 1 \"257\"", None),
            ("s 257", None),
            ("s \"257", None),
            ("systemd 257 (257.9-1)", None),
        ] {
            assert_eq!(version(answer), read, "{answer}");
        }
    }

    /// The oldest unit `up` wrote had no label step; it is checked against exactly that.
    #[test]
    fn the_oldest_unit_has_no_label_step() {
        let oldest = Unit::Agent { with_pre: false };
        let (mut exec, settings, answers) = ours(AGENT, 257, &[]);
        assert!(disagreement(oldest, 257, &exec, &settings, &answers).is_some());
        let pre = EXEC
            .iter()
            .position(|(name, _)| *name == "ExecStartPre")
            .unwrap();
        exec[pre] = "a(sasbttttuii) 0".to_owned();
        assert_eq!(disagreement(oldest, 257, &exec, &settings, &answers), None);
    }

    /// The firewall command checked is the one in the unit `up` writes.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    #[test]
    fn the_firewall_command_is_the_published_one() {
        let unit = super::super::super::host_firewall_systemd_unit();
        assert!(
            unit.contains(&format!(
                "\nExecStart={} __host-firewall-apply\n",
                super::SERVICE_BINARY
            )),
            "{unit}"
        );
        assert!(
            !unit.contains("ExecStartPre") && !unit.contains("ExecStop"),
            "{unit}"
        );
    }
}
