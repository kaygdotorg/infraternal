//! What the service manager would really run for the infraternal agent's unit, checked
//! against what `up` writes, before the service starts (#801 L1; Astra #901 r16 P1-3, P2-5).
//!
//! The unit file's bytes are not enough: drop-ins can change what a service runs, or as
//! whom, without touching the file. A drop-in for this unit alone (`infraternal-agent.service.d`
//! or `infraternal-.service.d`) is refused before this check by name. Drop-ins for every
//! service (`service.d`, `-.service.d`) are common and harmless (some distributions ship
//! one that only sets `TimeoutStopFailureMode=`), so they are not refused for existing;
//! instead the effective unit must match an allow-list.
//!
//! Every property that can change what code runs, or as whom, is read from the manager and
//! must equal ours exactly; an empty value counts as ours only where ours is empty:
//! the seven `Exec*` command lists (path, every argument, and whether a failure is ignored,
//! with no extra commands), `User`, `Group`, `DynamicUser`, `SupplementaryGroups`,
//! `RootDirectory`, `RootImage`, `Environment`, `EnvironmentFiles`, `UnsetEnvironment`,
//! `PassEnvironment`, `ExecSearchPath`, `WorkingDirectory`, `BindPaths`,
//! `BindReadOnlyPaths`, `TemporaryFileSystem`, the credential settings, and `FragmentPath`.
//!
//! The values are read with `busctl get-property`, not `systemctl show`: `busctl` prints
//! each value with its D-Bus type, strings quoted and escaped, so a command's arguments are
//! read one by one, and a property the manager doesn't know is an error. `systemctl show`
//! joins arguments with spaces and prints nothing alike for an empty list, an unknown
//! property and some set values, so it can't prove any of this.
//!
//! A property is asked for only from the systemd version that added it (from systemd's
//! NEWS); an older manager can't apply a setting it doesn't know. Anything else fails closed:
//! no answer, an answer that can't be read, or a property the version should know and
//! doesn't. Each cause is named in the refusal.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::super::{SERVICE_BINARY, SERVICE_DATA, SERVICE_NAME};

/// The D-Bus object of the agent's unit (`infraternal-agent.service`, escaped as the
/// manager escapes unit names in object paths).
const UNIT_OBJECT: &str = "/org/freedesktop/systemd1/unit/infraternal_2dagent_2eservice";
/// The manager's bus name.
const MANAGER: &str = "org.freedesktop.systemd1";
/// The interface of a service's own settings.
const SERVICE_INTERFACE: &str = "org.freedesktop.systemd1.Service";
/// The interface every unit has.
const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
/// The oldest systemd this check can read: the one that added `DynamicUser=`.
const OLDEST: u32 = 232;
/// The unit file `up` publishes.
const PUBLISHED: &str = "/etc/systemd/system/infraternal-agent.service";

/// The command lists a service can run, each with the systemd version that added it.
const EXEC: [(&str, u32); 7] = [
    ("ExecCondition", 243),
    ("ExecStartPre", 0),
    ("ExecStart", 0),
    ("ExecStartPost", 0),
    ("ExecReload", 0),
    ("ExecStop", 0),
    ("ExecStopPost", 0),
];

/// The other settings that change what runs or as whom, which must all be empty (or `false`)
/// as in `up`'s unit, each with the systemd version that added it (0: older than [`OLDEST`]).
const EMPTY: [(&str, u32); 19] = [
    ("User", 0),
    ("Group", 0),
    ("DynamicUser", 232),
    ("SupplementaryGroups", 0),
    ("RootDirectory", 0),
    ("RootImage", 233),
    ("Environment", 0),
    ("EnvironmentFiles", 0),
    ("UnsetEnvironment", 235),
    ("PassEnvironment", 228),
    ("ExecSearchPath", 250),
    ("WorkingDirectory", 0),
    ("BindPaths", 233),
    ("BindReadOnlyPaths", 233),
    ("TemporaryFileSystem", 238),
    ("LoadCredential", 247),
    ("LoadCredentialEncrypted", 250),
    ("SetCredential", 247),
    ("ImportCredential", 254),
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
        /// line that sets it (orch on r13c).
        value: String,
        /// Drop-ins for every service that apply to this unit.
        shared: Vec<PathBuf>,
    },
}

impl Disagreement {
    /// What `up` prints: the cause with the exact setting and value, and for a shared drop-in
    /// that it affects every service on the device. Shared configuration belongs to whoever
    /// manages the device's services: it is named, never given a command (orch on r13c).
    pub(in crate::up) fn text(&self) -> String {
        // The value is the manager's text; escaped so it can't break the line it is on.
        let shown = super::inspect::shown;
        match self {
            Self::Unreadable(cause) => format!(
                "Couldn't confirm what the service manager would run for {SERVICE_NAME} ({cause}), so up stops here."
            ),
            Self::Setting {
                name,
                value,
                shared,
            } if shared.is_empty() => format!(
                "The service manager would run {SERVICE_NAME} with {name} set to {}, which infraternal up didn't write, so up stops here.",
                shown(value)
            ),
            Self::Setting {
                name,
                value,
                shared,
            } => {
                let files: Vec<String> = shared
                    .iter()
                    .map(|path| {
                        let file = shown(&path.to_string_lossy()).into_owned();
                        match super::inspect::package_of(path) {
                            Some(package) => format!("{file} (from the package {package})"),
                            None => file,
                        }
                    })
                    .collect();
                format!(
                    "The service manager would run {SERVICE_NAME} with {name} set to {}, which infraternal up didn't write, so up stops here. These drop-in files apply to it and to every other service on this device: {}. One of them sets {name}. They belong to whoever manages this device's services, so whether to change them is that person's call; infraternal up won't touch them.",
                    shown(value),
                    files.join(", ")
                )
            }
        }
    }
}

/// The command lists `up`'s unit has: `with_pre` for the units that run the `SELinux` label
/// step first (every one but the oldest). Each is (path, arguments, failure ignored).
fn expected_exec(name: &str, with_pre: bool) -> Vec<(String, Vec<String>, bool)> {
    match name {
        "ExecStartPre" if with_pre => vec![(
            "/bin/sh".to_owned(),
            vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                format!("[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t {SERVICE_BINARY}"),
            ],
            true,
        )],
        "ExecStart" => vec![(
            SERVICE_BINARY.to_owned(),
            [SERVICE_BINARY, "agent", "run", "--data", SERVICE_DATA]
                .map(str::to_owned)
                .to_vec(),
            false,
        )],
        _ => Vec::new(),
    }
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

/// Whether a `busctl` value is empty: an empty array, an empty string or `false`.
fn empty(words: &[String]) -> bool {
    match words {
        [kind, value] if kind.starts_with('a') => value == "0",
        [kind, value] if kind == "s" => value == "\"\"",
        [kind, value] if kind == "b" => value == "false",
        _ => false,
    }
}

/// The systemd version from `systemctl --version`'s first line (`systemd 252 (252.17-1)`).
pub(in crate::up) fn version(text: &str) -> Option<u32> {
    text.lines()
        .next()?
        .strip_prefix("systemd ")?
        .split(' ')
        .next()?
        .parse()
        .ok()
}

/// Ask `busctl` for `names` on `interface` of the agent's unit, one answer line per name.
fn ask(busctl: &Path, interface: &str, names: &[&str]) -> Result<Vec<String>, Disagreement> {
    let output = Command::new(busctl)
        .args(["--system", "get-property", MANAGER, UNIT_OBJECT, interface])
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

/// Compare the manager's answers with `up`'s unit. `exec` and `settings` are the answer
/// lines for the names in [`EXEC`] and [`EMPTY`] this `version` knows, in that order;
/// `unit` is the answers for `FragmentPath` and `DropInPaths`. `with_pre` as in
/// [`expected_exec`].
pub(in crate::up) fn disagreement(
    version: u32,
    exec: &[String],
    settings: &[String],
    unit: &[String],
    with_pre: bool,
) -> Option<Disagreement> {
    let unreadable = |what: &str| Some(Disagreement::Unreadable(format!("{what} can't be read")));
    let [fragment, drop_ins] = unit else {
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
                shared.push(PathBuf::from(path));
            }
            shared
        }
        _ => return unreadable("DropInPaths"),
    };
    let setting = |name: &'static str, value: &str| {
        Some(Disagreement::Setting {
            name,
            value: value.to_owned(),
            shared: shared.clone(),
        })
    };
    match words(fragment).as_deref() {
        Some([kind, path]) if kind == "s" && plain(path) == Some(PUBLISHED) => {}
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
        if listed != expected_exec(name, with_pre) {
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

/// Ask the manager what it would run for the agent's unit, through `busctl` (`systemctl`'s
/// sibling, already trusted) and check it ([`disagreement`]).
///
/// # Errors
/// The [`Disagreement`] as an error, its [`Disagreement::text`] the message.
pub(in crate::up) fn verify(
    systemctl: &Path,
    busctl: &Path,
    with_pre: bool,
) -> Result<(), Disagreement> {
    let output = Command::new(systemctl)
        .arg("--version")
        .env_clear()
        .env("PATH", super::super::HELPER_PATH)
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| Disagreement::Unreadable(format!("systemctl didn't run: {error}")))?;
    let version = version(&String::from_utf8_lossy(&output.stdout))
        .ok_or_else(|| Disagreement::Unreadable("the systemd version can't be read".to_owned()))?;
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
    let exec = ask(busctl, SERVICE_INTERFACE, &exec_names)?;
    let settings = ask(busctl, SERVICE_INTERFACE, &setting_names)?;
    let unit = ask(busctl, UNIT_INTERFACE, &["FragmentPath", "DropInPaths"])?;
    match disagreement(version, &exec, &settings, &unit, with_pre) {
        None => Ok(()),
        Some(disagreement) => Err(disagreement),
    }
}

/// [`verify`] for the code that reads errors as `io::Error`.
///
/// # Errors
/// The disagreement, as its text.
pub(in crate::up) fn verify_io(systemctl: &Path, busctl: &Path, with_pre: bool) -> io::Result<()> {
    verify(systemctl, busctl, with_pre)
        .map_err(|disagreement| io::Error::other(disagreement.text()))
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
/// drop-in rows.
#[cfg(test)]
mod tests {
    use super::{Disagreement, EMPTY, EXEC, disagreement, version};

    /// The answer `busctl` gives for an empty value of `name`'s kind.
    fn empty_answer(name: &str) -> String {
        match name {
            "User" | "Group" | "RootDirectory" | "RootImage" | "WorkingDirectory" => {
                "s \"\"".to_owned()
            }
            "DynamicUser" => "b false".to_owned(),
            "EnvironmentFiles" => "a(sb) 0".to_owned(),
            "BindPaths" | "BindReadOnlyPaths" => "a(ssbt) 0".to_owned(),
            "TemporaryFileSystem" | "LoadCredential" | "LoadCredentialEncrypted" => {
                "a(ss) 0".to_owned()
            }
            "SetCredential" => "a(say) 0".to_owned(),
            _ => "as 0".to_owned(),
        }
    }

    /// The manager's answers for `up`'s own unit on systemd `version`, the given drop-ins
    /// for every service applying.
    fn ours(version: u32, shared: &[&str]) -> (Vec<String>, Vec<String>, Vec<String>) {
        let bin = super::SERVICE_BINARY;
        let data = super::SERVICE_DATA;
        let exec = EXEC
            .iter()
            .filter(|(_, since)| version >= *since)
            .map(|(name, _)| match *name {
                "ExecStartPre" => format!(
                    "a(sasbttttuii) 1 \"/bin/sh\" 3 \"/bin/sh\" \"-c\" \"[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t {bin}\" true 0 0 0 0 0 0 0"
                ),
                "ExecStart" => format!(
                    "a(sasbttttuii) 1 \"{bin}\" 5 \"{bin}\" \"agent\" \"run\" \"--data\" \"{data}\" false 0 0 0 0 0 0 0"
                ),
                _ => "a(sasbttttuii) 0".to_owned(),
            })
            .collect();
        let settings = EMPTY
            .iter()
            .filter(|(_, since)| version >= *since)
            .map(|(name, _)| empty_answer(name))
            .collect();
        let quoted: Vec<String> = shared.iter().map(|path| format!("\"{path}\"")).collect();
        let unit = vec![
            format!("s \"{}\"", super::PUBLISHED),
            format!("as {} {}", shared.len(), quoted.join(" "))
                .trim_end()
                .to_owned(),
        ];
        (exec, settings, unit)
    }

    /// The position of `name` among the settings systemd `version` is asked for.
    fn at(version: u32, name: &str) -> usize {
        EMPTY
            .iter()
            .filter(|(_, since)| version >= *since)
            .position(|(known, _)| *known == name)
            .unwrap()
    }

    /// `up`'s own unit passes, on a current systemd and on one that predates the newer
    /// settings (which it is then not asked for).
    #[test]
    fn our_own_unit_passes() {
        for version in [232, 249, 252, 257] {
            let (exec, settings, unit) = ours(version, &[]);
            assert_eq!(
                disagreement(version, &exec, &settings, &unit, true),
                None,
                "{version}"
            );
        }
    }

    /// The orch's two rows (Astra #901 r16): a drop-in for every service that only sets
    /// `TimeoutStopFailureMode=` changes nothing read here and passes; one that sets
    /// `Environment=LD_PRELOAD=…` is refused, named, and said to affect every service.
    #[test]
    fn a_shared_drop_in_passes_unless_it_changes_what_runs() {
        let shared = "/usr/lib/systemd/system/service.d/10-x.conf";
        let (exec, settings, unit) = ours(257, &[shared]);
        assert_eq!(disagreement(257, &exec, &settings, &unit, true), None);
        let mut preloaded = settings;
        preloaded[at(257, "Environment")] = "as 1 \"LD_PRELOAD=/opt/x.so\"".to_owned();
        let refused = disagreement(257, &exec, &preloaded, &unit, true).unwrap();
        assert_eq!(
            refused,
            Disagreement::Setting {
                name: "Environment",
                value: "as 1 \"LD_PRELOAD=/opt/x.so\"".to_owned(),
                shared: vec![shared.into()]
            }
        );
        // The file, the exact setting and value, and whose call it is; no command (orch
        // on r13c).
        let text = refused.text();
        assert!(text.contains(shared), "{text}");
        assert!(
            text.contains("Environment set to as 1 \"LD_PRELOAD=/opt/x.so\""),
            "{text}"
        );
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

    /// Every command is compared whole: an extra command, another argument, an argument
    /// split differently, or a failure no longer ignored is refused.
    #[test]
    fn every_command_is_compared_whole() {
        let bin = super::SERVICE_BINARY;
        let data = super::SERVICE_DATA;
        let (exec, settings, unit) = ours(257, &[]);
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
                disagreement(257, &exec, &settings, &unit, true),
                Some(Disagreement::Setting {
                    name: "ExecStart",
                    value: changed,
                    shared: Vec::new()
                })
            );
        }
        let stop = EXEC
            .iter()
            .position(|(name, _)| *name == "ExecStopPost")
            .unwrap();
        let mut exec = exec;
        exec[stop] = "a(sasbttttuii) 1 \"/opt/x\" 1 \"/opt/x\" false 0 0 0 0 0 0 0".to_owned();
        assert_eq!(
            disagreement(257, &exec, &settings, &unit, true),
            Some(Disagreement::Setting {
                name: "ExecStopPost",
                value: exec[stop].clone(),
                shared: Vec::new()
            })
        );
    }

    /// Who it runs as, where, and with what is compared too; and the unit must come from
    /// the file `up` publishes.
    #[test]
    fn who_and_where_it_runs_is_compared() {
        let (exec, settings, unit) = ours(257, &[]);
        for (name, value) in [
            ("User", "s \"nobody\""),
            ("DynamicUser", "b true"),
            ("RootDirectory", "s \"/srv/root\""),
            ("LoadCredential", "a(ss) 1 \"x\" \"/etc/x\""),
            ("ImportCredential", "as 1 \"x\""),
            ("ExecSearchPath", "as 1 \"/opt/bin\""),
        ] {
            let mut changed = settings.clone();
            changed[at(257, name)] = value.to_owned();
            assert_eq!(
                disagreement(257, &exec, &changed, &unit, true),
                Some(Disagreement::Setting {
                    name,
                    value: value.to_owned(),
                    shared: Vec::new()
                }),
                "{name}"
            );
        }
        let mut moved = unit;
        moved[0] = "s \"/run/systemd/system/infraternal-agent.service\"".to_owned();
        assert_eq!(
            disagreement(257, &exec, &settings, &moved, true),
            Some(Disagreement::Setting {
                name: "FragmentPath",
                value: moved[0].clone(),
                shared: Vec::new()
            })
        );
    }

    /// Fails closed: a missing or extra answer, one that can't be read, or an escaped string (never
    /// in `up`'s unit) is refused with its cause named, and the version must be readable.
    #[test]
    fn an_answer_that_cant_be_read_fails_closed() {
        let (exec, settings, unit) = ours(257, &[]);
        let short = &settings[..settings.len() - 1];
        assert!(matches!(
            disagreement(257, &exec, short, &unit, true),
            Some(Disagreement::Unreadable(_))
        ));
        let mut long = settings.clone();
        long.push("as 0".to_owned());
        assert!(matches!(
            disagreement(257, &exec, &long, &unit, true),
            Some(Disagreement::Unreadable(_))
        ));
        let mut broken = exec.clone();
        broken[2] = "a(sasbttttuii) 1 \"/var/lib".to_owned();
        assert!(matches!(
            disagreement(257, &broken, &settings, &unit, true),
            Some(Disagreement::Unreadable(cause)) if cause.contains("ExecStart")
        ));
        let mut escaped = settings.clone();
        escaped[at(257, "User")] = "s \"\\\"\"".to_owned();
        assert!(disagreement(257, &exec, &escaped, &unit, true).is_some());
        assert_eq!(version("systemd 257 (257.9-1)\n+PAM"), Some(257));
        assert_eq!(version("not systemd"), None);
    }

    /// The oldest unit `up` wrote had no label step; it is checked against exactly that.
    #[test]
    fn the_oldest_unit_has_no_label_step() {
        let (mut exec, settings, unit) = ours(257, &[]);
        assert!(disagreement(257, &exec, &settings, &unit, false).is_some());
        let pre = EXEC
            .iter()
            .position(|(name, _)| *name == "ExecStartPre")
            .unwrap();
        exec[pre] = "a(sasbttttuii) 0".to_owned();
        assert_eq!(disagreement(257, &exec, &settings, &unit, false), None);
    }
}
