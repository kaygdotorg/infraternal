//! Reads kernel executable identities and manager-resolved services before host installation (#338).
//!
//! Unit-file text is not a command: prefixes, environment substitution and escapes
//! belong to systemd. We ask its manager for executable identities, skip inert
//! stock units, and refuse commands that can claim this installation's resources.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
use super::HOST_FIREWALL_SERVICE;
use super::{SERVICE_NAME, refused};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs, io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Recognize exact installed executable names, including the memfd form used by `/proc`.
fn image_name(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().as_encoded_bytes();
    let name = name.strip_suffix(b" (deleted)").unwrap_or(name);
    let name = name.strip_prefix(b"memfd:").unwrap_or(name);
    name == b"infra" || name == b"infraternal" || name == b"infraternal-session"
}

/// One pinned known build; hashes are lazy and reused across a host scan.
struct KnownImage {
    /// Keep the inode alive even if an upgrade replaces its pathname.
    file: fs::File,
    /// Size avoids hashing unrelated programs; device/inode is the cheap identity check.
    metadata: fs::Metadata,
    /// Hash only when a differently named file has the same byte length.
    digest: Option<[u8; 32]>,
}

/// Compare against at most four locally known builds, without scanning arbitrary directories.
/// A renamed foreign build with no known local reference cannot be identified this way.
/// Dynamic shell commands and external scripts still need runtime process inspection.
struct KnownImages(
    /// Bounded set of pinned descriptors and their reusable identity hashes.
    Vec<KnownImage>,
);

impl KnownImages {
    /// Pin this executable and the usual installed copies once per inspection pass.
    fn new() -> io::Result<Self> {
        let mut images = Vec::new();
        for path in [
            "/proc/self/exe",
            "/usr/local/bin/infraternal",
            "/var/lib/infraternal/bin/infraternal",
            "/usr/bin/infraternal",
        ] {
            let file = match fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NONBLOCK)
                .open(path)
            {
                Ok(file) => file,
                Err(error) if path == "/proc/self/exe" => return Err(error),
                Err(_) => continue,
            };
            let metadata = file.metadata()?;
            if metadata.is_file()
                && !images.iter().any(|image: &KnownImage| {
                    (image.metadata.dev(), image.metadata.ino()) == (metadata.dev(), metadata.ino())
                })
            {
                images.push(KnownImage {
                    file,
                    metadata,
                    digest: None,
                });
            }
        }
        Ok(Self(images))
    }

    /// Names and inodes are cheap; hash only size-matched unknown executable descriptors.
    fn matches(&mut self, path: &Path, file: &mut fs::File) -> io::Result<bool> {
        use std::io::{Seek, SeekFrom};
        let metadata = file.metadata()?;
        if image_name(path)
            || fs::canonicalize(path).is_ok_and(|canonical| image_name(&canonical))
            || self.0.iter().any(|image| {
                (metadata.dev(), metadata.ino()) == (image.metadata.dev(), image.metadata.ino())
            })
        {
            return Ok(true);
        }
        let mut digest = None;
        for image in self
            .0
            .iter_mut()
            .filter(|image| image.metadata.len() == metadata.len())
        {
            if image.digest.is_none() {
                image.file.seek(SeekFrom::Start(0))?;
                image.digest = Some(super::hash_stream(&mut image.file, None)?);
            }
            if digest.is_none() {
                file.seek(SeekFrom::Start(0))?;
                digest = Some(super::hash_stream(file, None)?);
            }
            if digest == image.digest {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Look for conflicts with the machine service using kernel process identities.
pub(super) fn running_install(recovery: &super::journal::Snapshot) -> io::Result<()> {
    running_install_in(Path::new("/proc"), recovery)
}

/// Inspect executable identities and the installer network in a proc tree.
pub(super) fn running_install_in(
    proc: &Path,
    recovery: &super::journal::Snapshot,
) -> io::Result<()> {
    processes(proc, recovery)?;
    #[cfg(feature = "plugin-mesh")]
    if recovery.created.is_empty()
        && fs::read_to_string(proc.join("self/net/dev"))?
            .lines()
            .any(|line| {
                line.split_once(':').is_some_and(|(name, _)| {
                    name.trim() == infraternal_plugin_mesh::wireguard::INTERFACE
                })
            })
    {
        return Err(refused(format!(
            "The host mesh interface is already present: {} exists, and infraternal up didn't make it. Only one mesh can use it on this device, so up can't install beside it. {OTHER_SOFTWARE}",
            infraternal_plugin_mesh::wireguard::INTERFACE
        )));
    }
    Ok(())
}

/// Find a long option in either CLI spelling, preserving the kernel's argument boundaries.
fn option<'a>(arguments: &[&'a [u8]], name: &[u8]) -> Option<&'a [u8]> {
    let mut words = arguments.iter().copied().take_while(|word| *word != b"--");
    while let Some(word) = words.next() {
        if word == name {
            return words.next().filter(|value| !value.is_empty());
        }
        if let Some(value) = word
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(b"="))
        {
            return Some(value);
        }
    }
    None
}

/// Resolve an absolute path through its nearest existing parent, including symlink aliases.
fn resolve_path(path: &Path) -> io::Result<PathBuf> {
    for ancestor in path.ancestors() {
        match fs::canonicalize(ancestor) {
            Ok(resolved) => {
                let suffix = path.strip_prefix(ancestor).map_err(io::Error::other)?;
                if suffix
                    .components()
                    .all(|component| matches!(component, std::path::Component::Normal(_)))
                {
                    return Ok(resolved.join(suffix));
                }
                break;
            }
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && matches!(
                        fs::symlink_metadata(ancestor),
                        Err(missing) if missing.kind() == io::ErrorKind::NotFound
                    ) => {}
            // A dangling alias has an unknown destination. Only append genuinely missing names.
            Err(error) => return Err(error),
        }
    }
    Err(io::ErrorKind::InvalidInput.into())
}

/// A data root may live beside the installer, or in the dedicated server child of its shared base.
fn data_conflicts(path: &Path) -> io::Result<bool> {
    let path = resolve_path(path)?;
    let base = Path::new("/var/lib/infraternal");
    Ok(base.starts_with(&path)
        || (path.starts_with(base) && !path.starts_with(base.join("server"))))
}

/// Check the machine runtime separately from durable enrollment and server data.
fn runtime_conflicts(path: &Path) -> io::Result<bool> {
    let path = resolve_path(path)?;
    let runtime = Path::new("/run/infraternal");
    Ok(runtime.starts_with(&path) || path.starts_with(runtime))
}

/// Check the embedded child's default runtime in its own mount namespace.
///
/// A test server can bind a private directory onto either `/run` or
/// `/run/infraternal`. Both may have the same spelling as the host directory,
/// so compare the directory inodes through the kernel's proc root.
fn shares_machine_runtime(process: &Path) -> io::Result<bool> {
    let identity = |path: &Path| match fs::metadata(path) {
        Ok(entry) => Ok(Some((entry.dev(), entry.ino()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    };
    for relative in ["run/infraternal", "run"] {
        let host = identity(&Path::new("/").join(relative))?;
        let child = identity(&process.join("root").join(relative))?;
        if let (Some(host), Some(child)) = (host, child) {
            return Ok(host == child);
        }
    }
    Err(io::ErrorKind::NotFound.into())
}

/// Read the effective UID from proc status. The proc directory itself can be root-owned
/// for an ordinary account because the CLI marks its process non-dumpable.
fn effective_uid(process: &Path) -> io::Result<u32> {
    let status = fs::read(process.join("status"))?;
    status
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"Uid:"))
        .and_then(|uids| {
            uids.split(u8::is_ascii_whitespace)
                .filter(|word| !word.is_empty())
                .nth(1)
        })
        .and_then(|uid| std::str::from_utf8(uid).ok()?.parse().ok())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Resolve an explicit data path from the running command's working directory and root.
fn process_data(process: &Path, value: &[u8]) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let data = Path::new(OsStr::from_bytes(value));
    if data.is_absolute() {
        Ok(fs::read_link(process.join("root"))?
            .join(data.strip_prefix("/").map_err(io::Error::other)?))
    } else {
        Ok(fs::read_link(process.join("cwd"))?.join(data))
    }
}

/// What every refusal about something `up` didn't make and doesn't own ends with: it is named,
/// whether to remove it is the person's call, and `up` prints no command for it (orch on
/// r13c). Things that are `up`'s own or infraternal-shaped get exact commands instead
/// (`up::install::manual`, D545).
pub(in crate::up) const OTHER_SOFTWARE: &str = "infraternal up didn't make it, so whether to stop or remove it is your call; up won't touch it.";

/// `text` as `up` may print it on the person's terminal: unchanged when it has no control
/// character, else with each one escaped (`\n`, `\r`, `\u{1b}`), so text read from disk or
/// from the service manager can never start a new line or move the cursor inside a refusal.
/// Any account can run a program from a path it names, so a process's program path is such
/// text; unit names and setting values come from root's configuration and are escaped too.
pub(in crate::up) fn shown(text: &str) -> std::borrow::Cow<'_, str> {
    if text.chars().any(char::is_control) {
        text.chars()
            .map(|character| {
                if character.is_control() {
                    character.escape_default().collect()
                } else {
                    character.to_string()
                }
            })
            .collect::<String>()
            .into()
    } else {
        text.into()
    }
}

/// A running process as the person can find it: its process ID and program,
/// `process 4242 (/opt/x/infraternal)`. The program is left out when the kernel no longer
/// shows it.
fn process_named(process: &Path) -> String {
    let id = process
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    match fs::read_link(process.join("exe")) {
        Ok(program) => format!("process {id} ({})", shown(&program.to_string_lossy())),
        Err(_) => format!("process {id}"),
    }
}

/// The package that installed `path`, when the device's package manager says so cheaply
/// (`rpm -qf`, then `dpkg -S`; orch on r13c), so a refusal can name whose file it is. Only
/// asked while refusing; it reads the package database and changes nothing. `None` when no
/// package manager is there, none owns the file, or the answer isn't a plain name.
pub(in crate::up) fn package_of(path: &Path) -> Option<String> {
    let ask = |program: &str, arguments: &[&OsStr]| -> Option<String> {
        if !Path::new(program).exists() {
            return None;
        }
        let output = Command::new(program)
            .args(arguments)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8(output.stdout).ok())
            .flatten()
    };
    let plain = |name: &str| {
        let name = name.trim();
        (!name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".+_-:, ".contains(&byte)))
        .then(|| name.to_owned())
    };
    if let Some(answer) = ask(
        "/usr/bin/rpm",
        &[
            OsStr::new("-qf"),
            OsStr::new("--queryformat"),
            OsStr::new("%{NAME}\n"),
            path.as_os_str(),
        ],
    ) && let Some(name) = answer.lines().next().and_then(plain)
    {
        return Some(name);
    }
    // `dpkg -S` answers `package[, package]: path`.
    let answer = ask("/usr/bin/dpkg", &[OsStr::new("-S"), path.as_os_str()])?;
    answer
        .lines()
        .next()
        .and_then(|line| line.split_once(": "))
        .and_then(|(name, _)| plain(name))
}

/// Test check for [`OTHER_SOFTWARE`] refusals: the text holds no command a person could run
/// against the other software (no shell command words, no indented command lines).
#[cfg(test)]
pub(in crate::up) fn assert_no_command(text: &str) {
    assert!(
        !text.contains("\n  "),
        "an indented command line in: {text}"
    );
    for word in text.split(|c: char| c.is_whitespace() || c == '`') {
        assert!(
            ![
                "sudo",
                "systemctl",
                "mv",
                "rm",
                "cp",
                "kill",
                "pkill",
                "ip",
                "chmod",
                "mkdir",
                "rpm",
                "dpkg",
                "apt",
                "dnf",
                "yum",
            ]
            .contains(&word),
            "the command word {word:?} in: {text}"
        );
    }
}

/// Protect shared data and allow the rootless infraternal agents of other accounts.
fn running_conflict(process: &Path, arguments: &[u8]) -> io::Result<()> {
    let role = command(arguments);
    match role {
        Some(b"server" | b"agent") => {
            let words = arguments.split(|byte| *byte == 0).collect::<Vec<_>>();
            if let Some(data) = option(&words[1..], b"--data")
                && data_conflicts(&process_data(process, data)?)?
            {
                return Err(refused(format!(
                    "A running infraternal process, {}, uses the system install's data directory, so up can't install beside it. {OTHER_SOFTWARE}",
                    process_named(process)
                )));
            }
            if role == Some(b"agent")
                && let Some(state) = option(&words[1..], b"--state")
                && runtime_conflicts(&process_data(process, state)?)?
            {
                return Err(refused(format!(
                    "A running infraternal agent, {}, uses the system runtime directory, so up can't install beside it. {OTHER_SOFTWARE}",
                    process_named(process)
                )));
            }
            if role == Some(b"agent") && effective_uid(process)? == 0 {
                if option(&words[1..], b"--fd").is_none() {
                    return Err(refused(format!(
                        "A root infraternal agent is already running as {}. Only one can own this device's runtime state and mesh, so up can't install beside it. {OTHER_SOFTWARE}",
                        process_named(process)
                    )));
                }
                // `--fd` is a server's own node (K1). Running as root and sharing the machine
                // runtime means a server from before #892: it is reinstalled fresh, never
                // migrated (docs/design/server-own-device.md §4.3, §6.3).
                if option(&words[1..], b"--state").is_none() && shares_machine_runtime(process)? {
                    return Err(refused(ROOT_SERVER));
                }
            }
            Ok(())
        }
        None => Err(refused(format!(
            "Couldn't tell what the running infraternal program {} does, so up stops here. {OTHER_SOFTWARE}",
            process_named(process)
        ))),
        _ => Ok(()),
    }
}

/// Inspect a process namespace; a pinned executable plus a second stat detects exec races.
fn processes(root: &Path, recovery: &super::journal::Snapshot) -> io::Result<()> {
    let mut images = KnownImages::new()?;
    for process in fs::read_dir(root)? {
        let process = process?;
        if !process
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let executable = process.path().join("exe");
        let mut image = match fs::File::open(&executable) {
            Ok(image) => image,
            // Exited processes and kernel threads have no executable to classify.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(refused(
                    "Could not inspect a running executable. Retry sudo infraternal up with permission to inspect this host's processes.",
                ));
            }
        };
        let metadata = image.metadata()?;
        let path = match fs::read_link(&executable) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !images.matches(&path, &mut image)? {
            continue;
        }
        let arguments = match fs::read(process.path().join("cmdline")) {
            Ok(arguments) => arguments,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let after = match fs::metadata(&executable) {
            Ok(after) => after,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if (metadata.dev(), metadata.ino()) != (after.dev(), after.ino()) {
            return Err(refused(
                "A running executable changed during inspection. Retry infraternal up after the other installation finishes.",
            ));
        }
        if command(&arguments) == Some(b"agent")
            && recovery.created.iter().any(|entry| {
                entry.path.ends_with("var/lib/infraternal/bin/infraternal")
                    && entry.identity == (metadata.dev(), metadata.ino())
                    && recovery.owns(&entry.path)
            })
        {
            continue;
        }
        match running_conflict(&process.path(), &arguments) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && !process.path().exists() => {}
            result => result?,
        }
    }
    Ok(())
}

/// Read the host subcommand only after the kernel executable has established CLI identity.
pub(super) fn command(arguments: &[u8]) -> Option<&[u8]> {
    let word = arguments
        .split(|byte| *byte == 0)
        .skip(1)
        .find(|word| !word.is_empty() && *word != b"--json")?;
    // An unknown leading option may take arguments before the host subcommand.
    // Do not treat that option as proof that this executable is not a server.
    (!word.starts_with(b"-")).then_some(word)
}

/// Explain which installed unit needs inspection without printing its arguments or environment.
fn unresolved(unit: &OsStr) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "Could not resolve the command for service {} through systemd. Inspect that service or restore manager access before retrying infraternal up.",
            shown(&unit.to_string_lossy())
        ),
    )
}

/// Read a manager property with locale-stable formatting and no inherited terminal input.
pub(in crate::up) fn manager(systemctl: &Path, arguments: &[&OsStr]) -> io::Result<String> {
    let output = Command::new(systemctl)
        .args(arguments)
        .env_clear()
        .env("PATH", super::super::HELPER_PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(refused(
            "Could not inspect systemd services. Restore manager access before retrying infraternal up.",
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| refused("The service manager returned an unreadable command. Inspect its configuration before retrying infraternal up."))
}

/// Ask for executable identities and the credentials and namespaces they inherit.
const UNIT_QUERY: &[&str] = &[
    "show",
    "--no-pager",
    "--property=Id",
    "--property=LoadState",
    "--property=ExecStart",
    "--property=ExecStartEx",
    "--property=ExecStartPre",
    "--property=ExecStartPreEx",
    "--property=ExecStartPost",
    "--property=ExecStartPostEx",
    "--property=ExecCondition",
    "--property=ExecConditionEx",
    "--property=ExecSearchPath",
    "--property=User",
    "--property=DynamicUser",
    "--property=AmbientCapabilities",
    "--property=PrivateNetwork",
    "--property=TemporaryFileSystem",
    "--property=BindPaths",
    "--property=BindReadOnlyPaths",
    "--property=RuntimeDirectory",
    "--property=StateDirectory",
    "--property=CacheDirectory",
    "--property=LogsDirectory",
    "--property=ConfigurationDirectory",
    "--property=MountImages",
    "--property=NetworkNamespacePath",
    "--property=JoinsNamespaceOf",
    // Ends the options, so no unit name can be read as one.
    "--",
];

/// Ask the manager what the named services execute.
fn show(systemctl: &Path, units: &[&OsStr]) -> io::Result<String> {
    let arguments = UNIT_QUERY
        .iter()
        .map(OsStr::new)
        .chain(units.iter().copied())
        .collect::<Vec<_>>();
    manager(systemctl, &arguments)
}

/// Ask about every service with one manager process, one answer per unit in the order given.
///
/// A process per unit made each host scan take 0.3 s on an idle host and several
/// seconds on a busy one, and `up` scans more than once (#580). The manager
/// separates the answers with an empty line. `None` means the query failed or
/// the answers cannot be matched to units one for one (each must carry exactly
/// one load state); the caller then asks about one unit at a time, which also
/// finds the unit the manager would not answer for. A command line that itself
/// holds an empty line can only add answers, so it also ends up there.
fn show_together(systemctl: &Path, units: &[&OsStr]) -> Option<Vec<String>> {
    if units.is_empty() {
        return Some(Vec::new());
    }
    let output = show(systemctl, units).ok()?;
    let answers = output.split("\n\n").map(str::to_owned).collect::<Vec<_>>();
    let attributable = answers.len() == units.len()
        && answers.iter().all(|answer| {
            answer
                .lines()
                .filter(|line| line.starts_with("LoadState="))
                .count()
                == 1
        });
    attributable.then_some(answers)
}

/// Include generated and transient services as well as the unit files visible on disk.
fn manager_units(systemctl: &Path, units: &mut BTreeSet<OsString>) -> io::Result<()> {
    for list in ["list-unit-files", "list-units"] {
        let output = manager(
            systemctl,
            &[
                OsStr::new(list),
                OsStr::new("--type=service"),
                OsStr::new("--all"),
                OsStr::new("--no-legend"),
                OsStr::new("--no-pager"),
                OsStr::new("--plain"),
                OsStr::new("--full"),
            ],
        )?;
        for line in output.lines().filter(|line| !line.trim().is_empty()) {
            let name = line
                .split_whitespace()
                .next()
                .ok_or_else(|| unresolved(OsStr::new("unknown")))?;
            if !name.ends_with(".service") || name.contains('/') {
                return Err(unresolved(OsStr::new(name)));
            }
            units.insert(OsString::from(name));
        }
    }
    Ok(())
}

/// Recognize whole program or path components without interpreting unit-file commands.
/// Keep punctuation inside basenames so infrastructure and my-infra-helper are
/// unrelated. Strip one leading systemd ignore-failure sigil from a bare token;
/// this preserves the unresolved -infra command hint without matching /opt/-infra.
fn mentions_install(value: &str) -> bool {
    value
        .split(|character: char| {
            character.is_whitespace() || "\"';|&()={}[]:@+!".contains(character)
        })
        .any(|word| {
            Path::new(word.strip_prefix('-').unwrap_or(word))
                .components()
                .any(|component| {
                    matches!(
                        component.as_os_str().to_str(),
                        Some("infra" | "infraternal")
                    )
                })
        })
}

/// Report an installed command without exposing its arguments or environment values.
fn installed(unit: &OsStr) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "Service {} invokes infraternal. Use its existing server or infraternal agent; inspect that service before retrying infraternal up on a fresh host.",
            shown(&unit.to_string_lossy())
        ),
    )
}

/// Search bare executables on systemd's configured or compiled-in path.
/// Environment PATH belongs to the child process and cannot change this lookup.
fn search_path<'a>(output: &'a str, default: &'a str) -> &'a str {
    output
        .lines()
        .find_map(|line| line.strip_prefix("ExecSearchPath="))
        .filter(|value| !value.is_empty())
        .unwrap_or(default)
}

/// Resolve a manager path or bare executable name using only absolute search directories.
fn executable_path(program: &str, search: &str) -> Option<std::path::PathBuf> {
    let program = Path::new(program);
    if program.is_absolute() {
        return Some(program.to_owned());
    }
    if program.components().count() != 1 {
        return None;
    }
    std::env::split_paths(search)
        .filter(|path| path.is_absolute())
        .map(|path| path.join(program))
        .find(|path| {
            fs::metadata(path)
                .is_ok_and(|metadata| metadata.is_file() && metadata.mode() & 0o111 != 0)
        })
}

/// Read the default compiled into systemd once per scan, with the documented standard path as fallback.
fn default_search_path() -> String {
    let candidates = ["/usr/bin/systemd-path", "/bin/systemd-path"];
    if let Ok(tool) = super::super::trusted_tool(&candidates, super::super::Failure::NoSystemd)
        && let Ok(value) = manager(&tool, &[OsStr::new("search-binaries-default")])
        && !value.trim().is_empty()
    {
        return value.trim().to_owned();
    }
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned()
}

/// Inspect literal arguments of a small explicit set of exec wrappers.
/// env, shells, nice, setpriv, ionice, chrt, taskset and stdbuf may launch another
/// program. Recognize its distributed name or an absolute known-build identity.
/// This is a conservative scan, not shell evaluation or wrapper option parsing;
/// dynamic commands and external scripts still need runtime process inspection.
fn wrapper_mentions_install(
    program: &str,
    arguments: &str,
    images: &mut KnownImages,
) -> io::Result<bool> {
    let wrapper = Path::new(program).file_name().unwrap_or_default();
    if ![
        "env", "sh", "bash", "dash", "zsh", "ksh", "fish", "nice", "setpriv", "ionice", "chrt",
        "taskset", "stdbuf",
    ]
    .iter()
    .any(|name| wrapper == OsStr::new(name))
    {
        return Ok(false);
    }
    for word in arguments
        .split(|character: char| character.is_whitespace() || "\"';|&()=".contains(character))
    {
        let path = Path::new(word);
        if image_name(path) {
            return Ok(true);
        }
        if path.is_absolute()
            && let Ok(mut file) = fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NONBLOCK)
                .open(path)
            && file.metadata()?.is_file()
            && images.matches(path, &mut file)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Accept a directly resolved server with a separate literal data directory.
///
/// The manager display does not preserve every argument boundary. Accept the
/// simple spelling and leave environment-expanded, wrapped and relative commands
/// to inspection, where their working directory and argument vector are known.
fn separate_server_data(arguments: &str, instance_probe: Option<&str>) -> bool {
    let Some(argv) = arguments
        .strip_prefix("argv[]=")
        .and_then(|record| record.split_once(" ; ").map(|(argv, _)| argv))
    else {
        return false;
    };
    let mut words = argv
        .split_ascii_whitespace()
        .skip(1)
        .skip_while(|word| *word == "--json");
    if words.next() != Some("server") {
        return false;
    }
    let words = words.map(str::as_bytes).collect::<Vec<_>>();
    let Some(data) = option(&words, b"--data").and_then(|data| std::str::from_utf8(data).ok())
    else {
        return false;
    };
    let path = Path::new(data);
    path.is_absolute()
        && instance_probe.is_none_or(|probe| !data.contains(probe))
        && data
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_.-".contains(&byte))
        && data_conflicts(path).is_ok_and(|conflict| !conflict)
}

/// Execution-phase property pairs inspected by [`resolved_service`], as `(legacy, extended)`.
const EXEC_PROPERTIES: &[(&str, &str)] = &[
    ("ExecStart", "ExecStartEx"),
    ("ExecStartPre", "ExecStartPreEx"),
    ("ExecStartPost", "ExecStartPostEx"),
    ("ExecCondition", "ExecConditionEx"),
];

/// Read one systemd display property without interpreting any unit-file text.
pub(in crate::up) fn property<'a>(output: &'a str, name: &str) -> Option<&'a str> {
    output.lines().find_map(|line| line.strip_prefix(name))
}

/// Read all values for a repeatable systemd display property in output order.
fn property_values<'a>(output: &'a str, key: &str) -> Vec<&'a str> {
    output
        .lines()
        .filter_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .collect()
}

/// Return true when `key` is an execution-phase command list that systemd repeats
/// once per command in `systemctl show` output.
fn is_exec_property(key: &str) -> bool {
    EXEC_PROPERTIES
        .iter()
        .any(|(legacy, extended)| key == *legacy || key == *extended)
}

/// Return true when one `Exec*` property value is empty or holds complete
/// `{ path=... }` command records on a single line.
fn complete_exec_line(value: &str) -> bool {
    value.is_empty() || (value.starts_with("{ path=") && value.trim_end().ends_with(" }"))
}

/// Validate `systemctl show` lines so an embedded newline in an argv fragment cannot
/// smuggle another property or hide a command behind a split record.
///
/// Non-exec properties may appear at most once. Execution-phase properties (`ExecStart`,
/// `ExecStartEx`, and the `Pre`/`Post`/`Condition` pairs) may repeat contiguously once
/// per command when every non-empty value holds complete `{ path=... }` records, and
/// when both legacy and extended forms appear they must carry the same number of entries.
fn single_line_properties(output: &str) -> bool {
    let mut seen = BTreeSet::new();
    let mut previous_key = None;
    let mut exec_counts = std::collections::BTreeMap::<&str, (usize, bool)>::new();
    for line in output.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        if !UNIT_QUERY
            .iter()
            .any(|option| option.strip_prefix("--property=") == Some(key))
        {
            return false;
        }
        if is_exec_property(key) {
            if !complete_exec_line(value) {
                return false;
            }
            if !seen.insert(key) && previous_key != Some(key) {
                return false;
            }
            let entry = exec_counts.entry(key).or_insert((0, false));
            if value.is_empty() {
                if entry.0 > 0 || entry.1 {
                    return false;
                }
                entry.1 = true;
            } else {
                if entry.1 {
                    return false;
                }
                entry.0 += 1;
            }
        } else if !seen.insert(key) {
            return false;
        }
        previous_key = Some(key);
    }
    EXEC_PROPERTIES.iter().all(|(legacy, extended)| {
        match (exec_counts.get(legacy), exec_counts.get(extended)) {
            (Some(left), Some(right)) => left == right,
            _ => true,
        }
    })
}

/// A dynamic user can reuse a statically assigned account, including a UID-zero alias.
fn unprivileged_service(unit: &OsStr, output: &str) -> bool {
    let dynamic = property(output, "DynamicUser=") == Some("yes");
    let user = match property(output, "User=").unwrap_or_default() {
        "" if dynamic => {
            let canonical = property(output, "Id=").or_else(|| unit.to_str());
            let Some(name) = canonical.and_then(|name| name.strip_suffix(".service")) else {
                return false;
            };
            name
        }
        "" => return false,
        user => user,
    };
    if user == "root" {
        return false;
    }
    if let Ok(uid) = user.parse::<u32>() {
        return uid != 0;
    }
    match nix::unistd::User::from_name(user) {
        Ok(Some(account)) => !account.uid.is_root(),
        Ok(None) => dynamic,
        Err(_) => false,
    }
}

/// A private /run also separates login records; a private network keeps the host mesh out of reach.
/// Other mount directives can reintroduce host paths, so only accept independently private mounts.
fn private_server_namespaces(output: &str) -> bool {
    property(output, "PrivateNetwork=") == Some("yes")
        && property(output, "TemporaryFileSystem=").is_some_and(|mounts| {
            mounts
                .split_ascii_whitespace()
                .any(|mount| mount.split(':').next() == Some("/run"))
        })
        && [
            "BindPaths=",
            "BindReadOnlyPaths=",
            "RuntimeDirectory=",
            "MountImages=",
            "NetworkNamespacePath=",
            "JoinsNamespaceOf=",
        ]
        .iter()
        .all(|name| property(output, name).unwrap_or_default().is_empty())
}

/// Systemd can grant capabilities and manage host directories even for an unprivileged unit.
fn claims_system_resources(output: &str) -> bool {
    property(output, "AmbientCapabilities=").is_some_and(|caps| !caps.trim().is_empty())
        || [
            "RuntimeDirectory=",
            "StateDirectory=",
            "CacheDirectory=",
            "LogsDirectory=",
            "ConfigurationDirectory=",
        ]
        .into_iter()
        .filter_map(|name| property(output, name))
        .flat_map(str::split_ascii_whitespace)
        .any(|entry| {
            entry
                .split(':')
                .any(|directory| Path::new(directory).starts_with("infraternal"))
        })
}

/// Grant the separate server exception only when this exact command keeps its unit's scope.
/// The extended properties expose command prefixes that bypass credentials or namespaces.
///
/// The helper units of the unprivileged system server are judged by their own exact rule
/// first ([`check_d436_helper`]); they never fall through to the server rule.
fn check_product_service(
    unit: &OsStr,
    output: &str,
    program: &str,
    arguments: &str,
    extended: bool,
    instance_probe: Option<&str>,
) -> io::Result<()> {
    if let Some(helper) = d436_helper(unit) {
        return check_d436_helper(unit, helper, output, program, arguments, extended, 0);
    }
    if !separate_server_data(arguments, instance_probe) {
        return Err(installed(unit));
    }
    if instance_probe.is_some_and(|probe| {
        output.lines().any(|line| {
            !line.starts_with("Id=") && !line.starts_with("Exec") && line.contains(probe)
        })
    }) {
        return Err(unresolved(unit));
    }
    if claims_system_resources(output) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Server service {} has ambient capabilities or manages a protected infraternal directory. Inspect its settings before retrying infraternal up.",
                shown(&unit.to_string_lossy())
            ),
        ));
    }
    let flags = extended
        .then(|| arguments.rsplit_once(" ; flags="))
        .flatten()
        .and_then(|(_, value)| value.split_once(" ; ").map(|(flags, _)| flags));
    if matches!(flags, Some("" | "ignore-failure" | "no-env-expand"))
        && (unprivileged_service(unit, output) || private_server_namespaces(output))
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "Server service {} may use the system runtime or this device's mesh network. {ROOT_SERVER}",
            shown(&unit.to_string_lossy())
        ),
    ))
}

/// What `up` says when it finds an infraternal server running, or installed to run, as root
/// beside it (docs/design/server-own-device.md §6.3). Such a server predates #892, which
/// ships no migration, and this release supports only a fresh OS for it (§5). So the text
/// points to the release steps, which save Secrets first, and names no command that moves or
/// deletes data: a shortcut here would skip that step (#901).
const ROOT_SERVER: &str = "This computer runs an older infraternal server as root. This version can't be installed beside it. Follow this version's release steps to save your data and set this computer up fresh.";

/// The account a helper unit of the unprivileged system server runs as (D436, #892).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelperAccount {
    /// Root: the release helper and the TLS copy.
    Root,
    /// `infraternal-web`: the app file server.
    Web,
}

/// The words a helper's command may carry after its hidden command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelperWords {
    /// Nothing more.
    None,
    /// Nothing, or `--web-root <absolute folder>`.
    WebRoot,
    /// `--cert <absolute> --key <absolute> --user infraternal-server --group infraternal-server`.
    Tls,
}

/// One helper unit `server init --system` writes next to the unprivileged system server.
#[derive(Clone, Copy, Debug)]
struct Helper {
    /// The hidden command it runs.
    command: &'static str,
    /// What may follow the command.
    words: HelperWords,
    /// Who it runs as.
    account: HelperAccount,
}

/// The exact allowlist of the unprivileged system server's helper units (D436, #892; plan r4
/// G8, r6 I4, r9 R9-3), by unit name. These units run infraternal, so the general rule would
/// call them another installation and refuse `infraternal up` beside the server. Each is
/// accepted only when it runs exactly the command `server init` writes into it, from a binary
/// only root can change, as its account. Socket and path units start no program and are not
/// inspected; the server unit passes the general separate-server rule (its data is the
/// `server` child of the shared base and it runs as `infraternal-server`).
///
/// The names and commands must stay equal to `install_units.rs`; a test renders the units and
/// checks each one here.
const D436_HELPERS: [(&str, Helper); 3] = [
    (
        "infraternal-web.service",
        Helper {
            command: "__web-files",
            words: HelperWords::WebRoot,
            account: HelperAccount::Web,
        },
    ),
    (
        "infraternal-release-install.service",
        Helper {
            command: "__release-install",
            words: HelperWords::None,
            account: HelperAccount::Root,
        },
    ),
    (
        "infraternal-server-tls.service",
        Helper {
            command: "__server-tls-sync",
            words: HelperWords::Tls,
            account: HelperAccount::Root,
        },
    ),
];

/// The server account the TLS copy hands its files to.
const D436_SERVER_ACCOUNT: &str = "infraternal-server";

/// The app file server's account.
const D436_WEB_ACCOUNT: &str = "infraternal-web";

/// The allowlist entry for `unit`, if it is one of the unprivileged server's helper units.
fn d436_helper(unit: &OsStr) -> Option<Helper> {
    D436_HELPERS
        .iter()
        .find(|(name, _)| unit == OsStr::new(name))
        .map(|(_, helper)| *helper)
}

/// Whether `words` (the command line after the program) are exactly what `helper` runs.
fn helper_words_match(helper: Helper, words: &[&str]) -> bool {
    let Some((command, rest)) = words.split_first() else {
        return false;
    };
    if *command != helper.command {
        return false;
    }
    let absolute = |word: &str| Path::new(word).is_absolute();
    match (helper.words, rest) {
        (HelperWords::None | HelperWords::WebRoot, []) => true,
        (HelperWords::WebRoot, ["--web-root", folder]) => absolute(folder),
        (
            HelperWords::Tls,
            [
                "--cert",
                certificate,
                "--key",
                key,
                "--user",
                user,
                "--group",
                group,
            ],
        ) => {
            absolute(certificate)
                && absolute(key)
                && *user == D436_SERVER_ACCOUNT
                && *group == D436_SERVER_ACCOUNT
        }
        _ => false,
    }
}

/// Accept one of the unprivileged server's helper units only when it is exactly as `server
/// init` writes it; anything else is refused as another installation (see [`D436_HELPERS`]).
///
/// The program must be one only root (or `owner`, which tests set to themselves) can replace,
/// checked with the same rule `server init` uses for the binaries root runs; the command words
/// must match [`helper_words_match`]; no command prefix may change credentials; the app file
/// server must run as `infraternal-web` with no root, and the root helpers as root. A helper
/// may never hold ambient capabilities or manage an `infraternal` directory.
fn check_d436_helper(
    unit: &OsStr,
    helper: Helper,
    output: &str,
    program: &str,
    arguments: &str,
    extended: bool,
    owner: u32,
) -> io::Result<()> {
    let words = arguments
        .strip_prefix("argv[]=")
        .and_then(|record| record.split_once(" ; ").map(|(argv, _)| argv))
        .map(|argv| argv.split_ascii_whitespace().skip(1).collect::<Vec<_>>());
    let flags = extended
        .then(|| arguments.rsplit_once(" ; flags="))
        .flatten()
        .and_then(|(_, value)| value.split_once(" ; ").map(|(flags, _)| flags));
    let user = property(output, "User=").unwrap_or_default();
    let account = match helper.account {
        HelperAccount::Root => {
            matches!(user, "" | "root" | "0") && property(output, "DynamicUser=") != Some("yes")
        }
        HelperAccount::Web => user == D436_WEB_ACCOUNT && unprivileged_service(unit, output),
    };
    let trusted = crate::trusted_program::trusted_program(&[Path::new(program)], owner).is_ok();
    if trusted
        && account
        && matches!(flags, Some("" | "no-env-expand"))
        && words.is_some_and(|words| helper_words_match(helper, &words))
        && !claims_system_resources(output)
    {
        return Ok(());
    }
    Err(installed(unit))
}

/// Ignore inert stock units and classify executable identity rather than every resolution failure.
/// Only unresolved commands mentioning infraternal refuse; missing unrelated programs do not.
fn resolved_service(
    unit: &OsStr,
    output: &str,
    default: &str,
    images: &mut KnownImages,
    instance_probe: Option<&str>,
) -> io::Result<()> {
    let relevant = mentions_install(&unit.to_string_lossy()) || mentions_install(output);
    if !single_line_properties(output) {
        return Err(unresolved(unit));
    }
    let state = output
        .lines()
        .find_map(|line| line.strip_prefix("LoadState="));
    match state {
        Some("masked" | "not-found") => return Ok(()),
        Some("loaded") => {}
        _ => {
            return if relevant {
                Err(unresolved(unit))
            } else {
                Ok(())
            };
        }
    }
    // Bare names use the manager's exec search path, independently of the child environment.
    let search = search_path(output, default);
    let check_product = |program: &str, arguments: &str, extended| {
        check_product_service(unit, output, program, arguments, extended, instance_probe)
    };
    for (legacy, extended) in EXEC_PROPERTIES {
        let extended_commands = property_values(output, extended);
        let (command_lines, is_extended) = if extended_commands.is_empty() {
            (property_values(output, legacy), false)
        } else {
            (extended_commands, true)
        };
        for commands in command_lines {
            inspect_service_commands(
                unit,
                search,
                images,
                commands,
                is_extended,
                relevant,
                check_product,
            )?;
        }
    }
    Ok(())
}

/// Inspect one execution phase and preserve the manager's command scoping.
fn inspect_service_commands(
    unit: &OsStr,
    search: &str,
    images: &mut KnownImages,
    commands: &str,
    extended: bool,
    relevant: bool,
    check_product: impl Fn(&str, &str, bool) -> io::Result<()>,
) -> io::Result<()> {
    if !commands.is_empty() && !commands.trim_end().ends_with(" }") {
        return Err(unresolved(unit));
    }
    for record in commands.split("{ path=").skip(1) {
        let Some((program, arguments)) = record.split_once(" ; ") else {
            if relevant {
                return Err(unresolved(unit));
            }
            continue;
        };
        if image_name(Path::new(program)) {
            check_product(program, arguments, extended)?;
            continue;
        }
        if wrapper_mentions_install(program, arguments, images)? {
            return Err(installed(unit));
        }
        let Some(path) = executable_path(program, search) else {
            if relevant {
                return Err(unresolved(unit));
            }
            continue;
        };
        let mut image = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(image) if image.metadata()?.is_file() => image,
            _ if relevant => return Err(unresolved(unit)),
            _ => continue,
        };
        if images.matches(&path, &mut image)? {
            check_product(program, arguments, extended)?;
        }
    }
    if !commands.is_empty() && !commands.contains("{ path=") && relevant {
        return Err(unresolved(unit));
    }
    Ok(())
}

/// Query a fresh, inert instance to see the manager's effective template commands.
/// The marker is alphanumeric so systemd's instance escaping preserves it in paths.
fn probe_unit_name(unit: &OsStr, probe: &str) -> OsString {
    unit.to_str()
        .and_then(|name| name.strip_suffix("@.service"))
        .map_or_else(
            || unit.to_owned(),
            |name| format!("{name}@{probe}.service").into(),
        )
}

/// Inspect only an unresolved unit's text for identity hints; never parse commands from it.
fn unit_mentions_install(root: &Path, unit: &OsStr) -> bool {
    if mentions_install(&unit.to_string_lossy()) {
        return true;
    }
    [
        "etc/systemd/system",
        "run/systemd/system",
        "usr/lib/systemd/system",
        "lib/systemd/system",
    ]
    .iter()
    .any(|directory| {
        use std::io::Read as _;
        let Ok(file) = fs::File::open(root.join(directory).join(unit)) else {
            return false;
        };
        let mut bytes = Vec::new();
        file.take(1024 * 1024).read_to_end(&mut bytes).is_ok()
            && mentions_install(&String::from_utf8_lossy(&bytes))
    })
}

/// Resolve installed services through the manager, including custom unit and data paths.
/// `owner` (root) is whom an agent unit in /etc must belong to for `up` to call it its own.
pub(super) fn installed_services(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    recovery: &super::journal::Snapshot,
) -> io::Result<()> {
    installed_services_except(root, owner, systemctl, recovery, &[])
}

/// The refusal for an agent unit outside /etc (a package's): the file, the package when the
/// package manager names it, why `up` can't install beside it, and whose call it is; no
/// command (orch on r13c).
fn packaged_unit_text(path: &Path) -> String {
    let from = package_of(path).map_or_else(String::new, |package| {
        format!(" (from the package {package})")
    });
    format!(
        "An infraternal agent service is already installed: {}{from}. Only one infraternal agent service can run on a device, so up can't install beside it. {OTHER_SOFTWARE}",
        path.display()
    )
}

/// [`installed_services`], with the agent unit files in `retiring` not counted: a set aside
/// has proven them `up`'s own and is about to move them (#901). They are kept
/// apart from `recovery`, an unfinished install's own records, so a set aside never turns
/// off what only an unfinished install may skip (the existing-interface check).
pub(super) fn installed_services_except(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    recovery: &super::journal::Snapshot,
    retiring: &[PathBuf],
) -> io::Result<()> {
    // A drop-in for the agent's unit alone changes how it would run, whether or not a unit
    // file is there yet (#901); one left by another install is named.
    if let Some(path) = super::set_aside::drop_in(root)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} changes how the infraternal agent service runs, and infraternal up didn't write it, so up won't install the service. Keep that file. If it's no longer needed, move it to a folder you keep, then run infraternal up again.",
                path.display()
            ),
        ));
    }
    let mut units = BTreeSet::new();
    for relative in [
        "etc/systemd/system",
        "run/systemd/system",
        "usr/lib/systemd/system",
        "lib/systemd/system",
    ] {
        let entries = match fs::read_dir(root.join(relative)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let candidate = entry.path();
            let is_ours = if candidate == super::set_aside::ManagedUnit::Agent.path(root) {
                recovery.owns_unit(root, owner, super::set_aside::ManagedUnit::Agent)
            } else if candidate == super::set_aside::ManagedUnit::Firewall.path(root) {
                recovery.owns_unit(root, owner, super::set_aside::ManagedUnit::Firewall)
            } else {
                recovery.owns(&candidate)
            };
            if is_ours || retiring.contains(&candidate) {
                continue;
            }
            if entry.file_name() == SERVICE_NAME {
                // An /etc unit is told apart as `up`'s or not (JU5 on r10, #901);
                // the preflight's printed commands name it first (D545). One a
                // package put elsewhere is the package's.
                if relative != "etc/systemd/system" {
                    return Err(refused(packaged_unit_text(&entry.path())));
                }
                // Each cause keeps its own text: a proof that couldn't be read is that error,
                // and shared configuration is named as shared, never as a file to move
                // (#901).
                return Err(
                    match super::set_aside::agent_unit_proof(root, owner, systemctl)? {
                        super::set_aside::UnitProof::Ours => refused(super::UNRECORDED_INSTALL),
                        super::set_aside::UnitProof::NotOurs(path) => {
                            // The exact file the refusal is about (#901).
                            eprintln!(
                                "infraternal up: {} wasn't written by infraternal up.",
                                path.display()
                            );
                            refused(super::UNKNOWN_AGENT_UNIT)
                        }
                        super::set_aside::UnitProof::Shared(text) => {
                            io::Error::new(io::ErrorKind::PermissionDenied, text)
                        }
                        super::set_aside::UnitProof::Missing => refused(super::UNKNOWN_AGENT_UNIT),
                    },
                );
            }
            if entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "service")
            {
                units.insert(entry.file_name());
            }
        }
    }
    if root == Path::new("/") {
        manager_units(systemctl, &mut units)?;
    }
    // Skip the unit files that still match this transaction's publication journal.
    units.retain(|unit| {
        let published = root.join("etc/systemd/system").join(unit);
        if unit == SERVICE_NAME
            && (recovery.owns_unit(root, owner, super::set_aside::ManagedUnit::Agent)
                || retiring.contains(&published))
        {
            return false;
        }
        // The firewall unit is skipped when this transaction published it, or when it is the
        // system server's own unit (#1063); one that can't be read is never skipped.
        #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
        if unit == HOST_FIREWALL_SERVICE
            && (recovery.owns_unit(root, owner, super::set_aside::ManagedUnit::Firewall)
                || super::server_firewall_unit(root, owner).unwrap_or(false))
        {
            return false;
        }
        true
    });
    let default_search = default_search_path();
    let mut images = KnownImages::new()?;
    let probe = format!("probe{}", uuid::Uuid::new_v4().simple());
    let requested = units
        .iter()
        .map(|unit| (unit, probe_unit_name(unit, &probe)))
        .collect::<Vec<_>>();
    // Our own service name is refused below without asking about it.
    let asked = requested
        .iter()
        .filter(|(unit, _)| *unit != SERVICE_NAME)
        .map(|(_, name)| name.as_os_str())
        .collect::<Vec<_>>();
    let mut together = show_together(systemctl, &asked).map(Vec::into_iter);
    for (unit, name) in requested {
        if unit == SERVICE_NAME {
            return Err(refused(
                "An infraternal agent service is already known to systemd. Manage that service instead of running infraternal up.",
            ));
        }
        let instance_probe = (&name != unit).then_some(probe.as_str());
        let answer = match together.as_mut().and_then(Iterator::next) {
            Some(answer) => Ok(answer),
            None => show(systemctl, &[&name]),
        };
        match answer {
            Ok(output)
                if instance_probe.is_some()
                    && property(&output, "LoadState=") == Some("not-found")
                    && unit_mentions_install(root, unit) =>
            {
                return Err(unresolved(unit));
            }
            Ok(output) => {
                resolved_service(unit, &output, &default_search, &mut images, instance_probe)?;
            }
            Err(_) if unit_mentions_install(root, unit) => return Err(unresolved(unit)),
            Err(_) => {}
        }
    }
    Ok(())
}

/// Kernel identity controls ensure an argv[0] override neither hides nor invents a host daemon.
#[cfg(test)]
mod tests {
    use super::*;

    /// A separate data path can coexist only if the unit leaves system resources alone.
    #[test]
    fn separate_server_refuses_ambient_caps_and_managed_infraternal_directories() {
        let unit = OsStr::new("separate.service");
        let command = "LoadState=loaded\nExecStartEx={ path=/opt/infra ; argv[]=infra server --data /srv/private ; flags= ; }\n";
        for scope in [
            "User=65534\n",
            "TemporaryFileSystem=/run\nPrivateNetwork=yes\n",
        ] {
            resolved_service(unit, &format!("{command}{scope}")).unwrap();
            for setting in [
                "AmbientCapabilities=cap_net_admin",
                "RuntimeDirectory=infraternal",
                "StateDirectory=other infraternal/state",
                "CacheDirectory=infraternal/cache",
                "LogsDirectory=infraternal",
                "ConfigurationDirectory=infraternal",
            ] {
                let error =
                    resolved_service(unit, &format!("{command}{scope}{setting}\n")).unwrap_err();
                assert!(error.to_string().contains("separate.service"), "{setting}");
            }
        }
        resolved_service(
            unit,
            &format!("{command}User=65534\nRuntimeDirectory=infraternal-other\nStateDirectory=other/infraternal\n"),
        )
        .unwrap();
    }

    /// An argv continuation can conceal another command in the same execution phase.
    #[test]
    fn manager_refuses_unchecked_multiline_commands() {
        let unit = OsStr::new("custom.service");
        for line in ["continuation", "", "User=0"] {
            let output = format!(
                "LoadState=loaded\nUser=65534\nExecStartPreEx={{ path=/usr/bin/true ; argv[]=/usr/bin/true first\n{line} second ; flags= ; }} {{ path=/opt/infra ; argv[]=infra server --data /srv/private ; flags= ; }}\n",
            );
            let error = resolved_service(unit, &output).unwrap_err();
            assert!(
                error.to_string().contains("Could not resolve"),
                "{line:?}: {error}"
            );
        }
        let apparent_mask = "ExecStart={ path=/opt/infra ; argv[]=infra server --data /srv/private\nLoadState=masked\ncontinued ; }\nLoadState=loaded\n";
        assert!(resolved_service(unit, apparent_mask).is_err());
    }

    /// Stock Debian 12 oneshot units emit one `ExecStart`/`ExecStartEx` line per command,
    /// and multiple `{ path=... }` records on a single line are also valid (#668).
    #[test]
    fn stock_debian_12_multi_exec_units_are_accepted() {
        // Real `systemctl show` output from Debian 12 (systemd 252.39-1~deb12u2).
        let initrd_parse_etc = "\
ExecStart={ path=/lib/systemd/system-generators/systemd-fstab-generator ; argv[]=systemd-sysroot-fstab-check ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
ExecStart={ path=systemctl ; argv[]=systemctl --no-block start initrd-cleanup.service ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
ExecStartEx={ path=/lib/systemd/system-generators/systemd-fstab-generator ; argv[]=systemd-sysroot-fstab-check ; flags= ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
ExecStartEx={ path=systemctl ; argv[]=systemctl --no-block start initrd-cleanup.service ; flags= ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
MountImages=
AmbientCapabilities=
User=
DynamicUser=no
ExecSearchPath=
PrivateNetwork=no
RuntimeDirectory=
StateDirectory=
CacheDirectory=
LogsDirectory=
ConfigurationDirectory=
BindPaths=
BindReadOnlyPaths=
TemporaryFileSystem=
NetworkNamespacePath=
Id=initrd-parse-etc.service
JoinsNamespaceOf=
LoadState=loaded
";
        let man_db = "\
ExecStart={ path=/usr/bin/install ; argv[]=/usr/bin/install -d -o man -g man -m 0755 /var/cache/man ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
ExecStart={ path=/usr/bin/find ; argv[]=/usr/bin/find /var/cache/man -type f -name *.gz -atime +6 -delete ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
ExecStart={ path=/usr/bin/mandb ; argv[]=/usr/bin/mandb --quiet ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
ExecStartEx={ path=/usr/bin/install ; argv[]=/usr/bin/install -d -o man -g man -m 0755 /var/cache/man ; flags=privileged ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
ExecStartEx={ path=/usr/bin/find ; argv[]=/usr/bin/find /var/cache/man -type f -name *.gz -atime +6 -delete ; flags= ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
ExecStartEx={ path=/usr/bin/mandb ; argv[]=/usr/bin/mandb --quiet ; flags= ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
MountImages=
AmbientCapabilities=
User=man
DynamicUser=no
ExecSearchPath=
PrivateNetwork=no
RuntimeDirectory=
StateDirectory=
CacheDirectory=
LogsDirectory=
ConfigurationDirectory=
BindPaths=
BindReadOnlyPaths=
TemporaryFileSystem=
NetworkNamespacePath=
Id=man-db.service
JoinsNamespaceOf=
LoadState=loaded
";
        let single_line_multi_record = "\
LoadState=loaded
ExecStart={ path=/usr/bin/true ; argv[]=/usr/bin/true ; } { path=/usr/bin/false ; argv[]=/usr/bin/false ; }
ExecStartEx={ path=/usr/bin/true ; argv[]=/usr/bin/true ; flags= ; } { path=/usr/bin/false ; argv[]=/usr/bin/false ; flags= ; }
";
        let multi_post = "\
LoadState=loaded
ExecStartPost={ path=/usr/bin/true ; argv[]=/usr/bin/true ; }
ExecStartPost={ path=/usr/bin/false ; argv[]=/usr/bin/false ; }
ExecStartPostEx={ path=/usr/bin/true ; argv[]=/usr/bin/true ; flags= ; }
ExecStartPostEx={ path=/usr/bin/false ; argv[]=/usr/bin/false ; flags= ; }
";
        for (name, output) in [
            ("initrd-parse-etc.service", initrd_parse_etc),
            ("man-db.service", man_db),
            ("single-line-multi.service", single_line_multi_record),
            ("apt-listchanges.service", multi_post),
        ] {
            resolved_service(OsStr::new(name), output)
                .unwrap_or_else(|error| panic!("stock multi-exec unit {name} refused: {error}"));
        }
    }

    /// Repeated `Exec*` lines must still inspect every command and reject forged splits
    /// that interleave keys or disagree between legacy and extended command lists (#668).
    #[test]
    fn repeated_exec_lines_still_inspect_every_command_and_refuse_forged_splits() {
        let unit = OsStr::new("custom.service");
        for hidden in [
            // Second ExecStartEx line runs infraternal without separate scope.
            "LoadState=loaded\nExecStartEx={ path=/usr/bin/true ; argv[]=/usr/bin/true ; flags= ; }\nExecStartEx={ path=/opt/infra ; argv[]=infra server ; flags= ; }\n",
            // Third ExecStart line hides infraternal behind env.
            "LoadState=loaded\nExecStart={ path=/usr/bin/true ; argv[]=/usr/bin/true ; }\nExecStart={ path=/usr/bin/false ; argv[]=/usr/bin/false ; }\nExecStart={ path=/usr/bin/env ; argv[]=/usr/bin/env infra server ; }\n",
            // Second record on the same line runs infraternal.
            "LoadState=loaded\nExecStartEx={ path=/usr/bin/true ; argv[]=/usr/bin/true ; flags= ; } { path=/opt/infra ; argv[]=infra server ; flags= ; }\n",
            // Embedded newline forging a second ExecStart= inside ExecStartEx= makes keys non-contiguous.
            "LoadState=loaded\nExecStart={ path=/bin/sh ; argv[]=/bin/sh -c echo a ; }\nExecStart={ path=/usr/bin/true ; argv[]=exec /opt/infra server ; }\nExecStartEx={ path=/bin/sh ; argv[]=/bin/sh -c echo a ; }\nExecStart={ path=/usr/bin/true ; argv[]=exec /opt/infra server ; flags= ; }\n",
            // Mismatched legacy and extended counts.
            "LoadState=loaded\nExecStart={ path=/usr/bin/true ; argv[]=/usr/bin/true ; }\nExecStartEx={ path=/usr/bin/true ; argv[]=/usr/bin/true ; flags= ; }\nExecStartEx={ path=/usr/bin/false ; argv[]=/usr/bin/false ; flags= ; }\n",
            // Empty ExecStart= mixed with a populated ExecStart= line.
            "LoadState=loaded\nExecStart=\nExecStart={ path=/usr/bin/true ; argv[]=/usr/bin/true ; }\n",
            // Truncated second ExecStart= line from an embedded newline.
            "LoadState=loaded\nExecStart={ path=/usr/bin/true ; argv[]=/usr/bin/true ; }\nExecStart={ path=/usr/bin/true ; argv[]=/usr/bin/true first\n",
        ] {
            assert!(
                resolved_service(unit, hidden).is_err(),
                "malicious or malformed multi-exec output accepted:\n{hidden}"
            );
        }
    }

    /// Inspect future instances of a dormant template without starting one.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn manager_probes_inactive_templates_and_checks_instance_dependent_data() {
        for (user, use_instance, should_refuse) in [
            ("", false, true),
            ("65534", false, false),
            ("65534", true, true),
        ] {
            let fixture = crate::restart_binary::fixture::Directory::new();
            let units = fixture.0.join("etc/systemd/system");
            fs::create_dir_all(&units).unwrap();
            fs::write(units.join("worker@.service"), "[Service]\n").unwrap();
            let manager = fixture.0.join("systemctl");
            let calls = fixture.0.join("calls");
            let data = if use_instance {
                "/srv/$instance"
            } else {
                "/srv/private"
            };
            crate::test_executable::write(
                &manager,
                format!(
                    "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done; shift\ncase \"$1\" in worker@probe*.service) ;; *) exit 2;; esac\nprintf '%s\\n' \"$1\" >> '{}'\ninstance=${{1#*@}}\ninstance=${{instance%.service}}\nprintf 'LoadState=loaded\\nUser={user}\\nExecStartEx={{ path=/opt/infra ; argv[]=infra server --data %s ; flags= ; }}\\n' \"{data}\"\n",
                    calls.display(),
                ),
                0o700,
            );
            let result = installed_services(
                &fixture.0,
                nix::unistd::geteuid().as_raw(),
                &manager,
                &super::super::journal::Snapshot::default(),
            );
            assert_eq!(
                result.is_err(),
                should_refuse,
                "{user}/{use_instance}: {result:?}"
            );
            assert!(
                fs::read_to_string(calls)
                    .unwrap()
                    .starts_with("worker@probe")
            );
        }
    }

    /// Exercise manager classification with the standard executable search directories.
    fn resolved_service(unit: &OsStr, output: &str) -> io::Result<()> {
        super::resolved_service(
            unit,
            output,
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            &mut KnownImages::new()?,
            None,
        )
    }

    /// A private proc-shaped directory exercises actual executable descriptors and inode comparison.
    #[test]
    fn kernel_image_identifies_overridden_argv_zero() {
        let root = std::env::temp_dir().join(format!("up-proc-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("123")).unwrap();
        std::os::unix::fs::symlink("/proc/self/exe", root.join("123/exe")).unwrap();
        std::os::unix::fs::symlink("/", root.join("123/root")).unwrap();
        fs::write(
            root.join("123/cmdline"),
            b"harmless\0--json\0server\0--data\0/var/lib/infraternal/agent\0",
        )
        .unwrap();
        assert!(
            processes(&root, &super::super::journal::Snapshot::default())
                .unwrap_err()
                .to_string()
                .contains("data directory")
        );
        fs::write(root.join("123/cmdline"), b"harmless\0ssh\0host\0server\0").unwrap();
        processes(&root, &super::super::journal::Snapshot::default()).unwrap();
        fs::write(
            root.join("123/cmdline"),
            b"harmless\0--unknown-output\0value\0server\0",
        )
        .unwrap();
        // A program whose role can't be told is named, with no command (orch on r13c).
        let text = processes(&root, &super::super::journal::Snapshot::default())
            .unwrap_err()
            .to_string();
        assert!(
            text.contains("Couldn't tell what the running infraternal program process 123 ("),
            "{text}"
        );
        assert_no_command(&text);
        fs::remove_file(root.join("123/exe")).unwrap();
        std::os::unix::fs::symlink("/usr/bin/true", root.join("123/exe")).unwrap();
        fs::write(root.join("123/cmdline"), b"infraternal\0server\0").unwrap();
        processes(&root, &super::super::journal::Snapshot::default()).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    /// A compute host can have multiple private test servers and rootless children.
    /// Neither an overridden argv[0] nor a different data path hides a second root service.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn private_test_servers_coexist_until_a_root_agent_runs() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let proc = fixture.0.join("proc");
        for (pid, arguments) in [
            ("101", b"infraternal\0server\0--data\0first\0".as_slice()),
            ("102", b"infra\0--json\0server\0--data=second\0".as_slice()),
            (
                "103",
                b"infra\0agent\0--fd=3\0--mesh-state\0first/mesh\0".as_slice(),
            ),
            ("104", b"infra\0agent\0run\0--data\0per-user\0".as_slice()),
        ] {
            let process = proc.join(pid);
            fs::create_dir_all(&process).unwrap();
            std::os::unix::fs::symlink("/proc/self/exe", process.join("exe")).unwrap();
            std::os::unix::fs::symlink(&fixture.0, process.join("cwd")).unwrap();
            fs::write(process.join("cmdline"), arguments).unwrap();
            fs::write(process.join("status"), b"Uid:\t0\t1000\t1000\t1000\n").unwrap();
        }
        let recovery = super::super::journal::Snapshot::default();
        processes(&proc, &recovery).unwrap();
        println!(
            "compute-style scan accepted two private servers and two rootless infraternal agents"
        );

        let embedded = proc.join("103");
        fs::write(embedded.join("status"), b"Uid:\t0\t0\t0\t0\n").unwrap();
        std::os::unix::fs::symlink("/", embedded.join("root")).unwrap();
        assert_eq!(
            processes(&proc, &recovery).unwrap_err().to_string(),
            ROOT_SERVER
        );
        fs::remove_file(embedded.join("root")).unwrap();
        let private = fixture.0.join("private-root");
        fs::create_dir_all(private.join("run/infraternal")).unwrap();
        std::os::unix::fs::symlink(private, embedded.join("root")).unwrap();
        processes(&proc, &recovery).unwrap();
        println!(
            "compute-style scan accepted a root server's embedded infraternal agent with a private runtime"
        );

        fs::write(proc.join("104/status"), b"Uid:\t1000\t0\t0\t0\n").unwrap();
        let error = processes(&proc, &recovery).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("A root infraternal agent is already running")
        );
        println!("{error}");
    }

    /// Something `up` didn't make and doesn't own is named (process ID and program, unit
    /// file, interface) with why `up` can't install beside it and whose call it is, and no
    /// command (orch on r13c).
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn other_software_is_named_and_given_no_command() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let process = fixture.0.join("4242");
        fs::create_dir(&process).unwrap();
        std::os::unix::fs::symlink("/opt/other/infraternal", process.join("exe")).unwrap();
        let text = running_conflict(&process, b"infra\0")
            .unwrap_err()
            .to_string();
        assert!(
            text.contains("process 4242 (/opt/other/infraternal)") && text.contains("your call"),
            "{text}"
        );
        assert_no_command(&text);

        std::os::unix::fs::symlink(&process, process.join("cwd")).unwrap();
        std::os::unix::fs::symlink("/var/lib", process.join("alias")).unwrap();
        let text = running_conflict(&process, b"infra\0server\0--data=alias/infraternal/agent\0")
            .unwrap_err()
            .to_string();
        assert!(
            text.contains("process 4242 (/opt/other/infraternal)")
                && text.contains("data directory"),
            "{text}"
        );
        assert_no_command(&text);

        let units = fixture.0.join("root/usr/lib/systemd/system");
        fs::create_dir_all(&units).unwrap();
        fs::write(units.join(SERVICE_NAME), "[Service]\n").unwrap();
        let text = installed_services(
            &fixture.0.join("root"),
            nix::unistd::geteuid().as_raw(),
            Path::new("/bin/false"),
            &super::super::journal::Snapshot::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            text.contains(&units.join(SERVICE_NAME).display().to_string())
                && text.contains("Only one infraternal agent service"),
            "{text}"
        );
        assert_no_command(&text);
    }

    /// Text from disk or the service manager is printed with its control characters escaped
    /// (orch on r13f): any account can run a program from a path holding a line break, a
    /// carriage return or an escape sequence, and a refusal naming that process must stay one
    /// line that hides nothing. Plain text is printed as it is.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn a_name_from_disk_is_printed_escaped() {
        assert!(matches!(
            shown("/opt/x/infraternal"),
            std::borrow::Cow::Borrowed("/opt/x/infraternal")
        ));
        assert_eq!(
            shown("/opt/x\nsudo id\r\u{1b}[2K"),
            r"/opt/x\nsudo id\r\u{1b}[2K"
        );
        let fixture = crate::restart_binary::fixture::Directory::new();
        let process = fixture.0.join("4242");
        fs::create_dir(&process).unwrap();
        std::os::unix::fs::symlink("/opt/x\nsudo id #", process.join("exe")).unwrap();
        let text = running_conflict(&process, b"infra\0")
            .unwrap_err()
            .to_string();
        assert!(text.contains(r"process 4242 (/opt/x\nsudo id #)"), "{text}");
        assert!(!text.chars().any(char::is_control), "{text:?}");
    }

    /// A mesh interface `up` didn't make is named, with no command (orch on r13c).
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn a_mesh_interface_up_didnt_make_is_named() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        fs::create_dir_all(fixture.0.join("self/net")).unwrap();
        fs::write(
            fixture.0.join("self/net/dev"),
            format!(
                "Inter-|   Receive\n face |bytes\n  {}: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                infraternal_plugin_mesh::wireguard::INTERFACE
            ),
        )
        .unwrap();
        let text = running_install_in(&fixture.0, &super::super::journal::Snapshot::default())
            .unwrap_err()
            .to_string();
        assert!(
            text.starts_with("The host mesh interface is already present")
                && text.contains(infraternal_plugin_mesh::wireguard::INTERFACE)
                && text.contains("your call"),
            "{text}"
        );
        assert_no_command(&text);
    }

    /// The server's own node after #892 (`agent --fd` with its own `--state`, running as the
    /// server account) is no reason to refuse `up` beside it; a root one is, with the fresh
    /// install as the next step (docs/design/server-own-device.md §4.2, §6.3).
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn an_unprivileged_server_node_allows_up_and_a_root_one_names_the_fresh_install() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let proc = fixture.0.join("proc");
        let process = proc.join("201");
        fs::create_dir_all(&process).unwrap();
        std::os::unix::fs::symlink("/proc/self/exe", process.join("exe")).unwrap();
        std::os::unix::fs::symlink(&fixture.0, process.join("cwd")).unwrap();
        std::os::unix::fs::symlink("/", process.join("root")).unwrap();
        fs::write(
            process.join("cmdline"),
            b"infraternal\0agent\0--fd\x003\0--state\0/var/lib/infraternal/server/sessions\0",
        )
        .unwrap();
        fs::write(
            process.join("status"),
            b"Uid:\t60514\t60514\t60514\t60514\n",
        )
        .unwrap();
        let recovery = super::super::journal::Snapshot::default();
        processes(&proc, &recovery).unwrap();

        fs::write(process.join("cmdline"), b"infraternal\0agent\0--fd\x003\0").unwrap();
        fs::write(process.join("status"), b"Uid:\t0\t0\t0\t0\n").unwrap();
        assert_eq!(
            processes(&proc, &recovery).unwrap_err().to_string(),
            ROOT_SERVER
        );
    }

    /// The root-server refusal points to the release steps and hands no command that moves,
    /// deletes or reinstalls anything (own-device paper §6.3, #901).
    #[test]
    fn the_root_server_refusal_names_no_destructive_command() {
        assert!(ROOT_SERVER.contains("release steps"));
        for word in ["sudo", " mv", " rm", "init", "move", "delete", "aside"] {
            assert!(!ROOT_SERVER.contains(word), "{word}");
        }
    }

    /// A live relative path can alias the system state through a symlink.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn private_server_path_cannot_alias_the_system_data() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        std::os::unix::fs::symlink(&fixture.0, fixture.0.join("cwd")).unwrap();
        std::os::unix::fs::symlink("/var/lib", fixture.0.join("alias")).unwrap();
        let error = running_conflict(
            &fixture.0,
            b"infra\0server\0--data=alias/infraternal/agent\0",
        )
        .unwrap_err();
        assert!(error.to_string().contains("data directory"));
    }

    /// The manager can identify a separate server without making every named server a conflict.
    #[test]
    fn manager_allows_direct_servers_with_separate_data() {
        for command in [
            "infra server --data /srv/private",
            "infra --json server --listen 127.0.0.1:7443 --data=/srv/private",
            "infra server --data /var/lib/infraternal/server",
        ] {
            resolved_service(
                OsStr::new("private.service"),
                &format!("LoadState=loaded\nUser=65534\nExecStartEx={{ path=/opt/infra ; argv[]={command} ; flags= ; }}\nExecStart={{ path=/opt/infra ; argv[]={command} ; }}"),
            )
            .unwrap();
        }
        for command in [
            "infra server --data /var/lib/infraternal",
            "infra server --data=/var/lib/infraternal/agent",
            "infra server --data relative",
            "infra server --data ${DATA}",
            "infra agent run --data /srv/private",
        ] {
            assert!(
                resolved_service(
                    OsStr::new("conflict.service"),
                    &format!(
                        "LoadState=loaded\nExecStart={{ path=/opt/infra ; argv[]={command} ; }}"
                    ),
                )
                .is_err(),
                "{command}"
            );
        }
    }

    /// An inactive server can start as root after up and claim the same runtime.
    #[test]
    fn manager_refuses_stopped_root_server_with_shared_runtime() {
        let unit = OsStr::new("private.service");
        let server = "LoadState=loaded\nExecStartEx={ path=/opt/infra ; argv[]=infra server --data /srv/private ; flags= ; }\nExecStart={ path=/opt/infra ; argv[]=infra server --data /srv/private ; }\n";
        for shared in [
            "",
            "User=0\n",
            "User=root\nDynamicUser=yes\n",
            "PrivateTmp=yes\n",
            "TemporaryFileSystem=/run/infraternal\nPrivateNetwork=yes\n",
        ] {
            assert!(
                resolved_service(unit, &format!("{server}{shared}")).is_err(),
                "{shared:?}"
            );
        }
        for separate in [
            "User=65534\n",
            "DynamicUser=yes\n",
            "TemporaryFileSystem=/run\nPrivateNetwork=yes\n",
        ] {
            resolved_service(unit, &format!("{server}{separate}")).unwrap();
        }
        let elevated = server.replace("flags= ;", "flags=fully-privileged ;");
        assert!(resolved_service(unit, &format!("{elevated}User=65534\n")).is_err());
        let elevated = server.replace("flags= ;", "flags=no-setuid ;");
        assert!(resolved_service(unit, &format!("{elevated}DynamicUser=yes\n")).is_err());
        assert!(
            resolved_service(unit, &format!("{server}DynamicUser=yes\nId=root.service\n")).is_err()
        );
        let rebound =
            format!("{server}TemporaryFileSystem=/run\nPrivateNetwork=yes\nBindPaths=/run:/run\n");
        assert!(resolved_service(unit, &rebound).is_err());
    }

    /// A rootless agent must still avoid the system runtime if it supplies a path.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn explicit_runtime_checks_both_spellings_and_stops_at_the_option_boundary() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        std::os::unix::fs::symlink("/", fixture.0.join("root")).unwrap();
        fs::write(fixture.0.join("status"), b"Uid:\t1000\t1000\t1000\t1000\n").unwrap();
        for args in [
            b"infra\0agent\0--state\0/run/infraternal\0".as_slice(),
            b"infra\0agent\0--state=/run/infraternal\0".as_slice(),
        ] {
            assert!(
                running_conflict(&fixture.0, args)
                    .unwrap_err()
                    .to_string()
                    .contains("system runtime")
            );
        }
        running_conflict(&fixture.0, b"infra\0agent\0--\0--state=/run/infraternal\0").unwrap();
    }

    /// Manager identity catches renamed links without mistaking unrelated argument text for an executable.
    #[test]
    fn manager_resolves_executable_without_trusting_argv() {
        let unit = OsStr::new("custom.service");
        let image = std::env::current_exe().unwrap();
        assert!(
            resolved_service(
                unit,
                &format!(
                    "LoadState=loaded\nExecStart={{ path={} ; argv[]=harmless server ; }}\n",
                    image.display()
                )
            )
            .is_err()
        );
        resolved_service(
            unit,
            "LoadState=loaded\nExecStart={ path=/usr/bin/true ; argv[]=infra server ; }\n",
        )
        .unwrap();
        for value in [
            "",
            "LoadState=not-found\n",
            "LoadState=loaded\nExecStart=\n",
            "LoadState=loaded\nExecStart={ path=/opt/missing ; argv[]=server ; }\n",
        ] {
            resolved_service(unit, value).unwrap();
        }
    }
    /// Ordinary manager states and unrelated missing programs cannot block a fresh host.
    #[test]
    fn stock_service_states_and_search_names_are_accepted() {
        for value in [
            "LoadState=masked\n",
            "LoadState=not-found\n",
            "LoadState=loaded\nExecStart=\n",
            "LoadState=loaded\nExecStart={ path=true ; argv[]=true ; }\n",
            "LoadState=loaded\nExecStart={ path=unrelated-missing-command ; argv[]=unrelated-missing-command ; }\n",
        ] {
            assert!(
                resolved_service(OsStr::new("stock.service"), value).is_ok(),
                "stock command refused: {value}"
            );
        }
    }

    /// Remove only units created by this real-manager probe and refresh their manager state.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    struct UserUnits {
        /// Unique unit files under the current user's manager runtime directory.
        paths: Vec<std::path::PathBuf>,
    }
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    impl Drop for UserUnits {
        /// Cleanup also runs when a manager assertion fails.
        fn drop(&mut self) {
            for path in &self.paths {
                let _ = fs::remove_file(path);
            }
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", "daemon-reload"])
                .status();
        }
    }

    /// Real systemd output must accept stock states and search bare commands without false refusal.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    #[ignore = "requires a live systemd user manager; run explicitly as its ordinary user"]
    fn real_user_manager_accepts_stock_and_bare_commands() {
        let runtime =
            std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").expect("user runtime"));
        let units = runtime.join("systemd/user");
        fs::create_dir_all(&units).unwrap();
        let prefix = format!("j198-{}", uuid::Uuid::new_v4());
        let fixture = crate::restart_binary::fixture::Directory::new();
        let visible = fixture.0.join("etc/systemd/system");
        fs::create_dir_all(&visible).unwrap();
        let mut guard = UserUnits { paths: Vec::new() };
        for (suffix, contents) in [
            ("bare.service", "[Service]\nType=oneshot\nExecStart=true\n"),
            (
                "empty.service",
                "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStartPre=/usr/bin/true\n",
            ),
            ("template@.service", "[Service]\nExecStart=/usr/bin/true\n"),
        ] {
            let name = format!("{prefix}-{suffix}");
            let path = units.join(&name);
            fs::write(&path, contents).unwrap();
            guard.paths.push(path.clone());
            std::os::unix::fs::symlink(&path, visible.join(name)).unwrap();
        }
        let masked = units.join(format!("{prefix}-masked.service"));
        std::os::unix::fs::symlink("/dev/null", &masked).unwrap();
        guard.paths.push(masked.clone());
        std::os::unix::fs::symlink(&masked, visible.join(masked.file_name().unwrap())).unwrap();
        fs::write(
            visible.join(format!("{prefix}-not-found.service")),
            b"[Unit]\n",
        )
        .unwrap();
        assert!(
            Command::new("/usr/bin/systemctl")
                .args(["--user", "daemon-reload"])
                .status()
                .unwrap()
                .success()
        );
        let manager = fixture.0.join("systemctl");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nexport XDG_RUNTIME_DIR='{}'\nexport DBUS_SESSION_BUS_ADDRESS='unix:path={}/bus'\nexec /usr/bin/systemctl --user \"$@\"\n",
                runtime.display(),
                runtime.display()
            ),
            0o700,
        );
        let result = installed_services(
            &fixture.0,
            nix::unistd::geteuid().as_raw(),
            &manager,
            &super::super::journal::Snapshot::default(),
        );
        println!("real user manager stock commands: {result:?}");
        assert!(
            result.is_ok(),
            "normal user manager commands refused: {result:?}"
        );
    }

    /// Resolve bare commands with the manager's configured or default search path.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn manager_search_path_resolves_bare_commands() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let directory = fixture.0.join("private binaries");
        fs::create_dir(&directory).unwrap();
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), directory.join("python3"))
            .unwrap();
        let bare = "LoadState=loaded\nExecStart={ path=python3 ; argv[]=python3 server ; }\n";
        assert!(
            super::resolved_service(
                OsStr::new("custom.service"),
                bare,
                directory.to_str().unwrap(),
                &mut KnownImages::new().unwrap(),
                None,
            )
            .is_err(),
            "manager's default search path missed the inode alias"
        );
        assert!(
            super::resolved_service(
                OsStr::new("custom.service"),
                bare,
                "/usr/bin:/bin",
                &mut KnownImages::new().unwrap(),
                None,
            )
            .is_ok(),
            "an unrelated search path invented an installed executable"
        );
        let explicit = format!(
            "LoadState=loaded\nExecSearchPath={}\nExecStart={{ path=python3 ; argv[]=python3 server ; }}\n",
            directory.display()
        );
        assert!(resolved_service(OsStr::new("custom.service"), &explicit).is_err());
    }

    /// Common literal exec wrappers must expose named binaries and running-inode
    /// aliases, as well as copied images when passwd home is on another disk.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn scheduling_and_privilege_wrappers_expose_installs() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let running = std::env::current_exe().unwrap();
        // Keep an explicit running-inode alias beside the build image: the home
        // fixture below becomes a different inode when EXDEV requires a copy.
        let inode_alias = running.with_file_name(format!("control-{}", uuid::Uuid::new_v4()));
        fs::hard_link(&running, &inode_alias).unwrap();
        let running_metadata = fs::metadata(&running).unwrap();
        let alias_metadata = fs::metadata(&inode_alias).unwrap();
        assert_eq!(
            (alias_metadata.dev(), alias_metadata.ino()),
            (running_metadata.dev(), running_metadata.ino())
        );
        let mut images = KnownImages::new().unwrap();
        assert!(
            images
                .matches(&inode_alias, &mut fs::File::open(&inode_alias).unwrap())
                .unwrap()
        );
        assert!(
            images.0.iter().all(|image| image.digest.is_none()),
            "the running-inode alias must be recognized without hashing"
        );
        let alias = fixture.0.join("control");
        crate::test_executable::link_or_copy(&running, &alias);
        for (wrapper, options) in [
            ("nice", "-n5"),
            ("setpriv", "--reuid=0"),
            ("ionice", "-c3"),
            ("chrt", "-f 1"),
            ("taskset", "-c 0"),
            ("stdbuf", "-oL"),
        ] {
            for image in [
                "/opt/infra",
                inode_alias.to_str().unwrap(),
                alias.to_str().unwrap(),
            ] {
                let value = format!(
                    "LoadState=loaded\nExecStart={{ path=/usr/bin/{wrapper} ; argv[]=/usr/bin/{wrapper} {options} {image} server ; }}\n"
                );
                assert!(
                    resolved_service(OsStr::new("custom.service"), &value).is_err(),
                    "wrapper {wrapper} hid {image}"
                );
            }
            let benign = format!(
                "LoadState=loaded\nExecStart={{ path=/usr/bin/{wrapper} ; argv[]=/usr/bin/{wrapper} {options} /usr/bin/true ; }}\n"
            );
            resolved_service(OsStr::new("custom.service"), &benign).unwrap();
        }
        fs::remove_file(inode_alias).unwrap();
    }

    /// Unrelated infrastructure text cannot make an unresolved command look like our program.
    #[test]
    fn unresolved_references_require_whole_program_components() {
        for value in [
            "LoadState=loaded\nExecStart={ path=/opt/infrastructure-tools/missing ; argv[]=missing --x ; }\n",
            "LoadState=loaded\nExecStart={ path=/opt/missing ; argv[]=missing --label=infrastructure ; }\n",
            "LoadState=error\nId=an-infrasonic-monitor.service\n",
            "LoadState=loaded\nExecStart={ path=/opt/my-infra-helper/missing ; argv[]=missing ; }\n",
            "LoadState=loaded\nExecStart={ path=/opt/-infra/missing ; argv[]=missing ; }\n",
        ] {
            assert!(
                resolved_service(OsStr::new("stock.service"), value).is_ok(),
                "unrelated text refused: {value}"
            );
        }
        for value in [
            "LoadState=loaded\nExecStart={ path=/srv/infra/missing ; argv[]=missing ; }\n",
            "LoadState=loaded\nExecStart={ path=/srv/infraternal/missing ; argv[]=missing ; }\n",
            "LoadState=error\nExecStart=infra server\n",
            "LoadState=error\nExecStart=-infra server\n",
            "LoadState=error\nExecStart=/opt/infraternal server\n",
        ] {
            assert!(
                resolved_service(OsStr::new("custom.service"), value).is_err(),
                "literal reference missed: {value}"
            );
        }
    }

    /// A helper whose basename starts with infraternal is not the installed CLI or daemon.
    #[test]
    fn fuzz_service_name_is_not_mistaken_for_an_infraternal_binary() {
        let output = "LoadState=loaded\nExecStart={ path=/usr/local/libexec/infraternal-fuzz-service ; argv[]=/usr/local/libexec/infraternal-fuzz-service ; }\n";
        assert!(
            resolved_service(OsStr::new("infraternal-fuzz.service"), output).is_ok(),
            "the fuzz service is unrelated to the installed CLI and daemon"
        );
    }

    /// Match only executable names distributed by an installation, including deleted memfd images.
    #[test]
    fn image_name_matches_only_installed_executable_names() {
        for name in [
            "infra",
            "/usr/local/bin/infraternal",
            "/var/lib/infraternal/bin/infraternal-session",
            "/memfd:infraternal (deleted)",
        ] {
            assert!(
                image_name(Path::new(name)),
                "installed image missed: {name}"
            );
        }
        for name in [
            "/usr/local/libexec/infraternal-fuzz-service",
            "/usr/local/bin/infraternal-session-helper",
            "/memfd:infraternal-fuzz-service (deleted)",
        ] {
            assert!(
                !image_name(Path::new(name)),
                "foreign image matched: {name}"
            );
        }
    }

    /// Stopped wrappers and secondary startup commands cannot conceal our executable.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn indirect_service_commands_are_refused() {
        for value in [
            "LoadState=loaded\nExecStart={ path=/usr/bin/env ; argv[]=/usr/bin/env infra server ; }\n",
            "LoadState=loaded\nExecStart={ path=/bin/sh ; argv[]=/bin/sh -c exec /opt/infra server ; }\n",
            "LoadState=loaded\nExecStart={ path=/usr/bin/true ; argv[]=true ; }\nExecStartPre={ path=/opt/infra ; argv[]=infra server ; }\n",
            "LoadState=loaded\nExecStart={ path=/usr/bin/true ; argv[]=true ; }\nExecStartPost={ path=/opt/infraternal ; argv[]=infraternal server ; }\n",
        ] {
            assert!(
                resolved_service(OsStr::new("custom.service"), value).is_err(),
                "hidden install accepted: {value}"
            );
        }
        let fixture = crate::restart_binary::fixture::Directory::new();
        let named = fixture.0.join("infraternal-old");
        fs::copy(std::env::current_exe().unwrap(), &named).unwrap();
        let alias = fixture.0.join("ctl");
        std::os::unix::fs::symlink(&named, &alias).unwrap();
        assert!(
            resolved_service(
                OsStr::new("custom.service"),
                &format!(
                    "LoadState=loaded\nExecStart={{ path={} ; argv[]=ctl server ; }}\n",
                    alias.display()
                )
            )
            .is_err()
        );
    }

    /// Real manager serialization must expose direct, wrapped and secondary infraternal commands.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    #[ignore = "requires a live systemd user manager; run explicitly as its ordinary user"]
    fn real_user_manager_refuses_stopped_installs() {
        let runtime =
            std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").expect("user runtime"));
        let units = runtime.join("systemd/user");
        fs::create_dir_all(&units).unwrap();
        let name = format!("j198-{}.service", uuid::Uuid::new_v4());
        let path = units.join(&name);
        let _guard = UserUnits {
            paths: vec![path.clone()],
        };
        let fixture = crate::restart_binary::fixture::Directory::new();
        let visible = fixture.0.join("etc/systemd/system");
        fs::create_dir_all(&visible).unwrap();
        std::os::unix::fs::symlink(&path, visible.join(&name)).unwrap();
        let manager = fixture.0.join("systemctl");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nexport XDG_RUNTIME_DIR='{}'\nexport DBUS_SESSION_BUS_ADDRESS='unix:path={}/bus'\nexec /usr/bin/systemctl --user \"$@\"\n",
                runtime.display(),
                runtime.display()
            ),
            0o700,
        );
        for (index, (body, refuse)) in [
            ("ExecStart=/usr/bin/true", false),
            (
                "ExecStart=@/opt/infraternal harmless server --data /srv/private",
                false,
            ),
            ("ExecStart=/opt/infra \\x73erver --data /srv/private", false),
            (
                "Environment=MODE=server\nExecStart=/opt/infra ${MODE} --data /srv/private",
                true,
            ),
            ("ExecStart=infra server", true),
            ("ExecStart=-infra server", true),
            (
                "ExecStart=/opt/infra \\\n server --data /srv/private",
                false,
            ),
            ("ExecStart=/usr/bin/env infra server", true),
            ("ExecStart=/bin/sh -c \"exec /opt/infra server\"", true),
            (
                "ExecStartPre=/opt/infra server\nExecStart=/usr/bin/true",
                true,
            ),
            (
                "ExecStart=/usr/bin/true\nExecStartPost=/opt/infraternal server",
                true,
            ),
            ("ExecStart=/usr/bin/true", false),
        ]
        .into_iter()
        .enumerate()
        {
            // The real user manager implies this UID. Make it explicit because the
            // production classifier sees system manager units with a root default.
            let uid = nix::unistd::geteuid().as_raw();
            fs::write(
                &path,
                format!("[Service]\nType=oneshot\nUser={uid}\n{body}\n"),
            )
            .unwrap();
            assert!(
                Command::new("/usr/bin/systemctl")
                    .args(["--user", "daemon-reload"])
                    .status()
                    .unwrap()
                    .success()
            );
            let result = installed_services(
                &fixture.0,
                nix::unistd::geteuid().as_raw(),
                &manager,
                &super::super::journal::Snapshot::default(),
            );
            println!(
                "real user manager form {index}: refused={}",
                result.is_err()
            );
            assert_eq!(result.is_err(), refuse, "manager form {index}: {result:?}");
        }
    }
    /// Classify one owned stopped unit through the real system manager on a shared root host.
    /// The external proof creates and removes the uniquely prefixed unit; unrelated
    /// infraternal login workers may legitimately make a whole-host scan refuse.
    #[test]
    #[ignore = "requires real root and a stopped J198_REVIEW_UNIT planted in the system manager"]
    fn real_system_manager_classifies_review_unit() {
        assert!(nix::unistd::geteuid().is_root());
        let unit = std::env::var("J198_REVIEW_UNIT").unwrap();
        assert!(unit.starts_with("j198-p3-") && unit.ends_with(".service") && !unit.contains('/'));
        let output = show(Path::new("/usr/bin/systemctl"), &[OsStr::new(&unit)]).unwrap();
        let result = super::resolved_service(
            OsStr::new(&unit),
            &output,
            &default_search_path(),
            &mut KnownImages::new().unwrap(),
            None,
        );
        println!("real system manager {unit}: {result:?}");
        assert_eq!(
            result.is_err(),
            std::env::var_os("J198_REVIEW_REFUSE").is_some()
        );
    }

    /// Scan three planted services through a stand-in manager whose `show` answers
    /// come from `script`, and return the result with the number of units each
    /// query named.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    fn scan_with_manager(script: &str) -> (io::Result<()>, Vec<usize>) {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let units = fixture.0.join("etc/systemd/system");
        fs::create_dir_all(&units).unwrap();
        for name in ["a.service", "custom.service", "z.service"] {
            fs::write(units.join(name), b"[Unit]\n").unwrap();
        }
        let calls = fixture.0.join("calls");
        let manager = fixture.0.join("systemctl");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done; shift\necho $# >> '{}'\n{script}\n",
                calls.display()
            ),
            0o700,
        );
        let result = installed_services(
            &fixture.0,
            nix::unistd::geteuid().as_raw(),
            &manager,
            &super::super::journal::Snapshot::default(),
        );
        let asked = fs::read_to_string(calls)
            .unwrap()
            .lines()
            .map(|line| line.parse().unwrap())
            .collect();
        (result, asked)
    }

    /// One answer per unit, with the planted install in `custom.service` only.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    const ANSWERS: &str = "first=1\nfor unit; do [ $first = 1 ] || echo; first=0; echo LoadState=loaded\nif [ \"$unit\" = custom.service ]; then echo 'ExecStart={ path=/opt/infraternal ; argv[]=infraternal server ; }'; else echo 'ExecStart={ path=/usr/bin/true ; argv[]=true ; }'; fi\ndone";

    /// Every unit is asked about in one query, and an answer is still attributed
    /// to its own unit.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn one_query_covers_every_unit_and_names_the_installed_one() {
        let (result, asked) = scan_with_manager(ANSWERS);
        assert!(result.unwrap_err().to_string().contains("custom.service"));
        assert_eq!(asked, [3]);
        let (result, asked) =
            scan_with_manager(&ANSWERS.replace("/opt/infraternal", "/usr/bin/true"));
        result.unwrap();
        assert_eq!(asked, [3]);
    }

    /// A refused combined query, or answers that cannot be matched to units, fall
    /// back to one query per unit with the same verdict.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn unusable_combined_answers_are_asked_again_unit_by_unit() {
        for broken in [
            // The manager refuses the combined query.
            "[ $# = 1 ] || exit 1\n",
            // It answers with one block too many.
            "[ $# = 1 ] || printf 'LoadState=loaded\\n\\n'\n",
            // It answers with nothing at all.
            "[ $# = 1 ] || exit 0\n",
        ] {
            let (result, asked) = scan_with_manager(&format!("{broken}{ANSWERS}"));
            assert!(
                result.unwrap_err().to_string().contains("custom.service"),
                "{broken}"
            );
            // The scan stops at the refused unit, the second in name order.
            assert_eq!(asked, [3, 1, 1], "{broken}");
        }
    }

    /// A byte-identical copy retains CLI identity even when its inode and name change.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn renamed_copy_of_known_build_is_detected() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let copy = fixture.0.join("control");
        fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
        let namespace = fixture.0.join("proc/123");
        fs::create_dir_all(&namespace).unwrap();
        std::os::unix::fs::symlink(&copy, namespace.join("exe")).unwrap();
        fs::write(namespace.join("cmdline"), b"harmless\0agent\0run\0").unwrap();
        fs::write(namespace.join("status"), b"Uid:\t0\t0\t0\t0\n").unwrap();
        assert!(
            processes(
                &fixture.0.join("proc"),
                &super::super::journal::Snapshot::default()
            )
            .is_err(),
            "renamed copy of running build was missed"
        );
        assert!(
            resolved_service(
                OsStr::new("custom.service"),
                &format!(
                    "LoadState=loaded\nExecStart={{ path={} ; argv[]=control server ; }}\n",
                    copy.display()
                )
            )
            .is_err(),
            "renamed installed copy was missed"
        );
    }

    /// A scratch `bin/infraternal` that only this test account can change: it stands in for
    /// root's release image, with the test account as the one trusted owner.
    struct D436Binary(PathBuf);

    impl D436Binary {
        /// Make the binary under a fresh folder named after `tag`.
        fn new(tag: &str) -> (Self, PathBuf) {
            use std::os::unix::fs::PermissionsExt;
            let root = std::env::temp_dir().join(format!(
                "infraternal-d436-units-{}-{tag}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let bin = root.join("bin");
            fs::create_dir_all(&bin).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            let program = bin.join("infraternal");
            fs::write(&program, "#!/bin/sh\n").unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
            (Self(root), program)
        }
    }

    impl Drop for D436Binary {
        /// Remove the scratch folder.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The test account, the trusted owner in place of root.
    fn d436_me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    /// The manager's answer for a unit that runs `program` with `argv` (the words after the
    /// program) under `settings`, in `systemctl show` form.
    fn d436_show(settings: &str, program: &Path, argv: &str, flags: &str) -> String {
        format!(
            "LoadState=loaded\n{settings}ExecStartEx={{ path={p} ; argv[]={p} {argv} ; \
             flags={flags} ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; \
             status=0/0 }}\n",
            p = program.display()
        )
    }

    /// Judge `output` for `unit` the way [`inspect_service_commands`] hands a command over.
    fn d436_check(unit: &str, output: &str, owner: u32) -> io::Result<()> {
        let unit = OsStr::new(unit);
        let helper = d436_helper(unit).expect("a helper unit");
        let record = output.split("{ path=").nth(1).expect("one command");
        let (program, arguments) = record.split_once(" ; ").expect("program and arguments");
        check_d436_helper(unit, helper, output, program, arguments, true, owner)
    }

    /// The release helper, the TLS copy and the app file server
    /// are accepted when they run exactly what `server init` writes, from a trusted binary,
    /// as their account (D436, #892).
    #[test]
    fn d436_units_helpers_run_exactly_their_commands() {
        let (_binary, program) = D436Binary::new("accepted");
        let tls = "__server-tls-sync --cert /etc/acme/live/a/fullchain.pem --key \
                   /etc/acme/live/a/privkey.pem --user infraternal-server --group \
                   infraternal-server";
        // The test host has no infraternal-web account; a dynamic user stands in for it, as
        // the unprivileged check treats an unknown dynamic name as not root.
        let web = "User=infraternal-web\nDynamicUser=yes\n";
        for (unit, settings, argv) in [
            (
                "infraternal-release-install.service",
                "",
                "__release-install",
            ),
            ("infraternal-server-tls.service", "User=root\n", tls),
            ("infraternal-web.service", web, "__web-files"),
            (
                "infraternal-web.service",
                web,
                "__web-files --web-root /opt/infraternal/web",
            ),
        ] {
            let output = d436_show(settings, &program, argv, "");
            d436_check(unit, &output, d436_me()).unwrap_or_else(|error| {
                panic!("{unit} with {argv:?} was refused: {error}");
            });
        }
    }

    /// Anything other than the exact command, account, prefix and binary is refused as
    /// another installation.
    #[test]
    fn d436_units_refuse_every_other_shape() {
        use std::os::unix::fs::PermissionsExt;
        let (_binary, program) = D436Binary::new("refused");
        let web = "User=infraternal-web\nDynamicUser=yes\n";
        let ambient = format!("{web}AmbientCapabilities=cap_net_bind_service\n");
        for (unit, settings, argv, flags) in [
            // Another command in a helper's name.
            (
                "infraternal-release-install.service",
                "",
                "server --data /srv/x",
                "",
            ),
            (
                "infraternal-release-install.service",
                "",
                "__release-install --now",
                "",
            ),
            // A root helper under another account, or a dynamic one.
            (
                "infraternal-release-install.service",
                "User=nobody\n",
                "__release-install",
                "",
            ),
            (
                "infraternal-release-install.service",
                "DynamicUser=yes\n",
                "__release-install",
                "",
            ),
            // The app file server as root, or with a relative folder.
            ("infraternal-web.service", "", "__web-files", ""),
            ("infraternal-web.service", "User=root\n", "__web-files", ""),
            (
                "infraternal-web.service",
                web,
                "__web-files --web-root web",
                "",
            ),
            // The TLS copy handing its files to another account.
            (
                "infraternal-server-tls.service",
                "",
                "__server-tls-sync --cert /a.pem --key /b.pem --user nobody --group nobody",
                "",
            ),
            // A prefix that changes credentials.
            (
                "infraternal-release-install.service",
                "",
                "__release-install",
                "privileged",
            ),
            // Ambient capabilities or a managed infraternal folder.
            (
                "infraternal-web.service",
                ambient.as_str(),
                "__web-files",
                "",
            ),
            (
                "infraternal-release-install.service",
                "StateDirectory=infraternal\n",
                "__release-install",
                "",
            ),
        ] {
            let output = d436_show(settings, &program, argv, flags);
            assert!(
                d436_check(unit, &output, d436_me()).is_err(),
                "{unit} with {settings:?} {argv:?} {flags:?} was accepted"
            );
        }
        // The exact command from a binary another account could replace.
        let output = d436_show("", &program, "__release-install", "");
        if d436_me() != 0 {
            assert!(d436_check("infraternal-release-install.service", &output, 0).is_err());
        }
        fs::set_permissions(&program, fs::Permissions::from_mode(0o757)).unwrap();
        assert!(
            d436_check("infraternal-release-install.service", &output, d436_me()).is_err(),
            "a world-writable binary was accepted"
        );
        // Units outside the list are never helpers.
        assert!(d436_helper(OsStr::new("infraternal-web-other.service")).is_none());
        assert!(d436_helper(OsStr::new("infraternal-server.service")).is_none());
    }

    /// The hardened server unit itself is a separate server: its data is the shared base's
    /// `server` child and it runs unprivileged with no ambient capabilities, so `infraternal
    /// up` accepts it beside the agent (D436). `User=65534` stands in for `infraternal-server`,
    /// which the test host does not have.
    #[test]
    fn d436_units_server_unit_is_a_separate_server() {
        let output = "LoadState=loaded\nUser=65534\nAmbientCapabilities=\n\
                      RuntimeDirectory=infraternal-server\nStateDirectory=\n\
                      ExecStartEx={ path=/var/lib/infraternal/releases/current/infraternal ; \
                      argv[]=/var/lib/infraternal/releases/current/infraternal server --listen \
                      0.0.0.0:443 --data /var/lib/infraternal/server --public-origin \
                      https://a.example --web-root /run/infraternal-web/http.sock ; flags= ; \
                      start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n";
        resolved_service(OsStr::new("infraternal-server.service"), output).unwrap();
        // The same unit as root is still refused: only the unprivileged server is separate.
        let root = output.replace("User=65534", "User=root");
        assert!(resolved_service(OsStr::new("infraternal-server.service"), &root).is_err());
    }

    /// Every helper unit `server init` renders passes this allowlist, word for word, so the
    /// two lists cannot drift apart (D436, #892).
    #[cfg(all(feature = "plugin-server", target_os = "linux"))]
    #[test]
    fn d436_units_rendered_helpers_pass_the_allowlist() {
        use crate::install::units;
        let (_binary, program) = D436Binary::new("rendered");
        let plan = units::Plan {
            program: program.clone(),
            server_words: vec!["server".into()],
            listen: "0.0.0.0:443".parse().unwrap(),
            remote_listen: Some("0.0.0.0:7443".parse().unwrap()),
            relay_port: Some(443),
            web: Some(units::Web::Fixed(PathBuf::from("/opt/infraternal/web"))),
            helper: true,
            tls: Some((
                PathBuf::from("/etc/acme/live/a/fullchain.pem"),
                PathBuf::from("/etc/acme/live/a/privkey.pem"),
            )),
            reload: true,
        };
        let rendered = units::render(&plan).unwrap();
        let mut checked = 0;
        for unit in &rendered {
            if d436_helper(OsStr::new(unit.name)).is_none() {
                continue;
            }
            let exec = unit
                .text
                .lines()
                .find_map(|line| line.strip_prefix("ExecStart="))
                .expect("an ExecStart line");
            let words = infraternal_status::exec_words(exec).expect("readable words");
            let settings = if unit.name == units::WEB_SERVICE {
                "User=infraternal-web\nDynamicUser=yes\n"
            } else {
                ""
            };
            let argv = words[1..].join(" ");
            let output = d436_show(settings, Path::new(&words[0]), &argv, "");
            d436_check(unit.name, &output, d436_me())
                .unwrap_or_else(|error| panic!("{} was refused: {error}", unit.name));
            checked += 1;
        }
        assert_eq!(
            checked,
            D436_HELPERS.len(),
            "every helper unit was rendered and checked"
        );
    }
}
