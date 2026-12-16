//! Finds installed launchd jobs and checks the dynamically assigned mesh tunnel.

use crate::{Activity, Kind, Scope, Unit, option};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Read the two installer jobs independently. Older labels remain readable until `up` migrates them.
pub(super) fn units(
    system: &Path,
    user: Option<&Path>,
    arguments: impl Fn(&Path) -> Option<Vec<String>>,
) -> Vec<Unit> {
    [
        (
            Scope::System,
            Some(system),
            ["kayg.infraternal.mesh", "org.infraternal.mesh"],
        ),
        (
            Scope::User,
            user,
            ["kayg.infraternal.agent", "org.infraternal.agent"],
        ),
    ]
    .into_iter()
    .filter_map(|(scope, directory, labels)| {
        let directory = directory?;
        labels.into_iter().find_map(|label| {
            let plist = directory.join(format!("{label}.plist"));
            if !fs::symlink_metadata(&plist).ok()?.is_file() {
                return None;
            }
            // `up --system` writes its plist for root alone (0600) into the
            // root-owned LaunchDaemons folder. Without sudo its arguments cannot
            // be read, but the job is still ours and still running; saying
            // "isn't set up" right after a join was wrong (#799).
            if scope == Scope::System
                && fs::File::open(&plist)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
            {
                return Some(Unit {
                    scope,
                    name: label.to_owned(),
                    kind: Kind::Agent,
                    data: None,
                    state: None,
                    launchd: Some(plist),
                    masked: false,
                    query_error: None,
                    details_need_root: true,
                    missing_program: None,
                });
            }
            let words = arguments(&plist)?;
            if !Path::new(words.first()?).is_absolute() || words.get(1)?.as_str() != "agent" {
                return None;
            }
            Some(Unit {
                scope,
                name: label.to_owned(),
                kind: Kind::Agent,
                data: option(&words, "--data").filter(|path| path.is_absolute()),
                state: option(&words, "--state").filter(|path| path.is_absolute()),
                launchd: Some(plist),
                masked: false,
                query_error: None,
                details_need_root: false,
                missing_program: None,
            })
        })
    })
    .collect()
}

/// Locate the same plists that `up` writes and ask the system parser for their argument arrays.
#[cfg(target_os = "macos")]
pub(super) fn local_units(roots: &crate::Roots) -> Vec<Unit> {
    let Some(system) = roots.system_units.first() else {
        return Vec::new();
    };
    units(system, roots.user_units.as_deref(), |plist| {
        let mut command = std::process::Command::new("/usr/bin/plutil");
        command
            .args(["-extract", "ProgramArguments", "json", "-o", "-", "--"])
            .arg(plist)
            .env_clear();
        let output = crate::manager_output(&mut command).ok()?;
        if !output.status.success() {
            return None;
        }
        serde_json::from_slice(&output.stdout).ok()
    })
}

/// The command that starts a stopped launchd job again, for the `status` next step (#802).
///
/// A `KeepAlive` job that is loaded restarts by itself, so a job that stays down has almost
/// always been unloaded (`launchctl bootout`, a failed load, a reboot with the job removed).
/// Loading its property list again starts it. Root mode's job lives in the system domain,
/// which needs `sudo`. `launchctl print` only describes the job, which does not help a person
/// who wants it running again; the log file named in the plist says why it stopped.
pub(super) fn start_step(unit: &Unit, plist: &Path) -> String {
    let domain = match unit.scope {
        Scope::System => "sudo launchctl bootstrap system".to_owned(),
        Scope::User => format!("launchctl bootstrap gui/{}", nix::unistd::Uid::effective()),
    };
    format!("{domain} {}", shell_word(plist))
}

/// Quote a path for a copy-pasted shell command when it holds anything but safe characters.
pub(super) fn shell_word(path: &Path) -> String {
    let text = path.to_string_lossy();
    if text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        text.into_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// launchd uses a GUI bootstrap domain for a per-user install and the system domain for root mode.
#[cfg(target_os = "macos")]
fn target(unit: &Unit) -> String {
    match unit.scope {
        Scope::System => format!("system/{}", unit.name),
        Scope::User => format!("gui/{}/{}", nix::unistd::Uid::effective(), unit.name),
    }
}

/// A launchd observation for an installed service. It contains no service arguments.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LaunchdStatus {
    /// launchd has the job loaded.
    pub loaded: bool,
    /// launchd reports a running process.
    pub running: bool,
    /// The process identifier when launchd reports one for the running job.
    pub pid: Option<u32>,
}

impl LaunchdStatus {
    /// Map launchd's service observation to the local overview's activity.
    pub(super) fn activity(self) -> Activity {
        if self.running {
            Activity::Active
        } else {
            Activity::Inactive
        }
    }
}

/// Read the installed user-mode service for `mesh status`. A missing user plist
/// leaves system-service status to the caller. An installed but unavailable job
/// stays a user-mode result, even when launchd cannot answer.
///
/// # Errors
/// Returns a short reason when launchd cannot report the installed user job.
#[cfg(target_os = "macos")]
pub fn macos_user_service(roots: &crate::Roots) -> Result<Option<LaunchdStatus>, &'static str> {
    macos_user_job(roots).map(|job| job.status).transpose()
}

/// The installed user-mode `LaunchAgent` exactly as the probe found it on disk (#802).
///
/// Commands that print a `launchctl` step take the label and property list from here rather
/// than rebuilding them from `$HOME` or a fixed label, so the printed command always names
/// the job that detection saw, under the account's registered home, quoted for the shell.
#[derive(Clone, Debug)]
pub struct MacosUserJob {
    /// The launchd label of the job that was found, e.g. `kayg.infraternal.agent`.
    pub label: String,
    /// The job's property list, under the account's registered home.
    pub plist: PathBuf,
    /// What launchd reports about the job, or a short reason it could not answer.
    pub status: Result<LaunchdStatus, &'static str>,
}

impl MacosUserJob {
    /// Build the description from a probed user unit and launchd's answer for it.
    ///
    /// Returns `None` for a unit without a property list (a systemd unit), which is never
    /// a `LaunchAgent`.
    pub(super) fn from_unit(
        unit: &Unit,
        status: Result<LaunchdStatus, &'static str>,
    ) -> Option<Self> {
        Some(Self {
            label: unit.name.clone(),
            plist: unit.launchd.clone()?,
            status,
        })
    }

    /// The copy-pasteable command that loads (and so starts) this job again.
    #[must_use]
    pub fn start_step(&self) -> String {
        format!(
            "launchctl bootstrap gui/{} {}",
            nix::unistd::Uid::effective(),
            shell_word(&self.plist)
        )
    }

    /// The copy-pasteable command that unloads (and so stops) this job.
    #[must_use]
    pub fn stop_step(&self) -> String {
        format!(
            "launchctl bootout gui/{}/{}",
            nix::unistd::Uid::effective(),
            shell_word(Path::new(&self.label))
        )
    }
}

/// Find the installed user-mode `LaunchAgent` and ask launchd about it (#802).
///
/// Returns `None` when no user-mode job is installed for this account.
#[cfg(target_os = "macos")]
#[must_use]
pub fn macos_user_job(roots: &crate::Roots) -> Option<MacosUserJob> {
    local_units(roots)
        .iter()
        .find(|unit| unit.scope == Scope::User)
        .and_then(|unit| MacosUserJob::from_unit(unit, service_status(unit)))
}

/// Query the actual installed launchd job for the machine overview.
#[cfg(target_os = "macos")]
pub(super) fn activity(unit: &Unit) -> Result<Activity, &'static str> {
    service_status(unit).map(LaunchdStatus::activity)
}

/// Query one launchd job without letting a slow manager stall either status command.
#[cfg(target_os = "macos")]
fn service_status(unit: &Unit) -> Result<LaunchdStatus, &'static str> {
    let mut command = std::process::Command::new("/bin/launchctl");
    command
        .arg("print")
        .arg(target(unit))
        .env_clear()
        .env("LC_ALL", "C");
    let output = crate::manager_output(&mut command)?;
    observed(output.status.success(), &output.stdout, &output.stderr)
}

/// Classify launchd's reply. An unreachable GUI domain does not prove a service is stopped.
pub(super) fn observed(
    success: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<LaunchdStatus, &'static str> {
    if success {
        let listing = String::from_utf8_lossy(stdout);
        let property = |name| {
            listing
                .lines()
                .map(str::trim)
                .find_map(|line| line.strip_prefix(name))
        };
        let running = match property("state = ") {
            Some("running") => true,
            Some("not running" | "waiting" | "exited" | "spawn scheduled") => false,
            _ => return Err("service manager did not provide a readable runtime state"),
        };
        let pid = running.then(|| property("pid = ")?.parse().ok()).flatten();
        Ok(LaunchdStatus {
            loaded: true,
            running,
            pid,
        })
    } else {
        let stderr = String::from_utf8_lossy(stderr).to_ascii_lowercase();
        if stderr.contains("could not find service") || stderr.contains("service not found") {
            Ok(LaunchdStatus::default())
        } else {
            Err("service manager query was refused")
        }
    }
}

/// The mesh identity sufficient to distinguish this node's utun from other tunnels.
#[derive(serde::Deserialize)]
struct Snapshot {
    /// The saved utun name, which the kernel can reuse after the service stops.
    interface: Option<String>,
    /// Accepted server configuration with the addresses assigned to this node.
    config: Option<Config>,
}

/// The local address pair from the accepted mesh configuration.
#[derive(serde::Deserialize)]
struct Config {
    /// Addresses installed on the node's tunnel.
    addresses: Addresses,
}

/// The node's addresses inside the mesh.
#[derive(serde::Deserialize)]
struct Addresses {
    /// Assigned IPv4 address.
    ipv4: std::net::Ipv4Addr,
    /// Assigned IPv6 address.
    ipv6: std::net::Ipv6Addr,
}

/// Check the snapshot's exact interface and mesh addresses without checking other VPNs.
pub(super) fn snapshot_link(
    bytes: &[u8],
    has_address: impl Fn(&str, std::net::IpAddr) -> bool,
) -> bool {
    let Ok(Snapshot {
        interface: Some(interface),
        config: Some(Config { addresses }),
    }) = serde_json::from_slice(bytes)
    else {
        return false;
    };
    interface
        .strip_prefix("utun")
        .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
        && (has_address(&interface, addresses.ipv4.into())
            || has_address(&interface, addresses.ipv6.into()))
}

/// Match an address on the live utun using the kernel's local interface list.
#[cfg(all(target_os = "macos", not(test)))]
pub(super) fn link_is_up(_net_class: &Path, bytes: &[u8]) -> bool {
    use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};
    snapshot_link(bytes, |name, wanted| {
        getifaddrs().is_ok_and(|mut interfaces| {
            interfaces.any(|interface| {
                if interface.interface_name != name
                    || !interface.flags.contains(InterfaceFlags::IFF_UP)
                {
                    return false;
                }
                interface.address.is_some_and(|address| match wanted {
                    std::net::IpAddr::V4(ip) => address
                        .as_sockaddr_in()
                        .is_some_and(|value| value.ip() == ip),
                    std::net::IpAddr::V6(ip) => address
                        .as_sockaddr_in6()
                        .is_some_and(|value| value.ip() == ip),
                })
            })
        })
    })
}

/// Match the fixture's local interface and address marker without creating a tunnel.
#[cfg(test)]
pub(super) fn link_is_up(net_class: &Path, bytes: &[u8]) -> bool {
    snapshot_link(bytes, |name, address| {
        net_class.join(name).join(address.to_string()).is_file()
    })
}

/// Report current local mesh setup and keep saved peer intent distinct from a live tunnel.
pub(super) fn mesh(unit: &Unit, activity: Activity, net_class: &Path) -> crate::Component {
    use std::{
        io::{self, Read},
        os::unix::fs::OpenOptionsExt,
    };
    const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;

    if matches!(
        activity,
        Activity::Inactive | Activity::Failed | Activity::Restarting { .. }
    ) {
        return crate::row("mesh", "Stopped", "infraternal agent is stopped");
    }
    let Some(state) = &unit.state else {
        let detail = if unit.details_need_root {
            "mesh details unavailable to this account"
        } else {
            "mesh state directory unavailable"
        };
        return crate::row("mesh", "Unknown", detail);
    };
    let snapshot = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW)
        .open(state.join("mesh-public.json"))
        .and_then(|file| {
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.len() > MAX_SNAPSHOT_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut bytes = Vec::new();
            file.take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(bytes)
        });
    match snapshot {
        Ok(bytes) if crate::waiting_for_server_configuration(&bytes) => {
            crate::with_publish_assignment(crate::mesh_waiting(), state)
        }
        Ok(bytes) if link_is_up(net_class, &bytes) => {
            let detail = crate::peer_count(&bytes).map_or_else(
                || "peers unknown".to_owned(),
                |count| format!("peers: {count}"),
            );
            crate::with_publish_assignment(crate::row("mesh", "Running", detail), state)
        }
        Ok(_) => crate::with_publish_assignment(
            crate::row("mesh", "Stopped", "interface is down"),
            state,
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            crate::row("mesh", "Not set up", "")
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => crate::row(
            "mesh",
            "Unknown",
            "mesh details unavailable to this account",
        ),
        Err(_) => crate::row("mesh", "Unknown", "could not read mesh state"),
    }
}
