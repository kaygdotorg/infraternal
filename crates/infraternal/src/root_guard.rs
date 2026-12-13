//! The root-server guard (D436, #901 §5.4): a server running as root must never start on the
//! system install's data folder beside the machine-wide infraternal agent.
//!
//! A system server runs as its own `infraternal-server` account (D436), and `server init
//! --system` installs it only that way. A server started by hand as root on
//! `/var/lib/infraternal` would share the device with the infraternal agent that runs as root
//! there, so `infraternal server` asks [`startup_refusal`] before anything else starts, and
//! exits with `install::ROOT_GUARD_EXIT` when it says no.
//!
//! Only root on the system data folder is ever judged. Any account but root, or any other data
//! folder, always passes.

use crate::install::units;
use std::path::Path;

/// The machine-wide infraternal agent's unit.
const AGENT_UNIT: &str = "infraternal-agent.service";

/// The machine-wide infraternal agent's data folder.
const AGENT_DATA: &str = "/var/lib/infraternal/agent";

/// Where systemd looks for system unit files; the agent counts as installed when its unit is in
/// any of them.
const UNIT_DIRS: [&str; 5] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// What is known about the machine-wide infraternal agent on this device.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent findings, each named in the refusal"
)]
pub(crate) struct AgentFacts {
    /// Its unit file is in one of systemd's unit folders.
    pub(crate) installed: bool,
    /// systemd says it is enabled.
    pub(crate) enabled: bool,
    /// systemd says it is active.
    pub(crate) active: bool,
    /// `/var/lib/infraternal/agent` exists.
    pub(crate) data: bool,
}

/// Why a root server must not start, given `facts`, or `None` when nothing stops it.
pub(crate) fn agent_refusal(facts: AgentFacts) -> Option<String> {
    let found = if facts.active {
        format!("{AGENT_UNIT} is running")
    } else if facts.enabled {
        format!("{AGENT_UNIT} is enabled")
    } else if facts.installed {
        format!("{AGENT_UNIT} is installed")
    } else if facts.data {
        format!("{AGENT_DATA} exists")
    } else {
        return None;
    };
    Some(format!(
        "the infraternal agent is set up on this device ({found}), and a server running as \
         root must never run beside it"
    ))
}

/// Whether the guard applies to a server started by `euid` on the data folder `data`: root,
/// on the system install's data (`/var/lib/infraternal` or under it). The folder is resolved
/// first, so `..` or a link cannot step around the check; one that does not exist yet is
/// judged by its absolute form.
pub(crate) fn guard_applies(euid: u32, data: &Path) -> bool {
    if euid != 0 {
        return false;
    }
    let resolved = std::fs::canonicalize(data)
        .or_else(|_| std::path::absolute(data))
        .unwrap_or_else(|_| data.to_owned());
    resolved.starts_with(units::BASE)
}

/// Look at this device for the machine-wide infraternal agent. `systemctl` is asked only when
/// it is found at its fixed path; without it, a unit file or the data folder still counts.
pub(crate) fn agent_facts() -> AgentFacts {
    let exists = |path: &Path| std::fs::symlink_metadata(path).is_ok();
    let mut facts = AgentFacts {
        installed: UNIT_DIRS
            .iter()
            .any(|folder| exists(&Path::new(folder).join(AGENT_UNIT))),
        data: exists(Path::new(AGENT_DATA)),
        ..AgentFacts::default()
    };
    if let Ok(program) = crate::install::systemctl_program() {
        // `systemctl <verb> --quiet <unit>` answers by its exit status alone.
        let answers = |verb: &str| {
            crate::install::systemctl_command(&program)
                .args([verb, "--quiet", AGENT_UNIT])
                .stdin(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        };
        facts.enabled = answers("is-enabled");
        facts.active = answers("is-active");
    }
    facts
}

/// The guard at server startup: why the server must not start, or `None`. The reason goes to
/// standard error, which is the service's journal.
pub(crate) fn startup_refusal(data: &Path) -> Option<String> {
    if !guard_applies(nix::unistd::geteuid().as_raw(), data) {
        return None;
    }
    agent_refusal(agent_facts())
}

/// The guard's decisions, apart from the device it runs on.
#[cfg(test)]
#[path = "root_guard_tests.rs"]
mod tests;
