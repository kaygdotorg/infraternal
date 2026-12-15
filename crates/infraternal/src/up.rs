//! Enrolls a Linux machine or Mac through device approval and starts its system service (#263, #483).

/// Keep fresh-host preflight, installation and rollback in one transaction.
#[cfg(target_os = "linux")]
#[path = "up_install.rs"]
mod install;
/// Folders held open and moves that never follow a link, for setting an install aside on
/// Linux and macOS (#801 L1, #901).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "up_pinned.rs"]
mod pinned;

#[cfg(target_os = "linux")]
/// Find and remove Linux installations published by `up`.
pub(crate) use install::uninstall as linux_uninstall;

#[cfg(target_os = "linux")]
/// Answer the server's request to remove such an installation.
pub(crate) use install::remote_uninstall as linux_remote_uninstall;

/// Install the Mac system service after device approval.
#[cfg(target_os = "macos")]
#[path = "up_macos.rs"]
mod macos;

/// Install and remove macOS user mode, the default for a Mac (#146).
#[cfg(target_os = "macos")]
#[path = "up_macos_user.rs"]
pub(crate) mod macos_user;

/// Route termination signals through enrollment cancellation and transaction cleanup.
#[path = "up_termination.rs"]
mod termination;

/// `up`'s join link on Linux and on a Mac: the person's side and the key holder's (#801 L1,
/// #876).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "up_link_flow.rs"]
mod link_flow;

/// `server init --system` sets up the server's own computer as a device with `up` (#901 G2,
/// D512). Only `server init` calls it, so it is built where that command is: with the server
/// plugin, on Linux. The device payload has no server and leaves it out.
#[cfg(all(feature = "plugin-server", target_os = "linux"))]
#[path = "up_server_device.rs"]
pub(crate) mod server_device;

/// Exercise private setup-key input while the roster installer handoff is being built.
#[cfg(test)]
#[path = "up_setup_key.rs"]
mod setup_key_input;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use hyper::StatusCode;
use infraternal_plugin_remote::enrollment::{JoinInvitation, JoinRefusalReason, Mode};
/// A Mac still shows the plain approval link; a Linux device shows only its join link.
#[cfg(not(target_os = "linux"))]
use infraternal_sign_in::join_approval_link;
use infraternal_sign_in::{DeviceApproval, DeviceRedeemRequest, parse_start_response};
use serde_json::json;
use std::{
    env, fs,
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::Duration,
};
use termination::Cancellation;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::cli::output::{CommandResult, CommandState, Exit, Progress, emit};
use crate::trusted_program::{ToolError, trusted_program};
use infraternal_plugin_api::elevation_prompt::ElevationPrompt;
#[cfg(all(
    target_os = "linux",
    any(feature = "plugin-mesh", feature = "plugin-server")
))]
use infraternal_plugin_mesh::host_firewall;
#[cfg(all(
    any(feature = "plugin-mesh", feature = "plugin-server"),
    target_os = "linux"
))]
use infraternal_plugin_mesh::host_firewall::{AllowRule, Policy};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 8 * 1024;
const MAX_INVITATION_BYTES: usize = 8 * 1024;
const MAX_KEY_BYTES: usize = 4 * 1024;
const MAX_HANDOFF_BYTES: usize = 16 * 1024;
/// The whole private input of a root helper that only checks the machine: it runs the
/// privileged preflight and changes nothing (#714). No enrollment input starts like this.
const INSTALL_CHECK_REQUEST: &[u8] = b"UPCHECK1";
/// The root helper's request to reconcile a join settle before `up`'s preflight (#801 L1, #901).
/// The last byte says whether `--start-over` was given.
const SETTLE_CHECK_REQUEST: &[u8] = b"UPSETTL";
/// The tag of the frame every private input to the root helper starts with: the device and
/// inode of the program `up` runs (`image_frame`, #901; a Mac's too, #876).
const IMAGE_FRAME: &[u8; 4] = b"UPIM";
/// The root helper's result line when the settle check found a committed install and only
/// cleared its leftover marker: the device had already joined.
const SETTLED_INSTALLED_MARKER: &str = "UP_SETTLE_INSTALLED";
/// The root helper's result line for a machine without `nft` (#713).
const MISSING_NFT_MARKER: &str = "UP_MISSING_NFT";
/// The root helper's result line for a join that must start over (#801 L1, #901):
/// its exit code alone reads as a refused permission.
const START_OVER_MARKER: &str = "UP_START_OVER";
/// The root helper's result line for an agent folder this join did not make
/// (`LinkRefusal::ForeignAgentFolder`, #901).
const FOREIGN_AGENT_MARKER: &str = "UP_FOREIGN_AGENT";
/// The root helper's result line for a set aside refused because the infraternal agent
/// service is not shown stopped (`LinkRefusal::AgentRunning`, #901).
const AGENT_RUNNING_MARKER: &str = "UP_AGENT_RUNNING";
/// The root helper's result line for `--start-over` refused over install files no journal
/// records (`LinkRefusal::AgentInstalled`, #901).
const AGENT_INSTALLED_MARKER: &str = "UP_AGENT_INSTALLED";
/// The root helper's result line for a set aside refused over an agent unit `up` did not
/// write (`LinkRefusal::UnknownAgentUnit`, #901).
const UNKNOWN_AGENT_UNIT_MARKER: &str = "UP_UNKNOWN_AGENT_UNIT";
/// The link refusals the root helper reports by a result line of their own, since an exit
/// code alone reads as a refused permission (#901).
const LINK_REFUSAL_MARKERS: [(crate::up_link::LinkRefusal, &str); 5] = [
    (crate::up_link::LinkRefusal::StartOver, START_OVER_MARKER),
    (
        crate::up_link::LinkRefusal::ForeignAgentFolder,
        FOREIGN_AGENT_MARKER,
    ),
    (
        crate::up_link::LinkRefusal::AgentRunning,
        AGENT_RUNNING_MARKER,
    ),
    (
        crate::up_link::LinkRefusal::AgentInstalled,
        AGENT_INSTALLED_MARKER,
    ),
    (
        crate::up_link::LinkRefusal::UnknownAgentUnit,
        UNKNOWN_AGENT_UNIT_MARKER,
    ),
];
/// What `up` says about an agent folder this join did not make: it names the folder and
/// changes nothing in it, since it may hold Secrets (D539).
#[cfg(target_os = "linux")]
const FOREIGN_AGENT_TEXT: &str = "This device's agent folder, /var/lib/infraternal/agent, holds keys from an install that infraternal up didn't finish, and up won't change it.";
/// [`FOREIGN_AGENT_TEXT`] on a Mac, naming the Mac's agent folder (#876).
#[cfg(target_os = "macos")]
const FOREIGN_AGENT_TEXT: &str = "This device's agent folder, /Library/Application Support/infraternal/agent, holds keys from an install that infraternal up didn't finish, and up won't change it.";
/// The next step for an install `up` didn't make (D545): the exact commands, printed above it
/// by `install::manual_steps` (on a Mac `macos::manual`), that move it into a root-only
/// folder the person keeps. Each one is tested as printed, by a person who isn't root, on a
/// real device.
const MANUAL_STEPS_NEXT: &str = "To keep its keys and any Secrets and go on, run the commands printed above, then run this again.";
/// What a printed system-mode `up` command adds so it reaches system mode: nothing on Linux,
/// `--system` on a Mac, whose `up` runs in user mode by default (#876, #901).
#[cfg(target_os = "linux")]
const SYSTEM_MODE_FLAG: &str = "";
/// [`SYSTEM_MODE_FLAG`] on a Mac.
#[cfg(target_os = "macos")]
const SYSTEM_MODE_FLAG: &str = " --system";
#[cfg(any(target_os = "macos", test))]
/// User-mode Mac refresh message shared with a Linux regression test.
const MACOS_USER_REFRESH_MESSAGE: &str = "this Mac already runs infraternal in user mode with another build; updating its CLI, mesh helper, infraternal-desktop-helper, InfraternalCaptureHelper.app, and infraternal agent to this one.";
/// Keep the private handoff bounded while supporting a small administrator list.
const MAX_HOST_FIREWALL_RULES: usize = 32;
/// Reject oversized rule strings before they reach the root installer.
const MAX_HOST_FIREWALL_RULE_BYTES: usize = 256;
#[cfg(target_os = "linux")]
const SERVICE_NAME: &str = "infraternal-agent.service";
/// The shared boot unit that restores product-owned input rules before networking.
///
/// Every build knows this name, even one without the mesh or server plugins
/// that install the unit: an install journal left on disk by a build that did
/// install it is recovered by whichever build runs `up` next, and that
/// rollback must stop our unit or restart the administrator's restored one
/// (#530).
#[cfg(target_os = "linux")]
const HOST_FIREWALL_SERVICE: &str = "infraternal-firewall.service";
#[cfg(target_os = "linux")]
const SERVICE_BINARY: &str = "/var/lib/infraternal/bin/infraternal";
#[cfg(target_os = "linux")]
const SERVICE_DATA: &str = "/var/lib/infraternal/agent";
#[cfg(target_os = "macos")]
use macos::{SERVICE_DATA, SERVICE_NAME};
const PATH_BINARY: &str = "/usr/local/bin/infraternal";
/// The CLI image a system server install publishes and links from [`PATH_BINARY`]
/// (`infraternal_plugin_release::cli_link`, D532 server device): on a server device the command
/// on the PATH is the server's, and `up` keeps it as it is (orch + JU5 on r13d).
#[cfg(target_os = "linux")]
const RELEASE_CLI_IMAGE: &str = "/usr/local/lib/infraternal/infraternal";
/// The image this process is running. Root installs this, never the file the
/// invoking user's path names: that file may be the user's to replace between
/// sudo starting the helper and the copy (#263, J134 P3-4).
#[cfg(target_os = "linux")]
const RUNNING_IMAGE: &str = "/proc/self/exe";
/// Where distributions (and `NixOS`) install the two programs `up` runs. PATH is
/// never searched: the invoking user controls it, and a sudo policy can keep
/// it for the root helper, so a PATH lookup could hand the machine key to
/// another program or run one as root (#263, J122 P2).
const SUDO_CANDIDATES: [&str; 3] = ["/usr/bin/sudo", "/bin/sudo", "/run/wrappers/bin/sudo"];
#[cfg(target_os = "linux")]
const SYSTEMCTL_CANDIDATES: [&str; 3] = [
    "/usr/bin/systemctl",
    "/bin/systemctl",
    "/run/current-system/sw/bin/systemctl",
];
/// The only environment the root helper gives systemctl.
#[cfg(target_os = "linux")]
const HELPER_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// A user-facing failure class with a stable D303 exit status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Failure {
    InvalidServer,
    Permission,
    /// A join refusal with a stable, content-free reason code from the server or local checks (#669).
    Refused(JoinRefusalReason),
    Expired,
    Unreachable,
    /// The address answered, but its HTTPS certificate could not be trusted (or it does not
    /// speak HTTPS), so nothing it says can be believed.
    Certificate,
    /// Something answered at the address, but not an infraternal server's health check.
    NotInfraternal,
    Partial,
    Unsupported,
    Throttled,
    Runtime,
    Failed,
    LocalState,
    SudoUnavailable,
    SudoDenied,
    UntrustedTool,
    #[cfg_attr(
        target_os = "macos",
        expect(dead_code, reason = "launchd is present on every Mac")
    )]
    NoSystemd,
    /// Local installation conflicts are distinct from a remote approval refusal.
    InstallConflict,
    /// The mesh firewall's `nft` program is not installed; carries how to name its package.
    #[cfg_attr(
        not(all(
            target_os = "linux",
            any(feature = "plugin-mesh", feature = "plugin-server")
        )),
        allow(
            dead_code,
            reason = "only a Linux install with the host firewall runs nft"
        )
    )]
    MissingNft(Distribution),
    /// The host firewall rules given to `up`, or the SSH session, could not be read.
    HostFirewall,
    /// Join-link mode cannot start here (join-link §4, §7 "Re-joining").
    Link(crate::up_link::LinkRefusal),
    /// The join link's request ended without a join, and how: it expired, the server ended
    /// it, or this device signed and no commit arrived.
    LinkEnded(crate::up_link::LinkEndKind),
}

impl Failure {
    /// Classify a failure for the shared command result envelope.
    const fn state(self) -> CommandState {
        match self {
            Self::InvalidServer
            | Self::Permission
            | Self::Refused(_)
            | Self::Expired
            | Self::Unsupported
            | Self::NotInfraternal
            | Self::HostFirewall
            | Self::SudoDenied
            | Self::UntrustedTool
            | Self::InstallConflict
            | Self::Link(_)
            | Self::LinkEnded(_) => CommandState::Refused,
            Self::Unreachable | Self::Certificate => CommandState::Unknown,
            Self::Partial
            | Self::Throttled
            | Self::Runtime
            | Self::Failed
            | Self::LocalState
            | Self::SudoUnavailable
            | Self::NoSystemd
            | Self::MissingNft(_) => CommandState::Failed,
        }
    }

    /// Map failures to stable D303 process statuses.
    const fn exit(self) -> Exit {
        match self {
            Self::InvalidServer => Exit::Usage,
            Self::Permission
            | Self::Refused(_)
            | Self::Expired
            | Self::SudoDenied
            | Self::UntrustedTool
            | Self::InstallConflict
            | Self::HostFirewall
            | Self::Link(_)
            | Self::LinkEnded(_) => Exit::NotAllowed,
            Self::Unsupported
            | Self::NotInfraternal
            | Self::SudoUnavailable
            | Self::NoSystemd
            | Self::MissingNft(_) => Exit::NotFound,
            Self::Unreachable | Self::Certificate => Exit::Unreachable,
            Self::Partial => Exit::Partial,
            Self::Throttled | Self::Runtime | Self::Failed | Self::LocalState => Exit::Failed,
        }
    }

    /// Give a concise recovery hint without including private enrollment data.
    const fn message(self) -> &'static str {
        match self {
            Self::InvalidServer => {
                "Use an HTTPS server origin with no path, credentials, query, or fragment."
            }
            Self::Permission => "The server refused this host join.",
            Self::Refused(reason) => reason.plain_message(),
            Self::Expired => "The host join code expired before approval.",
            Self::Unreachable => "Could not reach the server over HTTPS.",
            Self::Certificate => "Could not verify the server's HTTPS certificate.",
            Self::NotInfraternal => "No infraternal server answered at that address.",
            Self::Partial => "Service setup or private-key cleanup did not finish.",
            Self::Unsupported => "This server does not support host join.",
            Self::Throttled => "The server is limiting host join requests.",
            Self::Runtime => "Could not start the host join.",
            Self::Failed => "The host join could not be completed.",
            Self::LocalState => {
                "Could not access local host data. Check the infraternal data directory permissions and available disk space."
            }
            Self::SudoUnavailable => {
                "The system service needs sudo. Install sudo, then rerun infraternal up."
            }
            Self::SudoDenied => {
                "sudo did not authorize the system service installation. Check your privileges, then rerun infraternal up."
            }
            Self::UntrustedTool => {
                "sudo, systemctl or nft can be changed by a user other than root. Give it and its directories back to root, then rerun infraternal up."
            }
            Self::InstallConflict => {
                "The local installation was refused. Resolve the conflict reported above before retrying infraternal up."
            }
            Self::MissingNft(_) => {
                "The system service needs nft (nftables), and it is not installed."
            }
            Self::HostFirewall => {
                "The host firewall settings are invalid. Check each --host-firewall-allow rule (INTERFACE,SOURCE,PROTOCOL,PORT), then rerun infraternal up."
            }
            Self::NoSystemd => {
                "infraternal up installs a systemd system service, and systemctl is not installed in a system directory."
            }
            Self::Link(refusal) => link_refusal_text(refusal).0,
            Self::LinkEnded(kind) => link_end_text(kind).0,
        }
    }

    /// Give a person the cause and a recovery step that fits the failure.
    const fn text(self) -> (&'static str, &'static str) {
        match self {
            Self::InvalidServer => (
                "Enter the server's HTTPS address.",
                "Use the address from your browser without anything after the hostname and optional port.",
            ),
            Self::Permission => (
                self.message(),
                "Check with a server administrator that this host is allowed to join.",
            ),
            Self::Refused(reason) => (reason.plain_message(), reason.recovery_hint()),
            Self::Expired => (
                self.message(),
                "Run infraternal up again and approve the new code.",
            ),
            Self::Unreachable => (
                "Couldn't reach the server over HTTPS.",
                "Check the address and open it in your browser before retrying.",
            ),
            Self::Certificate => (
                "Couldn't verify the server's HTTPS certificate.",
                "Open the address in your browser to check its certificate, then run infraternal up again.",
            ),
            Self::NotInfraternal => (
                "No infraternal server answered at that address.",
                "Use the address you open in your browser to sign in to infraternal.",
            ),
            // An unfinished install is rolled back, so never name a command it removed (#713).
            Self::Partial => (
                "Setup stopped before it finished.",
                "Fix the problem shown above, then run infraternal up again.",
            ),
            Self::Unsupported => (
                self.message(),
                "Ask a server administrator to update the server before you retry.",
            ),
            Self::Throttled => (self.message(), "Wait before you request a new code."),
            Self::Runtime | Self::Failed => (
                "Couldn't complete the host join.",
                "Check the server address in your browser, then run infraternal up again.",
            ),
            Self::LocalState => (
                "Couldn't read or write local infraternal files.",
                "Check permissions and free disk space.",
            ),
            Self::SudoUnavailable => (
                "Can't ask for administrator access because sudo is missing.",
                "Install sudo, then run infraternal up again.",
            ),
            Self::SudoDenied => (
                "Administrator access was denied.",
                "Run infraternal up from an administrator account and approve the prompt.",
            ),
            Self::UntrustedTool => (
                "Couldn't verify that the system tools are owned by root.",
                "Ask an administrator to restore ownership before you retry.",
            ),
            Self::InstallConflict => (
                "Can't install infraternal with this device's current setup.",
                "Resolve the conflict shown above, then run infraternal up again.",
            ),
            Self::MissingNft(distribution) => (
                "This host does not have nft (nftables), which the mesh firewall needs. Nothing was installed.",
                distribution.nft_hint(),
            ),
            Self::HostFirewall => (
                "The firewall settings are invalid.",
                "Check the --host-firewall-allow format with infraternal up --help.",
            ),
            Self::NoSystemd => (
                "This host doesn't have systemd.",
                "Run infraternal up on a host that uses systemd.",
            ),
            Self::Link(refusal) => link_refusal_text(refusal),
            Self::LinkEnded(kind) => link_end_text(kind),
        }
    }

    /// Return the numeric status used by the privileged install handoff.
    const fn exit_code(self) -> u8 {
        self.exit().code()
    }

    /// Restore the matching failure kind from the root helper's bounded exit code.
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Failed),
            2 => Some(Self::InvalidServer),
            3 => Some(Self::Permission),
            4 => Some(Self::Expired),
            5 => Some(Self::Unreachable),
            6 => Some(Self::Partial),
            7 => Some(Self::HostFirewall),
            _ => None,
        }
    }
}

/// How a join link ended without a join, and what to do next, in the words a person reads
/// (D469: "device"). After a signature the approval may have gone through, so the person
/// checks Devices before approving again.
const fn link_end_text(kind: crate::up_link::LinkEndKind) -> (&'static str, &'static str) {
    use crate::up_link::LinkEndKind;
    match kind {
        LinkEndKind::Expired | LinkEndKind::Ended => (
            "The join link ended before this device joined.",
            "Run infraternal up again for a new link, and approve it within ten minutes.",
        ),
        LinkEndKind::CommitUnknown => (
            "This device's approval may already have gone through.",
            "Check Devices on the server before you approve it again.",
        ),
    }
}

/// Why link mode refused to start, and what to do instead, in the words a person reads (D469:
/// "device"; join-link §4 and §7 "Re-joining").
const fn link_refusal_text(refusal: crate::up_link::LinkRefusal) -> (&'static str, &'static str) {
    use crate::up_link::LinkRefusal;
    match refusal {
        LinkRefusal::NoTerminal => (
            "Joining shows a link on this device's terminal, and there is no terminal here.",
            "Run infraternal up in a terminal on this device.",
        ),
        LinkRefusal::RelayedSession => (
            "This terminal passes through the infraternal server, so it can't show the join link.",
            "Run infraternal up over SSH or at the console.",
        ),
        LinkRefusal::AlreadyInRoster => (
            "This device is already in a roster.",
            "Run infraternal up --rejoin to join again.",
        ),
        #[cfg(target_os = "linux")]
        LinkRefusal::StartOver => (
            "This device couldn't finish joining.",
            "To join it again as a new device, run sudo infraternal up <address> --start-over.",
        ),
        // A system install's refusal on a Mac names `--system`: without it `up` runs in user
        // mode, where this state does not exist (#876, #901).
        #[cfg(target_os = "macos")]
        LinkRefusal::StartOver => (
            "This device couldn't finish joining.",
            "To join it again as a new device, run sudo infraternal up <address> --system --start-over.",
        ),
        LinkRefusal::ForeignAgentFolder => (FOREIGN_AGENT_TEXT, MANUAL_STEPS_NEXT),
        #[cfg(target_os = "linux")]
        LinkRefusal::AgentRunning => (
            "The infraternal agent service is still running, so its folder wasn't set aside.",
            "Stop it with sudo systemctl stop infraternal-agent.service, then run this again.",
        ),
        #[cfg(target_os = "linux")]
        LinkRefusal::UnknownAgentUnit => (
            "This device has an infraternal-agent.service file that infraternal up didn't write, so up won't move it.",
            MANUAL_STEPS_NEXT,
        ),
        // Each launchd job up didn't write, or folder up can't prove, is named above, with
        // why, and no command (D545, #876, #901).
        #[cfg(target_os = "macos")]
        LinkRefusal::UnknownAgentUnit => (
            "This device has infraternal files that infraternal up didn't make, or a folder it can't check, so up can't go on. Each is named above, with why.",
            "Run this again once that is dealt with.",
        ),
        // The label is `macos_service::LABEL`; a Mac test checks the two agree (#876).
        #[cfg(target_os = "macos")]
        LinkRefusal::AgentRunning => (
            "The infraternal agent's launchd job is still loaded, so its folder wasn't set aside.",
            "Stop it with sudo launchctl bootout system/kayg.infraternal.mesh, then run this again.",
        ),
        LinkRefusal::AgentInstalled => (
            "This device has infraternal agent service files that up didn't install, so up won't move them.",
            MANUAL_STEPS_NEXT,
        ),
        LinkRefusal::InstalledStartOver => (
            "This device already has an infraternal install.",
            "To join it again as a new device, run this again with the server's address as its join link shows it.",
        ),
    }
}

/// What the person asked `up` for besides the server: the join link's options (#801 L1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent command-line switches, checked together in main"
)]
pub(crate) struct LinkFlags {
    /// `--link`: join by link. Every join of a Linux device or a Mac in system mode does; on an
    /// installed device it re-joins.
    pub(crate) link: bool,
    /// `--rejoin`: join again, even with a roster (join-link §7 "Re-joining").
    pub(crate) rejoin: bool,
    /// `--rejoin --abort`: leave the re-joining state for the roster in force.
    pub(crate) abort: bool,
    /// `--start-over`: retire a pending join whose first start failed, then join fresh.
    pub(crate) start_over: bool,
}

/// The Linux family of this machine, only to name the command that installs a missing tool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only Linux installs name a package command")
)]
pub(crate) enum Distribution {
    /// Debian, Ubuntu and their derivatives.
    Debian,
    /// Fedora, RHEL and their derivatives.
    Fedora,
    /// Arch and its derivatives.
    Arch,
    /// openSUSE and SUSE.
    Suse,
    /// Anything else: no command is guessed.
    Other,
}

impl Distribution {
    /// Read the family from `os-release` text: its `ID` first, then each `ID_LIKE` word.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux installs name a package command")
    )]
    fn from_os_release(text: &str) -> Self {
        let value = |key: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(key))
                .map_or_default(|value| value.trim().trim_matches(['"', '\'']))
        };
        std::iter::once(value("ID="))
            .chain(value("ID_LIKE=").split_ascii_whitespace())
            .find_map(|id| match id {
                "debian" | "ubuntu" => Some(Self::Debian),
                "fedora" | "rhel" | "centos" => Some(Self::Fedora),
                "arch" => Some(Self::Arch),
                "suse" | "opensuse" => Some(Self::Suse),
                _ => None,
            })
            .unwrap_or(Self::Other)
    }

    /// This machine's family; an unreadable `os-release` guesses nothing.
    fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            fs::read_to_string("/etc/os-release")
                .map_or(Self::Other, |text| Self::from_os_release(&text))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::Other
        }
    }

    /// The next step for a machine without `nft`.
    const fn nft_hint(self) -> &'static str {
        match self {
            Self::Debian => "Run sudo apt-get install nftables, then run infraternal up again.",
            Self::Fedora => "Run sudo dnf install nftables, then run infraternal up again.",
            Self::Arch => "Run sudo pacman -S nftables, then run infraternal up again.",
            Self::Suse => "Run sudo zypper install nftables, then run infraternal up again.",
            Self::Other => {
                "Install the nftables package with this host's package manager, then run infraternal up again."
            }
        }
    }
}

/// Check, before an approval is asked, for every program the system install runs besides
/// `sudo` and `systemctl`, which their callers resolve (#713).
///
/// The Linux input firewall needs `nft`, and a minimal cloud image often lacks it. The root
/// helper repeats this check before it enrolls.
#[cfg(target_os = "linux")]
#[cfg_attr(
    not(any(feature = "plugin-mesh", feature = "plugin-server")),
    allow(
        clippy::unnecessary_wraps,
        reason = "one signature for builds with and without the host firewall"
    )
)]
fn require_system_tools(machine: &Machine) -> Result<(), Failure> {
    #[cfg(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    ))]
    require_nft(&machine.nft, &machine.nix_store, machine.owner)?;
    #[cfg(not(any(feature = "plugin-mesh", feature = "plugin-server")))]
    let _ = machine;
    Ok(())
}

/// Find a trusted `nft` among `candidates`.
///
/// An ordinary account cannot look inside root's own Nix profile. Such an unreadable
/// candidate counts only on a host with a Nix store, where it can hold `nft`; the root
/// helper then decides.
#[cfg(all(
    target_os = "linux",
    any(feature = "plugin-mesh", feature = "plugin-server")
))]
fn require_nft<P: AsRef<Path>>(
    candidates: &[P],
    nix_store: &Path,
    owner: u32,
) -> Result<(), Failure> {
    let (hidden, visible): (Vec<&Path>, Vec<&Path>) =
        candidates.iter().map(AsRef::as_ref).partition(|candidate| {
            matches!(fs::metadata(candidate), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
        });
    match trusted_program(&visible, owner) {
        Ok(_) => Ok(()),
        Err(ToolError::Missing) if !hidden.is_empty() && nix_store.is_dir() => Ok(()),
        Err(ToolError::Missing) => Err(Failure::MissingNft(Distribution::current())),
        Err(ToolError::Untrusted) => Err(Failure::UntrustedTool),
    }
}

/// Which kind of installation a machine join asks the server for.
///
/// `System` is the root service on Linux and root mode on a Mac. `User` is macOS user mode
/// (#146): the infraternal agent runs as the person with this uid, and the server issues a
/// rootless invitation bound to that uid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum JoinMode {
    /// A root service; the server records execution uid 0.
    System,
    /// A per-user install for this uid (never 0).
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "only Macs have user mode yet")
    )]
    User(u32),
}

impl JoinMode {
    /// The `mode` text the device-approval request carries.
    const fn wire_mode(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User(_) => "user",
        }
    }

    /// The invitation mode and execution uid an approval must come back with.
    const fn invitation(self) -> (Mode, u32) {
        match self {
            Self::System => (Mode::Rootful, 0),
            Self::User(uid) => (Mode::Rootless, uid),
        }
    }
}

/// Carry the approved invitation, private key and host rules to the root installer over stdin.
struct Handoff {
    invitation: Zeroizing<Vec<u8>>,
    key_pkcs8: Zeroizing<Vec<u8>>,
    key_digest: [u8; 32],
    /// Administrator allow rules persisted for the next boot.
    ///
    /// The handoff format is the same in every build, so the rules are always
    /// carried and validated; only builds with the host firewall apply them.
    #[cfg_attr(
        not(all(
            target_os = "linux",
            any(feature = "plugin-mesh", feature = "plugin-server")
        )),
        allow(
            dead_code,
            reason = "The handoff format always carries admin_rules; only Linux builds with the host firewall read it."
        )
    )]
    admin_rules: Vec<String>,
}

/// The approved join, carrying its optional prior-install proof separately from the invitation.
struct ApprovedInvitation(
    JoinInvitation,
    #[cfg(all(target_os = "linux", feature = "plugin-ssh"))] bool,
);

impl ApprovedInvitation {
    fn wipe(&mut self) {
        self.0.token.zeroize();
    }
}

impl Drop for ApprovedInvitation {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Run a top-level join with cleanup before its final interrupt envelope and exit signal.
/// A join to `server` names that server when it cannot be reached (#802, D311).
pub(crate) fn with_cancellation<F: std::future::Future<Output = Result<ExitCode, Failure>>>(
    server: Option<&str>,
    command: impl FnOnce(Cancellation) -> F,
    json_output: bool,
) -> ExitCode {
    match termination::scope(|cancelled| async move {
        let result = command(cancelled.clone()).await;
        (result, cancelled.received())
    }) {
        Ok((Ok(code), signal)) => {
            if let Some(signal) = signal {
                infraternal_shim::exit_by_signal(signal);
            }
            code
        }
        Ok((Err(_), Some(signal))) => {
            if json_output {
                let _ = io::stdout().write_all(&crate::cli::output::interrupted_notice("up"));
            }
            infraternal_shim::exit_by_signal(signal);
        }
        Ok((Err(failure), None)) => fail_for(json_output, failure, server),
        Err(_) => fail(json_output, Failure::Runtime),
    }
}

/// Offer local retirement for a previous user installation after machine approval.
#[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
#[path = "up_retire_previous.rs"]
mod retire_previous;

/// What `up` and its root helper look at on this machine before they install.
///
/// [`Machine::this`] is the real one. A test substitutes a private tree, so that it can
/// drive both entry points and see them refuse before they contact the server.
#[derive(Clone)]
struct Machine {
    /// Whether this process runs as root.
    is_root: bool,
    /// The account that must own the system tools and installation files.
    owner: u32,
    /// Whether the stream for the approval code is a terminal, given `--json`.
    at_terminal: fn(bool) -> bool,
    /// Where `sudo` may be.
    sudo: Vec<PathBuf>,
    /// The filesystem root the installation lives under.
    #[cfg(target_os = "linux")]
    root: PathBuf,
    /// Where `systemctl` may be.
    #[cfg(target_os = "linux")]
    systemctl: Vec<PathBuf>,
    /// Where `nft` may be.
    #[cfg(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    ))]
    nft: Vec<PathBuf>,
    /// The Nix store that makes an unreadable `nft` candidate plausible.
    #[cfg(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    ))]
    nix_store: PathBuf,
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// The private machine a test on this thread substitutes.
    static TEST_MACHINE: std::cell::RefCell<Option<Machine>> =
        const { std::cell::RefCell::new(None) };
    /// The answer [`check_server`] gives on this thread instead of contacting the server,
    /// so entry tests can stand in for a healthy server without TLS.
    static TEST_SERVER_CHECK: std::cell::Cell<Option<Result<(), Failure>>> =
        const { std::cell::Cell::new(None) };
    /// The path a test on this thread stands in for `up`'s own program, whose folders the
    /// check before sudo walks (#901).
    static TEST_EXECUTABLE: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

impl Machine {
    /// The machine this process runs on.
    fn this() -> Self {
        #[cfg(all(test, target_os = "linux"))]
        if let Some(substitute) = TEST_MACHINE.with_borrow(Clone::clone) {
            return substitute;
        }
        let paths = |candidates: &[&str]| candidates.iter().map(PathBuf::from).collect();
        Self {
            is_root: nix::unistd::Uid::effective().is_root(),
            owner: 0,
            at_terminal: approval_display_is_terminal,
            sudo: paths(&SUDO_CANDIDATES),
            #[cfg(target_os = "linux")]
            root: PathBuf::from("/"),
            #[cfg(target_os = "linux")]
            systemctl: paths(&SYSTEMCTL_CANDIDATES),
            #[cfg(all(
                target_os = "linux",
                any(feature = "plugin-mesh", feature = "plugin-server")
            ))]
            nft: paths(host_firewall::nft_candidates()),
            #[cfg(all(
                target_os = "linux",
                any(feature = "plugin-mesh", feature = "plugin-server")
            ))]
            nix_store: PathBuf::from("/nix/store"),
        }
    }

    /// The first of `candidates` that exists, if only the system owner can replace it.
    /// `missing` is the failure when none exists.
    fn tool(&self, candidates: &[PathBuf], missing: Failure) -> Result<PathBuf, Failure> {
        trusted_program(candidates, self.owner).map_err(|error| match error {
            ToolError::Missing => missing,
            ToolError::Untrusted => Failure::UntrustedTool,
        })
    }
}

/// Request a fresh machine approval, wait for its one-use enrollment receipt, and install it.
pub(crate) async fn run(
    server_input: &str,
    host_firewall_allow: &[String],
    flags: LinkFlags,
    json_output: bool,
    cancelled: &Cancellation,
) -> Result<ExitCode, Failure> {
    let machine = Machine::this();
    let server = server_url(server_input)?;
    let origin = server_origin(&server)?;
    // The code and link are a live approval capability for ten minutes. Show
    // them only to a person at a terminal, never into a pipe, file or CI log,
    // and do not wait out the lifetime when nobody can see them (#263).
    if !(machine.at_terminal)(json_output) {
        return Ok(needs_terminal(&origin, json_output));
    }
    // A redirected invocation exits before approval, so it should not fail a
    // host-policy check that only matters when installation can continue.
    #[cfg(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    ))]
    let admin_rules = {
        let ssh_connection = match env::var("SSH_CONNECTION") {
            Ok(value) => Some(value),
            Err(env::VarError::NotPresent) => None,
            Err(env::VarError::NotUnicode(_)) => {
                eprintln!("infraternal up: the active SSH path could not be read safely");
                return Err(Failure::HostFirewall);
            }
        };
        match agent_host_firewall_rules(host_firewall_allow, ssh_connection.as_deref()) {
            Ok(rules) => rules,
            Err(error) => {
                eprintln!("infraternal up host firewall: {error}");
                return Err(Failure::HostFirewall);
            }
        }
    };
    #[cfg(not(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    )))]
    let admin_rules = {
        // This build has no host firewall, and its command line never offers
        // the rules option, so the caller always passes an empty list.
        let _ = host_firewall_allow;
        Vec::new()
    };
    // Find both privileged programs before an approval is requested, so a
    // missing or replaceable one never wastes the owner's passkey approval.
    let executable = own_executable()?;
    // Only root may be able to change the program sudo runs as root, or anything on the way
    // to it (#901; a Mac's too, #876).
    trusted_image(&machine, &executable, nix::unistd::getuid().as_raw())?;
    #[cfg(target_os = "macos")]
    if let Err(error) = macos::validate_desktop_source(&executable) {
        eprintln!("{error}");
        return Err(Failure::Refused(JoinRefusalReason::LocalExecutable));
    }
    let sudo = sudo_command(&machine, &executable, &origin, json_output)?;
    // `--start-over` skips the settle check, the refresh and the preflight below: the root
    // helper this run starts recovers, sets aside and runs the preflight itself, before it
    // offers a link (#901). So nothing moves before the one sudo launch,
    // and the program sudo starts is never one a set aside has moved. On a Mac this join's
    // own install folder would otherwise read as an install to refresh (#876).
    let helper_sets_aside = flags.start_over;
    // Contact the server before the system-mode refresh asks for administrator access (#802).
    #[cfg(target_os = "macos")]
    check_server(&server).await?;
    // A join settle a crash or a failed undo left behind is reconciled first, as root, before
    // the re-join and the refresh below: a half install's receipt would read as an installed
    // Mac (#876, #901). Only `--rejoin --abort` skips it.
    #[cfg(target_os = "macos")]
    if settled_as_installed(
        &machine,
        &executable,
        &origin,
        flags,
        json_output,
        cancelled,
    )
    .await?
    {
        return Ok(already_joined(&origin, json_output));
    }
    // An installed Mac joins the roster again by link, with no new install (join-link §7
    // "Re-joining", §9). It comes before the refresh below, which any installed Mac takes.
    #[cfg(target_os = "macos")]
    if link_flow::installed() && (flags.link || flags.rejoin) {
        return link_flow::rejoin(&server, &origin, sudo, flags, json_output, cancelled).await;
    }
    #[cfg(target_os = "macos")]
    match if helper_sets_aside {
        Ok(false)
    } else {
        macos::system_install_exists()
    } {
        Ok(true) => {
            let refreshed = invoke_sudo(sudo, &[], json_output, cancelled).await;
            if cancelled.received().is_some() {
                if refreshed.is_ok() {
                    eprintln!(
                        "{}",
                        crate::cli::output::stderr_status(
                            infraternal_plugin_api::present::Glyph::Done,
                            "The system-mode update finished and the service remains installed."
                        )
                    );
                }
                return Err(Failure::Failed);
            }
            refreshed?;
            return Ok(emit(
                CommandResult::new(
                    "up",
                    CommandState::Ready,
                    "This Mac's system-mode install now runs this build; its enrollment is unchanged.",
                    json!({
                        "mode": "system",
                        "refreshed": true,
                        "service": SERVICE_NAME,
                        "status": "active",
                        "path": PATH_BINARY,
                    }),
                )
                .with_body(format!(
                    "System mode updated to this build.\nService: active ({SERVICE_NAME})\nCommand: {PATH_BINARY}"
                )),
                json_output,
                Exit::Ok,
            ));
        }
        Ok(false) => {}
        Err(error) => {
            eprintln!("{error}");
            return Err(Failure::InstallConflict);
        }
    }
    #[cfg(target_os = "linux")]
    machine.tool(&machine.systemctl, Failure::NoSystemd)?;
    #[cfg(target_os = "linux")]
    require_system_tools(&machine)?;
    // An installed device joins the roster again by link, with no new install (join-link §7
    // "Re-joining", §9).
    // A join settle a crash or a failed undo left behind is reconciled first, as root, so a
    // marked root is never refused by the preflight below or taken for an installed device
    // before it is recovered (#901). Only `--rejoin --abort` skips it, as in
    // the link helper.
    // `--start-over` skips it (see `helper_sets_aside` above).
    #[cfg(target_os = "linux")]
    if settled_as_installed(
        &machine,
        &executable,
        &origin,
        flags,
        json_output,
        cancelled,
    )
    .await?
    {
        // The install had committed and only its marker was left: the device joined, and
        // `up` says so calmly instead of refusing an existing install (#901). Only
        // when its enrollment names this server: a device joined elsewhere, or with no
        // enrollment, goes on to the existing install's refusal.
        return Ok(already_joined(&origin, json_output));
    }
    #[cfg(target_os = "linux")]
    if link_flow::installed() && (flags.link || flags.rejoin) {
        check_server(&server).await?;
        return link_flow::rejoin(&server, &origin, sudo, flags, json_output, cancelled).await;
    }
    if !helper_sets_aside {
        install_preflight(&machine)?;
    }
    // The local refusals above need neither the network nor privileges, so they still come
    // first (#713). Everything below asks for administrator access or the server's approval,
    // so the server must answer before it (#802).
    #[cfg(target_os = "linux")]
    check_server(&server).await?;
    // The preflight above cannot read root's install journal. Settle an earlier install
    // now, so a joined machine never costs the owner a passkey approval (#714).
    #[cfg(target_os = "linux")]
    if !machine.is_root
        && !helper_sets_aside
        && install::has_install_records(&machine.root).map_err(|_| Failure::LocalState)?
    {
        eprintln!(
            "An earlier infraternal install is on this host. Administrator access is needed to check it before you approve anything."
        );
        let check = sudo_command(&machine, &executable, &origin, json_output)?;
        run_sudo_helper(check, INSTALL_CHECK_REQUEST, cancelled).await?;
    }
    let hostname = local_hostname();
    // Every join of a Linux device or a Mac in system mode is a join link (join-link §7,
    // "Downgrade is closed"; #876). The terminal is checked before sudo or the server is asked
    // for anything, and the root helper holds the identity key and names the installation ID,
    // so a second run reuses both.
    let terminal = link_flow::open_terminal(flags)?;
    let mut link = match link_flow::Link::begin(sudo, flags, &hostname, terminal, json_output)
        .await
        .inspect_err(|_| eprintln!("{}", nothing_installed()))?
    {
        link_flow::Begun::Offer(link) => *link,
        link_flow::Begun::Aborted => return Ok(nothing_to_abort(json_output)),
    };
    let host_id = link.host_id();
    #[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
    let old = retire_previous::inspect(json_output);
    #[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
    let retirement_hint = old.as_ref().map(retire_previous::preference);
    #[cfg(not(all(target_os = "linux", feature = "plugin-ssh")))]
    let retirement_hint: Option<String> = None;
    let approval = async {
        let (key_pkcs8, key_digest) = crate::remote::prepare_machine_join_key(&origin)
            .await
            .map_err(|error| map_remote_failure(&error))?;
        let fingerprint = format!("SHA256:{}", STANDARD_NO_PAD.encode(key_digest));
        let short_key = machine_key_short(&fingerprint).ok_or(Failure::Failed)?;
        let body = link.start_body(&server, &hostname, &fingerprint, JoinMode::System)?;
        let approval = start_approval(&server, &body).await?;
        // The link carries the join secret: only the controlling terminal sees it (§4).
        link.show(&server, &approval.user_code)?;
        let progress = Progress::start(
            "Waiting for approval",
            infraternal_plugin_api::present::OutputStyle::for_progress(
                io::stdout().is_terminal(),
                io::stderr().is_terminal(),
                json_output,
            ),
            infraternal_plugin_api::present::Tone::Attention,
        );
        // The approver's answer, this device's possession proof and the keeper's commit come
        // first; the server approves the request only once the roster took this device.
        link.wait(&server, &approval.poll_token, approval.lifetime)
            .await?;
        let invitation = wait_for_approval(
            &server,
            &approval,
            host_id,
            &origin,
            JoinMode::System,
            retirement_hint.as_deref(),
        )
        .await?;
        drop(progress);
        Ok::<_, Failure>((invitation, key_pkcs8, key_digest, fingerprint, short_key))
    };
    let approved = cancelled
        .during(approval)
        .await
        .unwrap_or(Err(Failure::Failed));
    let (mut invitation, key_pkcs8, key_digest, fingerprint, short_key) =
        approved.inspect_err(|_| eprintln!("{}", nothing_installed()))?;
    let payload = encode_handoff(&invitation.0, &key_pkcs8, &key_digest, &admin_rules)?;
    #[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
    let retire = match old {
        Some(plan) if invitation.1 && retire_previous::confirm(&plan, cancelled).await => {
            Some(plan)
        }
        _ => None,
    };
    invitation.wipe();
    let installed = link.install(&payload).await;
    if cancelled.received().is_some() {
        if installed.is_ok() {
            eprintln!(
                "{}",
                crate::cli::output::stderr_status(
                    infraternal_plugin_api::present::Glyph::Done,
                    "The installation finished and the system service remains installed."
                )
            );
        }
        return Err(Failure::Failed);
    }
    installed?;
    #[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
    if let Some(plan) = retire {
        retire_previous::finish(&plan);
    }
    #[cfg(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    ))]
    let host_firewall_service = Some(HOST_FIREWALL_SERVICE);
    #[cfg(not(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    )))]
    let host_firewall_service: Option<&str> = None;
    let success_message = if host_firewall_service.is_some() {
        "This host joined; infraternal-firewall.service admits the mesh's input and blocks nothing else."
    } else {
        "This host joined the server and its system service is active."
    };
    let mut success_body = format!("Server   {origin}\nCommand  {PATH_BINARY}");
    if host_firewall_service.is_some() {
        success_body.push_str("\nFirewall  Filters incoming mesh traffic");
    }
    Ok(emit(
        CommandResult::new(
            "up",
            CommandState::Ready,
            success_message,
            json!({
                "server": origin,
                "hostname": hostname,
                "mode": "system",
                "key_fingerprint": fingerprint,
                "machine_key": short_key,
                "service": SERVICE_NAME,
                "status": "active",
                "path": PATH_BINARY,
                "host_firewall_service": host_firewall_service,
                "host_firewall_status": if host_firewall_service.is_some() { "active" } else { "unavailable" },
            }),
        )
        .with_text_message(joined_message(&hostname))
        .with_body(success_body)
        .with_text_next(vec!["Check this host with infraternal status.".to_owned()]),
        json_output,
        Exit::Ok,
    ))
}

/// `up` on a device whose join had already committed, with only the settle marker left
/// behind (a crash after the commit): recovery cleared the marker, and this is the same
/// calm outcome as a finished join, never the refusal an existing install gets (#901).
/// `data.joined` is true; the service's state is read by `infraternal status`.
fn already_joined(origin: &str, json_output: bool) -> ExitCode {
    let hostname = local_hostname();
    emit(
        CommandResult::new(
            "up",
            CommandState::Ready,
            "This device had already joined the server.",
            json!({
                "server": origin,
                "hostname": hostname,
                "mode": "system",
                "joined": true,
                "service": SERVICE_NAME,
                "path": PATH_BINARY,
            }),
        )
        .with_body(format!("Server   {origin}\nCommand  {PATH_BINARY}"))
        .with_text_next(vec![
            "Check this device with infraternal status.".to_owned(),
        ]),
        json_output,
        Exit::Ok,
    )
}

/// Reconcile a join settle a crash or a failed undo left behind, before `up` looks at the
/// install (#801 L1, #876, #901). Nothing happens when no marker (or, on a
/// Mac, no install journal) can be there, for `--rejoin --abort`, and for `--start-over`,
/// whose recovery and set aside the root helper the run starts does itself (#901).
/// Otherwise recovery runs as root: here when `up` already is root, else through the
/// root helper's [`SETTLE_CHECK_REQUEST`]. Returns whether the install
/// had committed, only its marker was left, and its enrollment names exactly this server
/// (`link_flow::settle_check`, #901), so the device had already joined it.
///
/// # Errors
/// The recovery's [`Failure`], or the root helper's.
async fn settled_as_installed(
    machine: &Machine,
    executable: &Path,
    origin: &str,
    flags: LinkFlags,
    json_output: bool,
    cancelled: &Cancellation,
) -> Result<bool, Failure> {
    #[cfg(target_os = "linux")]
    let root = machine.root.as_path();
    #[cfg(target_os = "macos")]
    let root = Path::new("/");
    // `--start-over` leaves this to the root helper the run starts (#901).
    if flags.abort || flags.start_over || !link_flow::settle_marker_seen(root) {
        return Ok(false);
    }
    if machine.is_root {
        return link_flow::settle_check(machine, origin, false);
    }
    let check = sudo_command(machine, executable, origin, json_output)?;
    // 0: no `--start-over` (`server init` may still ask for 1 itself).
    let request = [SETTLE_CHECK_REQUEST, &[0]].concat();
    Ok(run_sudo_helper(check, &request, cancelled)
        .await?
        .split(|byte| *byte == b'\n')
        .any(|line| line == SETTLED_INSTALLED_MARKER.as_bytes()))
}

/// `up --rejoin --abort` on a device with no install: there is no re-joining state to leave.
fn nothing_to_abort(json_output: bool) -> ExitCode {
    emit(
        CommandResult::new(
            "up",
            CommandState::Ready,
            "This device has no install, so it is not re-joining.",
            json!({"rejoin": "none"}),
        ),
        json_output,
        Exit::Ok,
    )
}

/// Parse the small administrator-rule list used by a fresh system installation.
#[cfg(all(
    target_os = "linux",
    any(feature = "plugin-mesh", feature = "plugin-server")
))]
fn parse_agent_host_firewall_rules(values: &[String]) -> Result<Vec<AllowRule>, String> {
    if values.len() > MAX_HOST_FIREWALL_RULES
        || values
            .iter()
            .any(|value| value.len() > MAX_HOST_FIREWALL_RULE_BYTES)
    {
        return Err("host firewall administrator rule list is too large".to_owned());
    }
    values
        .iter()
        .map(|value| {
            value
                .parse::<AllowRule>()
                .map_err(|_| "host firewall administrator rule is invalid".to_owned())
        })
        .collect()
}

/// Build the validated agent policy saved for the new system service.
///
/// An agent policy on its own renders the mesh-only, accept-policy table
/// ([`host_firewall::InputMode::for_roles`]), so it needs no admin rule.
#[cfg(all(
    target_os = "linux",
    any(feature = "plugin-mesh", feature = "plugin-server")
))]
fn agent_host_firewall_policy(values: &[String]) -> Result<Policy, String> {
    let admin_rules = parse_agent_host_firewall_rules(values)?;
    let policy = Policy {
        admin_rules,
        ..Policy::default()
    };
    host_firewall::validate_agent(&policy).map_err(|error| error.to_string())?;
    Ok(policy)
}

/// Record the administrator rules to save with the agent policy, before approval.
///
/// A machine joined with `up` gets no default-drop input policy (J555, #483),
/// so nothing here can lock anyone out and a local terminal needs no rule.
/// Over SSH, the session's sshd port is still recorded, from any source and
/// on any interface, so the saved policy would keep every administrator's
/// SSH path if a default drop is ever applied on top of it. Rejected: pinning
/// the installer's own address, which drops a second administrator or the same
/// one after their address changes.
#[cfg(all(
    target_os = "linux",
    any(feature = "plugin-mesh", feature = "plugin-server")
))]
fn agent_host_firewall_rules(
    values: &[String],
    ssh_connection: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut admin_rules = parse_agent_host_firewall_rules(values)?;
    if let Some(connection) = ssh_connection {
        let session = host_firewall::admin_rule_for_ssh_session(connection)
            .map_err(|_| "the active SSH path could not be read".to_owned())?;
        if !admin_rules.contains(&session) {
            admin_rules.push(session);
        }
    }
    if admin_rules.len() > MAX_HOST_FIREWALL_RULES {
        return Err("host firewall administrator rule list is too large".to_owned());
    }
    let policy = Policy {
        admin_rules,
        ..Policy::default()
    };
    host_firewall::validate_agent(&policy).map_err(|error| error.to_string())?;
    Ok(policy.admin_rules.iter().map(ToString::to_string).collect())
}

/// Run only the privileged half requested by `sudo`; all credentials arrive on stdin.
pub(crate) fn run_helper(server_input: &str, _json_output: bool) -> ExitCode {
    let result = run_helper_inner(server_input, &mut io::stdin().lock());
    if result == Err(Failure::InstallConflict) {
        println!("UP_PREFLIGHT_REFUSED");
    }
    if matches!(result, Err(Failure::MissingNft(_))) {
        println!("{MISSING_NFT_MARKER}");
    }
    for (refusal, marker) in LINK_REFUSAL_MARKERS {
        if result == Err(Failure::Link(refusal)) {
            println!("{marker}");
        }
    }
    if let Err(Failure::Refused(reason)) = result {
        println!("UP_REASON={}", reason.as_str());
    }
    let code = result.map_or_else(Failure::exit_code, |()| 0);
    println!("UP_RESULT={code}");
    ExitCode::from(code)
}

/// Validate private enrollment input and keep the local install under rollback until active.
fn run_helper_inner(server_input: &str, private_input: &mut dyn Read) -> Result<(), Failure> {
    let machine = Machine::this();
    if !machine.is_root {
        return Err(Failure::Refused(JoinRefusalReason::HelperNotRoot));
    }
    // Before anything is done as root: this must be the program `up` was started from.
    check_image(private_input)?;
    let server = server_url(server_input)?;
    let origin = server_origin(&server)?;
    // The first four bytes say what `up` asks for: a join link's start frame keeps the pipe
    // open for the whole link (#801 L1); anything else is one private input read to its end.
    // They are read before a Mac's refresh below, because an installed Mac's re-join by link
    // must reach the link, not refresh the install (#876). So is the rest of the input: the
    // refresh sends none, and a settle check must not be taken for one.
    let mut marker = [0; 4];
    let mut marker_read = 0;
    while marker_read < marker.len() {
        match private_input.read(&mut marker[marker_read..]) {
            Ok(0) => break,
            Ok(read) => marker_read += read,
            Err(_) => return Err(Failure::Refused(JoinRefusalReason::HandoffInvalid)),
        }
    }
    if marker_read == marker.len() && marker == crate::up_link_helper::START {
        return link_flow::helper(&machine, &origin, private_input);
    }
    let mut input = Zeroizing::new(marker[..marker_read].to_vec());
    private_input
        .take((MAX_HANDOFF_BYTES + 1 - marker_read) as u64)
        .read_to_end(&mut input)
        .map_err(|_| Failure::Refused(JoinRefusalReason::HandoffInvalid))?;
    if let Some(start_over) = input
        .strip_prefix(SETTLE_CHECK_REQUEST)
        .and_then(|rest| match rest {
            [0] => Some(false),
            [1] => Some(true),
            _ => None,
        })
    {
        if link_flow::settle_check(&machine, &origin, start_over)? {
            println!("{SETTLED_INSTALLED_MARKER}");
        }
        return Ok(());
    }
    // A Mac's refresh of an existing install comes after the settle check, which reconciles
    // a half install first: that install's receipt would read as an existing one (#876).
    #[cfg(target_os = "macos")]
    {
        let executable =
            env::current_exe().map_err(|_| Failure::Refused(JoinRefusalReason::LocalExecutable))?;
        match macos::refresh_existing_as_root(&executable) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) => {
                eprintln!("{error}");
                return Err(Failure::Partial);
            }
        }
    }
    if input.as_slice() == INSTALL_CHECK_REQUEST {
        install_preflight(&machine)?;
        return Ok(());
    }
    let handoff = read_handoff(&mut input.as_slice())?;
    install_handoff(&machine, &origin, handoff, None)
}

/// Install from an approved handoff as root, keeping the local install under rollback until
/// the service is active. A join link's accepted roster (`settle`) is pinned into the agent's
/// folder right before the service first starts, and taken back if that start fails
/// (`up_link_helper::activate_settled`).
fn install_handoff(
    machine: &Machine,
    origin: &str,
    handoff: Handoff,
    settle: Option<crate::up_link_helper::Settle>,
) -> Result<(), Failure> {
    #[cfg(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    ))]
    let agent_policy = match agent_host_firewall_policy(&handoff.admin_rules) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("infraternal up host firewall: {error}");
            return Err(Failure::HostFirewall);
        }
    };
    // Resolved again as root: the caller's check proves nothing to this process.
    // After the handoff is read (the caller's write must not fail on a closed
    // pipe) and before enrollment, so a refusal leaves no half-joined machine.
    #[cfg(target_os = "linux")]
    let systemctl = machine
        .tool(&machine.systemctl, Failure::NoSystemd)
        .map_err(|_| Failure::Failed)?;
    // Authoritative for tools the ordinary account could not see (#713).
    #[cfg(target_os = "linux")]
    require_system_tools(machine)?;
    let mut invitation = ApprovedInvitation(
        serde_json::from_slice(&handoff.invitation)
            .map_err(|_| Failure::Refused(JoinRefusalReason::HandoffInvalid))?,
        #[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
        false,
    );
    validate_invitation(&invitation.0, origin, None, JoinMode::System)?;
    if crate::remote::key_digest_from_pkcs8(&handoff.key_pkcs8).ok() != Some(handoff.key_digest) {
        return Err(Failure::Refused(JoinRefusalReason::HandoffInvalid));
    }
    let host = invitation.0.host_id;
    invitation.wipe();
    #[cfg(target_os = "linux")]
    let accepted = install_preflight(machine)?;
    #[cfg(target_os = "macos")]
    install_preflight(machine)?;
    let join_url = format!("{origin}/remote/join");
    let (result, signal) = termination::scope(|cancelled| async move {
        let result = async {
            cancelled.check().map_err(|_| Failure::Failed)?;
            println!("UP_STAGE=installation");
            #[cfg(target_os = "linux")]
            let install = install::Install::begin_accepted(accepted, &systemctl);
            // A join link's install journals what it creates beside the settle marker, so the
            // next `up` can remove what a crash leaves (`up_link_helper::mac_install`, #876).
            #[cfg(target_os = "macos")]
            let install = macos::Install::begin(
                settle
                    .as_ref()
                    .map(|settle| (settle.join_folder(), settle.offer_digest())),
            );
            let install = install
                .map_err(|error| {
                    eprintln!("{error}");
                    Failure::LocalState
                })?
                .interrupt_on(cancelled.flag());
            #[cfg(all(
                target_os = "linux",
                any(feature = "plugin-mesh", feature = "plugin-server")
            ))]
            let install = install
                .with_host_firewall_policy(agent_policy)
                .map_err(|error| {
                    eprintln!("{error}");
                    Failure::HostFirewall
                })?;
            let mut install = install;
            // The Linux installer copies the binary while the server issues the
            // certificate: neither needs the other, and each takes a large part of
            // the time between the approval and the service start (#580).
            #[cfg(target_os = "linux")]
            let copy = {
                let pending = install
                    .stage_image(Path::new(RUNNING_IMAGE))
                    .map_err(|error| {
                        eprintln!("{error}");
                        Failure::LocalState
                    })?;
                tokio::task::spawn_blocking(move || pending.copy())
            };
            println!("UP_STAGE=enrollment");
            let joined = cancelled
                .during(crate::remote::join_with_key(
                    &join_url,
                    Path::new(SERVICE_DATA),
                    &handoff.invitation,
                    &handoff.key_pkcs8,
                ))
                .await;
            // Reap the local copy even after cancellation so rollback never races
            // a writer still holding the staging file.
            #[cfg(target_os = "linux")]
            let copied = copy.await;
            joined
                .map_err(|_| Failure::Failed)?
                .map_err(|error| map_remote_failure(&error))?;
            // From here the server lists this machine, so a failure removes that record
            // while the installer still holds the key that may ask for it (#713).
            // Not when a failed start left the service running with the keys in place
            // (#901), or the join's undo refused and the installer was held with the keys in
            // place (#801 L1): that record is what the next `up` recovers into.
            #[cfg(target_os = "linux")]
            let mut kept = false;
            let finished: Result<(), Failure> = async {
                cancelled.check().map_err(|_| Failure::Failed)?;
                #[cfg(target_os = "linux")]
                let activation = crate::up_link_helper::activate_settled(
                    settle.as_ref(),
                    Path::new(SERVICE_DATA),
                    &mut install,
                    |install| {
                        copied
                            .map_err(io::Error::other)
                            .and_then(|image| install.activate_copied(image?))
                    },
                    install::Install::quiesce,
                    install::Install::hold,
                );
                #[cfg(target_os = "linux")]
                {
                    kept = activation.as_ref().is_err_and(|error| {
                        install::service_still_running(error)
                            || crate::up_link_helper::kept_for_next_up(error)
                    });
                }
                // The Mac node keeps its key in the machine state folder, not beside the
                // identity, so the join's key is moved there (`Settle::with_mesh_state`).
                #[cfg(target_os = "macos")]
                let settle = settle.map(|settle| {
                    settle.with_mesh_state(Path::new(
                        infraternal_plugin_mesh::macos_service::MACHINE_STATE,
                    ))
                });
                #[cfg(target_os = "macos")]
                let activation = crate::up_link_helper::activate_settled(
                    settle.as_ref(),
                    Path::new(SERVICE_DATA),
                    &mut install,
                    |install| {
                        // The file this helper runs, which `check_image` matched to `up`'s
                        // start frame, from wherever it is now (#876, #901).
                        let image = own_image()?;
                        let source = macos::set_aside::held_path(image)?;
                        let metadata = image.metadata()?;
                        install.activate(&source, (metadata.dev(), metadata.ino()), host)
                    },
                    macos::Install::quiesce,
                    macos::Install::hold,
                );
                activation.map_err(|error| activation_failure(&error))
            }
            .await;
            #[cfg(target_os = "linux")]
            let finished = if kept {
                finished
            } else {
                settle_join(finished, Path::new(SERVICE_DATA), host).await
            };
            finished
        }
        .await;
        (result, cancelled.received())
    })
    .map_err(|error| {
        eprintln!("{error}");
        Failure::Failed
    })?;
    if let Some(signal) = signal {
        // Sudo may have owned the foreground terminal. Preserve the install result and
        // terminate by the signal so the unprivileged caller also notices Ctrl-C.
        println!(
            "UP_RESULT={}",
            result.map_or_else(Failure::exit_code, |()| 0)
        );
        infraternal_shim::exit_by_signal(signal);
    }
    result
}

/// What a failed activation means for the person. A join that must start over is that typed
/// refusal, whose words `up` prints with the server's address (#901); anything else
/// is printed here and is a partial install.
fn activation_failure(error: &io::Error) -> Failure {
    if crate::up_link_helper::must_start_over(error) {
        return Failure::Link(crate::up_link::LinkRefusal::StartOver);
    }
    // `activate_settled` has already said why and that the keys stay.
    #[cfg(target_os = "linux")]
    if install::service_still_running(error) || crate::up_link_helper::kept_for_next_up(error) {
        return Failure::Partial;
    }
    #[cfg(target_os = "macos")]
    if macos::service_still_running(error) || crate::up_link_helper::kept_for_next_up(error) {
        return Failure::Partial;
    }
    eprintln!("{error}");
    Failure::Partial
}

/// The server origin given to `up`: HTTPS only, with nothing after the host and port.
fn server_url(input: &str) -> Result<Url, Failure> {
    let server = Url::parse(input).map_err(|_| Failure::InvalidServer)?;
    if server.scheme() != "https"
        || server.host_str().is_none()
        || !server.username().is_empty()
        || server.password().is_some()
        || server.query().is_some()
        || server.fragment().is_some()
        || server.path() != "/"
    {
        return Err(Failure::InvalidServer);
    }
    Ok(server)
}

/// The server's origin in the join link's canonical form (`join_link::canonical_origin`): no
/// default port, no trailing DNS dot. `up` names, compares and records the server in this one
/// form, the same one `server init` writes into a join link, so `https://example.org.` and
/// `https://example.org` are one server everywhere (#901).
fn server_origin(server: &Url) -> Result<String, Failure> {
    infraternal_roster::join_link::canonical_origin(server.as_str())
        .map_err(|_| Failure::InvalidServer)
}

/// Whether a stored origin and a requested one name the same server once both are in the join
/// link's canonical form ([`server_origin`]'s), so `https://example.org.` and
/// `https://example.org` match whichever side has the dot (#901). A stored
/// value that does not parse is compared as it is, so it never matches a canonical one by
/// accident.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn same_server(stored: &str, requested: &str) -> bool {
    let canonical = |origin: &str| {
        infraternal_roster::join_link::canonical_origin(origin)
            .unwrap_or_else(|_| origin.to_owned())
    };
    canonical(stored) == canonical(requested)
}

/// Pass on how a join ended. When its service never started, first remove the server's
/// record, signed with the identity under `data`, and say which of the two happened (#713).
#[cfg(target_os = "linux")]
pub(crate) async fn settle_join<E>(
    finished: Result<(), E>,
    data: &Path,
    host: uuid::Uuid,
) -> Result<(), E> {
    if finished.is_err() {
        let host = host.simple().to_string();
        if crate::remote::retire_unfinished_install(data, &host).await {
            eprintln!(
                "{}",
                crate::cli::output::stderr_status(
                    infraternal_plugin_api::present::Glyph::Done,
                    "Removed this host from the server."
                )
            );
        } else {
            eprintln!(
                "The server may still list this host. In the web app, open the command palette and choose Forget for it, or Remove host first if it shows offline."
            );
        }
    }
    finished
}

/// The kernel's host name, the one fact the owner reads on the approval page.
/// Not `$HOSTNAME`: shells keep it unexported, so every machine showed the
/// fallback name (#263, J134 P2-3).
fn local_hostname() -> String {
    let name =
        nix::unistd::gethostname().map_or_default(|name| name.to_string_lossy().into_owned());
    shown_hostname(&name)
}

/// Keep only the ASCII set the server accepts (`[A-Za-z0-9._-]`, at most 128).
fn shown_hostname(name: &str) -> String {
    let safe = name
        .chars()
        .take(128)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
                character
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches(|character| character == '-' || character == '.')
        .to_owned();
    if safe.is_empty() {
        if cfg!(target_os = "macos") {
            "mac-host"
        } else {
            "linux-host"
        }
        .to_owned()
    } else {
        safe
    }
}

/// Use the server inventory's hostname normalization for the join confirmation.
fn joined_message(hostname: &str) -> String {
    let name = infraternal_plugin_api::host_name::machine_name(hostname);
    let machine = name.as_deref().unwrap_or("This host");
    format!("{machine} joined the server.")
}

/// The device-approval request body for one fresh machine, built by the shared sign-in crate
/// from this join mode's wire text and execution uid.
#[cfg_attr(
    target_os = "linux",
    allow(
        dead_code,
        reason = "a Linux device joins by link (#801 L1); macOS and the tests still use it"
    )
)]
fn machine_start_body(
    host_id: uuid::Uuid,
    hostname: &str,
    key_fingerprint: &str,
    join: JoinMode,
) -> Result<Vec<u8>, Failure> {
    infraternal_sign_in::machine_start_body(
        host_id,
        hostname,
        key_fingerprint,
        join.wire_mode(),
        join.invitation().1,
    )
    .map_err(|_| Failure::Failed)
}

/// The first sixteen fingerprint characters in groups of four, as the browser shows them.
fn machine_key_short(fingerprint: &str) -> Option<String> {
    let encoded = fingerprint.strip_prefix("SHA256:")?;
    if encoded.len() < 16 || !encoded.is_ascii() {
        return None;
    }
    let first = &encoded[..16];
    Some(
        first
            .as_bytes()
            .chunks(4)
            .map(|chunk| std::str::from_utf8(chunk).ok())
            .collect::<Option<Vec<_>>>()?
            .join(" "),
    )
}

/// Draw the same terminal QR used for other browser approval links.
#[cfg_attr(
    target_os = "linux",
    allow(
        dead_code,
        reason = "a Linux device joins by link (#801 L1); macOS and the tests still use it"
    )
)]
fn approval_qr(link: &str) -> Result<String, Failure> {
    crate::sign_in::terminal_qr(link).ok_or(Failure::Failed)
}

/// Whether the stream the approval code goes to (stderr under `--json`, else
/// stdout) is a terminal.
fn approval_display_is_terminal(json_output: bool) -> bool {
    if json_output {
        io::stderr().is_terminal()
    } else {
        io::stdout().is_terminal()
    }
}

/// D303 pending result for a run nobody can approve from: no key is prepared,
/// the server is not contacted, and no code exists to leak.
fn needs_terminal(origin: &str, json_output: bool) -> ExitCode {
    emit(
        CommandResult::new(
            "up",
            CommandState::Pending,
            "Approving this device needs a terminal; no join was started.",
            json!({ "server": origin }),
        )
        .with_next_step(format!(
            "Run infraternal up {origin} in a terminal, then approve the code it shows with your passkey."
        )),
        json_output,
        Exit::NotAllowed,
    )
}

/// The line that tells the person a stopped join left nothing behind, with the state mark.
fn nothing_installed() -> String {
    crate::cli::output::stderr_status(
        infraternal_plugin_api::present::Glyph::State,
        "No system service was installed.",
    )
}

/// Print the link and matching codes on the interactive stream used for approval.
#[cfg_attr(
    target_os = "linux",
    allow(
        dead_code,
        reason = "a Linux device joins by link (#801 L1); macOS and the tests still use it"
    )
)]
fn print_approval(
    json_output: bool,
    short_key: &str,
    user_code: &str,
    link: &str,
) -> Result<(), Failure> {
    use infraternal_plugin_api::present;
    let options =
        crate::cli::output::RenderOptions::detect(approval_display_is_terminal(json_output));
    let qr = if options.terminal {
        let qr = approval_qr(link)?;
        if qr
            .lines()
            .next()
            .is_some_and(|row| row.chars().count() <= options.width)
        {
            if options.color == present::ColorDepth::None {
                qr
            } else {
                // A light quiet zone lets the same code scan against light and dark themes.
                format!("\u{1b}[30;107m{qr}\u{1b}[0m")
            }
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    // "Host key", never "machine": a computer a person manages is a host (J1958).
    let approval = crate::cli::output::render_approval(
        "Open this link to approve the host with your passkey.",
        link,
        &[
            ("Code", user_code.to_owned()),
            ("Host key", short_key.to_owned()),
        ],
        options,
    );
    let out = format!("{approval}\n{qr}\n\n");
    let write = |stream: &mut dyn Write| {
        stream
            .write_all(out.as_bytes())
            .and_then(|()| stream.flush())
    };
    if json_output {
        write(&mut io::stderr().lock())
    } else {
        write(&mut io::stdout().lock())
    }
    .map_err(|_| Failure::Runtime)
}

/// Start machine approval and check the server returned the expected capability shapes.
async fn start_approval(server: &Url, body: &[u8]) -> Result<DeviceApproval, Failure> {
    let response = post_json(server, "/auth/device-start", body, None, REQUEST_TIMEOUT).await?;
    if response.status != StatusCode::OK {
        return Err(map_http_status(response.status));
    }
    let approval = parse_start_response(&response.body).map_err(|_| Failure::Failed)?;
    // This command also insists the capabilities are canonical base64url, which is
    // stricter than the shared character-set check; keep that behaviour.
    if !capability_has_shape(&approval.poll_token, 43)
        || !capability_has_shape(&approval.user_code, 16)
    {
        return Err(Failure::Failed);
    }
    Ok(approval)
}

/// The longest `/healthz` reply [`check_server`] reads.
const HEALTH_BYTES: usize = 1024;

/// Make sure an infraternal server answers at `server` before anything is asked for or
/// installed (#802).
///
/// `up` used to ask for the administrator password and install the mesh helper first, and
/// only then learn that the address was wrong, which ended in a rollback. Now one bounded
/// `/healthz` request over the join's own TLS path decides it up front: a network failure or
/// timeout is [`Failure::Unreachable`], a certificate that cannot be trusted is
/// [`Failure::Certificate`], and any other answer is judged by [`health_answer`]. The
/// macOS app's address check uses the same request.
async fn check_server(server: &Url) -> Result<(), Failure> {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(answer) = TEST_SERVER_CHECK.get() {
        return answer;
    }
    let reply = match tokio::time::timeout(
        REQUEST_TIMEOUT,
        crate::remote::get_health(server, HEALTH_BYTES),
    )
    .await
    {
        Ok(Ok(reply)) => reply,
        Ok(Err(crate::remote::ClientFailure::TlsHandshake)) => return Err(Failure::Certificate),
        Ok(Err(_)) | Err(_) => return Err(Failure::Unreachable),
    };
    health_answer(reply.status, &reply.body)
}

/// Judge a `/healthz` reply: `200 {"status":"ok"}` is a ready infraternal server.
///
/// `503 {"status":"unavailable"}` is an infraternal server that cannot serve yet (its
/// database is not ready), which a person handles like an unreachable one: try again later.
/// Anything else, such as another web site's page or a 404, is not an infraternal server.
fn health_answer(status: StatusCode, body: &[u8]) -> Result<(), Failure> {
    let state = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|body| body.get("status")?.as_str().map(str::to_owned));
    match (status, state.as_deref()) {
        (StatusCode::OK, Some("ok")) => Ok(()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("unavailable")) => Err(Failure::Unreachable),
        _ => Err(Failure::NotInfraternal),
    }
}

/// Redeem as soon as approval arrives and retain the old cadence on polling-only servers.
async fn wait_for_approval(
    server: &Url,
    approval: &DeviceApproval,
    host_id: uuid::Uuid,
    origin: &str,
    join: JoinMode,
    retirement_hint: Option<&str>,
) -> Result<ApprovedInvitation, Failure> {
    let deadline = Instant::now() + approval.lifetime;
    let body = Zeroizing::new(
        serde_json::to_vec(&DeviceRedeemRequest {
            token: &approval.poll_token,
        })
        .map_err(|_| Failure::Failed)?,
    );
    let mut next = Instant::now();
    loop {
        tokio::time::sleep_until(next.min(deadline)).await;
        let started = Instant::now();
        let remaining = deadline.saturating_duration_since(started);
        if remaining.is_zero() {
            return Err(Failure::Expired);
        }
        next = started + POLL_INTERVAL;
        // Older servers ignore Prefer and respond immediately; new servers
        // spend the same interval waiting, with the usual request I/O budget.
        let response = match post_json(
            server,
            "/auth/device-redeem",
            &body,
            Some(retirement_hint.unwrap_or("wait=10")),
            remaining.min(POLL_INTERVAL + REQUEST_TIMEOUT),
        )
        .await
        {
            Ok(response) => response,
            Err(Failure::Unreachable) => continue,
            Err(failure) => return Err(failure),
        };
        match response.status {
            StatusCode::OK => {
                let invitation = ApprovedInvitation(
                    serde_json::from_slice(&response.body).map_err(|_| Failure::Failed)?,
                    #[cfg(all(target_os = "linux", feature = "plugin-ssh"))]
                    response.retirement_authorized,
                );
                validate_invitation(&invitation.0, origin, Some(host_id), join)?;
                return Ok(invitation);
            }
            StatusCode::UNAUTHORIZED => {
                if let Some(reason) = response.join_reason {
                    return Err(Failure::Refused(reason));
                }
            }
            StatusCode::TOO_MANY_REQUESTS => {
                let delay = response
                    .retry_after
                    .unwrap_or(POLL_INTERVAL)
                    .max(Duration::from_secs(1))
                    .min(remaining);
                next = Instant::now() + delay;
            }
            status if status.is_server_error() => {
                if let Some(failure) = server_error_redeem_failure(response.join_reason) {
                    return Err(failure);
                }
            }
            status => {
                return Err(response
                    .join_reason
                    .map_or_else(|| map_http_status(status), Failure::Refused));
            }
        }
    }
}

/// Apply the caller's timeout to the shared, bounded JSON transport.
async fn post_json(
    server: &Url,
    path: &'static str,
    body: &[u8],
    preference: Option<&str>,
    timeout: Duration,
) -> Result<crate::remote::ClientResponse, Failure> {
    let mut request_started = false;
    match tokio::time::timeout(
        timeout,
        crate::remote::post_json(
            server,
            path,
            bytes::Bytes::copy_from_slice(body),
            None,
            MAX_RESPONSE_BYTES,
            &mut request_started,
            preference,
        ),
    )
    .await
    {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(_)) | Err(_) => Err(Failure::Unreachable),
    }
}

/// Decide whether a 5xx `/auth/device-redeem` reply is a permanent refusal (#669 P2-4).
///
/// `RemoteUnavailable` means remote enrollment is not configured on the server, so
/// continuing to poll until code expiry would hide the real cause behind a timeout.
/// Transient server errors and headerless 5xx replies keep retrying until the deadline.
const fn server_error_redeem_failure(join_reason: Option<JoinRefusalReason>) -> Option<Failure> {
    match join_reason {
        Some(JoinRefusalReason::RemoteUnavailable) => {
            Some(Failure::Refused(JoinRefusalReason::RemoteUnavailable))
        }
        _ => None,
    }
}

fn map_http_status(status: StatusCode) -> Failure {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Failure::Permission,
        StatusCode::NOT_FOUND => Failure::Unsupported,
        StatusCode::TOO_MANY_REQUESTS => Failure::Throttled,
        status if status.is_server_error() => Failure::Unreachable,
        _ => Failure::Failed,
    }
}

/// Check an approved invitation before anything is installed: a well-formed token, this
/// server's origin, the join mode and execution uid that were requested, and (when known)
/// the host id this run asked for.
fn validate_invitation(
    invitation: &JoinInvitation,
    origin: &str,
    host_id: Option<uuid::Uuid>,
    join: JoinMode,
) -> Result<(), Failure> {
    let token_ok = capability_has_shape(&invitation.token, 43);
    let (mode, execution_uid) = join.invitation();
    if !token_ok
        || invitation.public_origin != origin
        || invitation.mode != mode
        || invitation.execution_uid != execution_uid
        || host_id.is_some_and(|expected| invitation.host_id != expected)
    {
        return Err(Failure::Refused(JoinRefusalReason::InvitationMismatch));
    }
    Ok(())
}

fn capability_has_shape(value: &str, length: usize) -> bool {
    value.len() == length
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|decoded| URL_SAFE_NO_PAD.encode(decoded) == value)
}

fn encode_handoff(
    invitation: &JoinInvitation,
    key_pkcs8: &[u8],
    key_digest: &[u8; 32],
    admin_rules: &[String],
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let invitation = Zeroizing::new(serde_json::to_vec(invitation).map_err(|_| Failure::Failed)?);
    let admin_rules = Zeroizing::new(serde_json::to_vec(admin_rules).map_err(|_| Failure::Failed)?);
    if invitation.is_empty()
        || invitation.len() > MAX_INVITATION_BYTES
        || key_pkcs8.is_empty()
        || key_pkcs8.len() > MAX_KEY_BYTES
        || admin_rules.len() > MAX_HOST_FIREWALL_RULES * (MAX_HOST_FIREWALL_RULE_BYTES + 3)
    {
        return Err(Failure::Failed);
    }
    let invitation_len = u32::try_from(invitation.len()).map_err(|_| Failure::Failed)?;
    let key_len = u32::try_from(key_pkcs8.len()).map_err(|_| Failure::Failed)?;
    let admin_rules_len = u32::try_from(admin_rules.len()).map_err(|_| Failure::Failed)?;
    let mut payload = Zeroizing::new(Vec::with_capacity(
        16 + invitation.len() + key_pkcs8.len() + key_digest.len() + admin_rules.len(),
    ));
    payload.extend_from_slice(b"UPJ2");
    payload.extend_from_slice(&invitation_len.to_be_bytes());
    payload.extend_from_slice(&invitation);
    payload.extend_from_slice(&key_len.to_be_bytes());
    payload.extend_from_slice(key_pkcs8);
    payload.extend_from_slice(key_digest);
    payload.extend_from_slice(&admin_rules_len.to_be_bytes());
    payload.extend_from_slice(&admin_rules);
    if payload.len() > MAX_HANDOFF_BYTES {
        return Err(Failure::Failed);
    }
    Ok(payload)
}

/// Read a bounded root-helper payload and reject truncated or trailing fields.
fn read_handoff(reader: &mut impl Read) -> Result<Handoff, Failure> {
    let invalid = || Failure::Refused(JoinRefusalReason::HandoffInvalid);
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .take((MAX_HANDOFF_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() > MAX_HANDOFF_BYTES || bytes.get(..4) != Some(&b"UPJ2"[..]) {
        return Err(invalid());
    }
    let mut offset = 4;
    let invitation_len = take_u32(&bytes, &mut offset)?;
    if invitation_len == 0 || invitation_len > MAX_INVITATION_BYTES {
        return Err(invalid());
    }
    let invitation = take_bytes(&bytes, &mut offset, invitation_len)?;
    let key_len = take_u32(&bytes, &mut offset)?;
    if key_len == 0 || key_len > MAX_KEY_BYTES {
        return Err(invalid());
    }
    let key_pkcs8 = take_bytes(&bytes, &mut offset, key_len)?;
    let digest_end = offset.checked_add(32).ok_or_else(invalid)?;
    let key_digest = bytes
        .get(offset..digest_end)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    offset = digest_end;
    let admin_rules_len = take_u32(&bytes, &mut offset)?;
    if admin_rules_len > MAX_HOST_FIREWALL_RULES * (MAX_HOST_FIREWALL_RULE_BYTES + 3) {
        return Err(invalid());
    }
    let admin_rules_bytes = take_bytes(&bytes, &mut offset, admin_rules_len)?;
    if offset != bytes.len() {
        return Err(invalid());
    }
    let admin_rules: Vec<String> =
        serde_json::from_slice(&admin_rules_bytes).map_err(|_| invalid())?;
    if admin_rules.len() > MAX_HOST_FIREWALL_RULES
        || admin_rules
            .iter()
            .any(|rule| rule.len() > MAX_HOST_FIREWALL_RULE_BYTES)
    {
        return Err(invalid());
    }
    Ok(Handoff {
        invitation,
        key_pkcs8,
        key_digest,
        admin_rules,
    })
}

/// Read a big-endian `u32` length prefix from the root-helper handoff buffer.
fn take_u32(bytes: &[u8], offset: &mut usize) -> Result<usize, Failure> {
    let invalid = || Failure::Refused(JoinRefusalReason::HandoffInvalid);
    let end = offset.checked_add(4).ok_or_else(invalid)?;
    let value: [u8; 4] = bytes
        .get(*offset..end)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    *offset = end;
    usize::try_from(u32::from_be_bytes(value)).map_err(|_| invalid())
}

/// Read `length` bytes from `bytes` starting at `offset` into a zeroizing buffer.
fn take_bytes(
    bytes: &[u8],
    offset: &mut usize,
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let invalid = || Failure::Refused(JoinRefusalReason::HandoffInvalid);
    let end = offset.checked_add(length).ok_or_else(invalid)?;
    let value = bytes.get(*offset..end).ok_or_else(invalid)?;
    *offset = end;
    Ok(Zeroizing::new(value.to_vec()))
}

/// Select the elevation explanation matching what this platform's `up` actually installs.
const fn system_elevation_prompt() -> ElevationPrompt {
    #[cfg(all(
        target_os = "linux",
        any(feature = "plugin-mesh", feature = "plugin-server")
    ))]
    {
        ElevationPrompt::LinuxSystemInstall {
            host_firewall: true,
        }
    }
    #[cfg(all(
        target_os = "linux",
        not(any(feature = "plugin-mesh", feature = "plugin-server"))
    ))]
    {
        ElevationPrompt::LinuxSystemInstall {
            host_firewall: false,
        }
    }
    #[cfg(target_os = "macos")]
    {
        ElevationPrompt::MacosSystemInstall
    }
}

/// The path of the program this run is, the one sudo is asked to run as root.
///
/// # Errors
/// [`JoinRefusalReason::LocalExecutable`] when the path cannot be read.
fn own_executable() -> Result<PathBuf, Failure> {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(path) = TEST_EXECUTABLE.with_borrow(Clone::clone) {
        return Ok(path);
    }
    // A Mac names the program as it was started, which may be through a link such as the
    // command in `/usr/local/bin`; the walk below and sudo need the file itself. Linux already
    // names the file.
    #[cfg(target_os = "macos")]
    let executable = env::current_exe().and_then(fs::canonicalize);
    #[cfg(not(target_os = "macos"))]
    let executable = env::current_exe();
    executable.map_err(|_| Failure::Refused(JoinRefusalReason::LocalExecutable))
}

/// The file this process runs, held open from its first use, on a Mac (#876).
///
/// A Mac has no `/proc/self/exe`, so the program is opened by the path it was started from
/// the first time it is needed: in `up` by [`trusted_image`] right after it checked that path,
/// and in the root helper by [`check_image`] before it does anything as root. From then on the
/// handle names the same file wherever it moves, and the helper installs this very file
/// (`macos::set_aside::held_path`). The printed commands that move an install aside name it
/// too, when it is inside what they move (`macos::manual`).
///
/// # Errors
/// This process's own program cannot be opened.
#[cfg(target_os = "macos")]
fn own_image() -> io::Result<&'static fs::File> {
    static IMAGE: std::sync::OnceLock<fs::File> = std::sync::OnceLock::new();
    if let Some(image) = IMAGE.get() {
        return Ok(image);
    }
    let image = fs::File::open(env::current_exe()?)?;
    Ok(IMAGE.get_or_init(|| image))
}

/// The device, inode and kind of the file this process runs, on Linux: `/proc/self/exe`.
///
/// # Errors
/// This process's own program cannot be read.
#[cfg(target_os = "linux")]
fn running_image() -> io::Result<fs::Metadata> {
    fs::metadata("/proc/self/exe")
}

/// The device, inode and kind of the file this process runs, on a Mac: [`own_image`]'s handle.
///
/// # Errors
/// This process's own program cannot be opened or read.
#[cfg(target_os = "macos")]
fn running_image() -> io::Result<fs::Metadata> {
    own_image()?.metadata()
}

/// The commands that save a fresh, verified copy of infraternal for the person: the way out
/// whenever `up` won't run, or is about to move, the program running now.
/// They run as the person, never with sudo, and are always printed joined by `&&`, so each
/// runs only when the one before it worked:
/// 1. a new folder only the person can open, under their home, with a name nobody chose
///    before (`mktemp -d`), so the copy never replaces anything already there;
/// 2. the documented installer, saved to a file there; `curl -f` fails on any error, where
///    `curl | sh` would hand `sh` nothing, which exits 0 and lets the next command run;
/// 3. a check that the installer isn't empty: an answer of 200 with no body saves an empty
///    file, which `sh` runs as nothing and exits 0;
/// 4. the installer, which checks the signed channel and the payload's checksum and fails
///    unless it saved the copy;
/// 5. a check that the copy is there, a regular file (not a link) that can run, so an
///    installer that exits 0 without saving one stops the list too.
///
/// Every command that stops a service or moves a file comes after these, so a download that
/// gives nothing to run leaves the install as it was.
///
/// The person runs the copy from that folder only, by the path [`fresh_copy_run`] prints.
/// Copying the refused program instead would trust a file `up` just found it couldn't trust,
/// and print a path from disk into a shell command, so `up` never does that.
#[cfg(target_os = "linux")]
pub(in crate::up) const FRESH_COPY_COMMANDS: [&str; 5] = [
    r#"fresh=$(mktemp -d "$HOME/infraternal.XXXXXX")"#,
    r#"curl -fsSL https://infraternal.com/install.sh -o "$fresh/install.sh""#,
    r#"test -s "$fresh/install.sh""#,
    r#"sh "$fresh/install.sh" --output "$fresh/infraternal""#,
    r#"test -f "$fresh/infraternal" && test ! -L "$fresh/infraternal" && test -x "$fresh/infraternal""#,
];

/// One printed command that stops the list unless no account but root's and the person's
/// can change the path in the shell variable `$start`, or any folder above it: it walks from
/// that path up to `/`, and each one must be root's or the person's, with no write bit for
/// group or others. The path must have no line break in it, checked first: `$(dirname …)`
/// drops trailing line breaks, so for a folder named `team` and a line break the walk
/// would check the folder `team` beside it instead. The walk names the path it stopped at.
#[cfg(target_os = "linux")]
macro_rules! trusted_walk {
    ($start:literal) => {
        concat!(
            "(p=$",
            $start,
            r#"; [ "$(printf '%s\n' "$p" | wc -l)" -eq 1 ] || { echo "The path $p has a line break in it, so these commands stop here." >&2; exit 1; }; no() { echo "Another account can change $p, so these commands stop here." >&2; exit 1; }; while :; do s=$(stat -c '%u %A' -- "$p") || exit 1; case "${s%% *}" in 0|"$(id -u)") ;; *) no ;; esac; case "${s#* }" in ?????w*|????????w*) no ;; esac; [ "$p" = / ] && exit 0; p=$(dirname -- "$p"); done)"#
        )
    };
}

/// The commands that take the place of [`FRESH_COPY_COMMANDS`] wherever the fresh copy then
/// runs with sudo (#801 L1), so root never runs a file another account could have swapped
/// in, and nothing is made, downloaded or run until the folder it lands in is shown safe:
/// 1. a stop when the home folder's path has a line break in it, before anything is made;
/// 2. the home folder's real path, with every link resolved, as `home`. A line break at its
///    end would be dropped by `$(…)`, so the command keeps one (`printf x`, then strips the
///    `x` and the one break `realpath` adds), and the walk refuses it;
/// 3. the walk (`trusted_walk!`) from that home up to `/`, before the new folder is made:
///    from here on no other account can rename anything on the way, so nothing can redirect
///    what is made in it;
/// 4. the new folder, made by `mktemp -d` in that home, as `fresh`;
/// 5. a check that `fresh` is the folder `mktemp` made: `$home/infraternal.` and six letters
///    or digits, its own real path (so not a link), and empty (so the download overwrites
///    nothing): `ls -A` must succeed and list nothing, read with an `x` after it, since
///    `$(…)` drops trailing line breaks and an entry named only line breaks would list as
///    nothing, and a failed `ls` prints nothing too. Its `||` sits inside braces: `&&` and `||` bind alike from the left, so
///    unbraced it would run whenever any earlier command failed;
/// 6. the walk from that folder, which `mktemp` made only the person's;
/// 7. the download, the installer and their checks ([`FRESH_COPY_COMMANDS`]' others);
/// 8. the copy's real path as `copy`, which must be `$fresh/infraternal` itself: a copy
///    reached through a link stops the list;
/// 9. the walk again, from the copy itself, just before sudo runs it.
///
/// Every later command, and the path the person is told to run ([`TRUSTED_COPY_RUN`]), is
/// `$copy`, the absolute path checked here, never `$HOME` again: a home reached through a
/// link the person changes later would name another program.
///
/// Once the walks hold, only root or the person can change anything on that path, and the
/// person could already change what their own `sudo` runs: the same rule `up` holds its own
/// program to before it asks sudo to run it ([`trusted_image`]). A walk that refuses names
/// the path, and nothing after it runs.
///
/// Rejected: root copying the fresh copy into a folder of root's (`sudo mktemp -d`) and
/// running it from there, since the copy would read the same path an ancestor's rename can
/// swap, so root would copy whatever was there; running the download and the installer as
/// root, which would run the saved installer script as root; and refusing a home reached
/// through a link, which would stop every person whose home is one, while the walk of the
/// resolved path already covers what the link leads to.
#[cfg(target_os = "linux")]
pub(in crate::up) const TRUSTED_COPY_COMMANDS: [&str; 12] = [
    r#"[ "$(printf '%s\n' "$HOME" | wc -l)" -eq 1 ] || { echo "The path of your home folder has a line break in it, so these commands stop here." >&2; false; }"#,
    r#"home=$(realpath -e -- "$HOME" && printf x) && home=${home%?x}"#,
    trusted_walk!("home"),
    r#"fresh=$(mktemp -d "$home/infraternal.XXXXXX")"#,
    r#"{ { case "$fresh" in "$home"/infraternal.[[:alnum:]][[:alnum:]][[:alnum:]][[:alnum:]][[:alnum:]][[:alnum:]]) ;; *) false ;; esac && [ "$(realpath -e -- "$fresh")" = "$fresh" ] && listed=$(ls -A -- "$fresh" && echo x) && [ "$listed" = x ]; } || { echo "The new folder $fresh is not an empty folder mktemp made in $home, so these commands stop here." >&2; false; }; }"#,
    trusted_walk!("fresh"),
    FRESH_COPY_COMMANDS[1],
    FRESH_COPY_COMMANDS[2],
    FRESH_COPY_COMMANDS[3],
    FRESH_COPY_COMMANDS[4],
    r#"copy=$(realpath -e -- "$fresh/infraternal") && { [ "$copy" = "$fresh/infraternal" ] || { echo "The fresh copy leads somewhere else than $fresh/infraternal, so these commands stop here." >&2; false; }; }"#,
    trusted_walk!("copy"),
];

/// The last command after [`TRUSTED_COPY_COMMANDS`] where the person runs `up` themselves
/// next (the preflight's way out): it prints the checked copy's absolute path, `$copy`, as
/// one shell word in single quotes, any single quote in it written `'\''`, so the person can
/// paste it whatever their home's real path holds. It never prints `$HOME`: a home reached
/// through a link can be repointed before the person runs it.
#[cfg(target_os = "linux")]
pub(in crate::up) const TRUSTED_COPY_RUN: &str = r#"printf 'Now run %s up with the same options.\n' "'$(printf '%s' "$copy" | sed "s/'/'\\\\''/g")'""#;

/// The last command after [`FRESH_COPY_COMMANDS`] and anything chained after them: it prints
/// what to run, so the person sees a path to run only when every command before it worked.
/// `start_over` adds `--start-over` to that line.
///
/// The path it prints is one shell word the person can paste as it is, whatever their home
/// folder's name holds (a space, a quote, a `$`): `"$HOME/<folder>/infraternal"`, in double
/// quotes, with `$HOME` left for their shell to fill in and only the folder's name filled in
/// here. That name is the one `mktemp` made from `infraternal.XXXXXX`, letters and digits
/// only, so nothing in it is shell syntax.
#[cfg(target_os = "linux")]
pub(in crate::up) fn fresh_copy_run(start_over: bool) -> &'static str {
    if start_over {
        r#"printf 'Now run "$HOME/%s/infraternal" up with the same options and --start-over.\n' "${fresh##*/}""#
    } else {
        r#"printf 'Now run "$HOME/%s/infraternal" up with the same options.\n' "${fresh##*/}""#
    }
}

/// `commands` as one shell command list a person can paste: one per line, joined by `&&`,
/// so the list stops at the first command that fails. Each line starts with two spaces.
#[cfg(target_os = "linux")]
pub(in crate::up) fn chained<S: AsRef<str>>(commands: &[S]) -> String {
    commands
        .iter()
        .map(|command| format!("  {}", command.as_ref()))
        .collect::<Vec<_>>()
        .join(" &&\n")
}

/// [`FRESH_COPY_COMMANDS`] when the installer can get a fresh copy on this device, else
/// `None`: the one gate every printed way out asks before it prints them (the untrusted
/// program's step, the D545 manual steps, the installed start-over and the preflight's
/// refusal of a finished install). The installer's `--output` gives a copy only on x86-64
/// Linux (`scripts/release/install.sh`, #1014), so on any other device the commands would stop
/// at the installer with nothing to run, and each way out says what works there instead:
/// [`ADD_DEVICE_INSTEAD`], after an uninstall with the device's own program when an install
/// is there.
#[cfg(target_os = "linux")]
pub(in crate::up) fn fresh_copy_commands() -> Option<[&'static str; 5]> {
    // Tests take x86-64 unless they set another, so the fresh-copy tests read the same on
    // every runner (build-std is aarch64).
    #[cfg(test)]
    let arch = TEST_ARCH.get().unwrap_or("x86_64");
    #[cfg(not(test))]
    let arch = std::env::consts::ARCH;
    (arch == "x86_64").then_some(FRESH_COPY_COMMANDS)
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// Tests only: the architecture [`fresh_copy_commands`] takes this device to have, on
    /// this thread; `None` is x86-64, whatever the runner is.
    pub(in crate::up) static TEST_ARCH: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

/// What to do instead of getting a fresh copy where the installer gives none
/// ([`fresh_copy_commands`]): the app's Add device installs the build for the device's own
/// architecture over SSH (`infraternal_plugin_ssh::release_check::direct_download`).
#[cfg(target_os = "linux")]
pub(in crate::up) const ADD_DEVICE_INSTEAD: &str = "Add this device from Devices in the app instead, which installs the build for this device: up can get a fresh copy of infraternal only on x86-64 Linux.";

/// The way out for an installed device where the installer gives no fresh copy
/// ([`fresh_copy_commands`]): the uninstall with the device's own program, which is still on
/// `PATH` when it runs, then Add device in the app.
#[cfg(target_os = "linux")]
const UNINSTALL_THEN_ADD_DEVICE: &str = "up can get a fresh copy of infraternal only on x86-64 Linux, so to join this device again as a new device, run this command, which uninstalls this install with its own program, then add the device from Devices in the app:\n  sudo infraternal uninstall --system";

/// The way out [`trusted_image`] prints: [`FRESH_COPY_COMMANDS`], then [`fresh_copy_run`], or
/// [`ADD_DEVICE_INSTEAD`] where the installer gives no copy ([`fresh_copy_commands`]).
/// Not `/usr/local/bin`: the install's preflight refuses an `infraternal` there that isn't its
/// own link, so that step would be refused again when followed (D545).
#[cfg(target_os = "linux")]
fn fresh_copy_step() -> String {
    let Some(fresh) = fresh_copy_commands() else {
        return ADD_DEVICE_INSTEAD.to_owned();
    };
    let mut commands = fresh.to_vec();
    commands.push(fresh_copy_run(false));
    format!(
        "Get a fresh copy, which the installer checks, in a new folder only you can open. These commands stop at the first one that fails, and the last one says what to run:\n{}",
        chained(&commands)
    )
}

/// The next step after [`installed_start_over_steps`] printed the way out above the result.
const INSTALLED_STEPS_NEXT: &str =
    "To join it again as a new device, run the commands printed above.";

/// The way out for `--start-over` on a device that already has an install
/// ([`LinkRefusal::InstalledStartOver`](crate::up_link::LinkRefusal::InstalledStartOver),
/// #801 L1): one list a person pastes whole, which gets a fresh copy where no other account
/// can change it ([`TRUSTED_COPY_COMMANDS`]), uninstalls this install with that copy, then
/// joins with it.
/// `address` is the server as [`command_address`] prints it, one shell word.
///
/// The uninstall removes `/usr/local/bin/infraternal` and the program it points to, so after
/// it no `infraternal` is left on `PATH` for a shell to find: both later commands run the
/// fresh copy by its path, the one [`TRUSTED_COPY_COMMANDS`] checked no other account can
/// change. The commands are joined by `&&`, so a download that gives nothing to run, or a
/// copy another account could swap, stops the list before the uninstall, and a failed
/// uninstall stops it before the join.
#[cfg(target_os = "linux")]
fn installed_start_over_steps(address: &str) -> String {
    if fresh_copy_commands().is_none() {
        return UNINSTALL_THEN_ADD_DEVICE.to_owned();
    }
    let mut commands = Vec::from(TRUSTED_COPY_COMMANDS.map(str::to_owned));
    commands.push(r#"sudo "$copy" uninstall --system"#.to_owned());
    commands.push(format!(r#"sudo "$copy" up {address}"#));
    format!(
        "These commands make a new folder only you can open, check that no other account can change it, get a fresh copy there, which the installer checks, check the copy the same way, uninstall this install with that copy, then join with it as a new device. They stop at the first one that fails:\n{}",
        chained(&commands)
    )
}

/// The way out the install's preflight prints when it finds a finished install it wasn't
/// asked to replace (#801 L1): the same list as [`installed_start_over_steps`] up to the
/// uninstall through the fresh copy ([`TRUSTED_COPY_COMMANDS`] first), then
/// [`TRUSTED_COPY_RUN`] instead of the join. The person runs that `up` as themselves, and it
/// checks its own program before it asks sudo ([`trusted_image`]). The
/// preflight doesn't know the server's address, so the last command prints the fresh copy's
/// checked absolute path, to run `up` with the same options. Nothing in the list names `infraternal` on
/// `PATH`, which the uninstall removes.
#[cfg(target_os = "linux")]
pub(in crate::up) fn installed_preflight_steps() -> String {
    if fresh_copy_commands().is_none() {
        return format!(
            "This device already has a finished infraternal up install, so up changed nothing. {UNINSTALL_THEN_ADD_DEVICE}"
        );
    }
    let mut commands = Vec::from(TRUSTED_COPY_COMMANDS.map(str::to_owned));
    commands.push(r#"sudo "$copy" uninstall --system"#.to_owned());
    commands.push(TRUSTED_COPY_RUN.to_owned());
    format!(
        "This device already has a finished infraternal up install, so up changed nothing. To join it again as a new device, run these commands. They make a new folder only you can open, check that no other account can change it, get a fresh copy there, which the installer checks, check the copy the same way, then uninstall this install with that copy. They stop at the first one that fails, and the last one says what to run:\n{}",
        chained(&commands)
    )
}

/// The commands `up` prints to standard error above the result for `failure` at `server`:
/// [`installed_start_over_steps`] when an installed device asked to start over and the
/// server's address can stand in a command ([`command_address`]). `None` for every other
/// failure, and the result's next step says what to do instead.
fn printed_steps(failure: Failure, server: &str) -> Option<String> {
    match failure {
        Failure::Link(crate::up_link::LinkRefusal::InstalledStartOver) => {
            Some(installed_start_over_steps(&command_address(server)?))
        }
        _ => None,
    }
}

/// [`installed_start_over_steps`] on a Mac (#876, #801 L1): one list a person pastes whole,
/// which saves the installer in a new folder only they can open and checks it isn't empty,
/// uninstalls this install, then runs the installer with the join link's address
/// (`--join <address> --root`). The installer checks the download's signature and
/// notarization and runs `up` for this Mac's system mode itself. `address` is the server as
/// [`command_address`] prints it, one shell word.
///
/// The Mac's installer saves no copy of the program to run before the uninstall (its
/// `--output` is Linux-only), so the download is checked only when its last command runs,
/// after the uninstall. That order is accepted for this release (the orch on #876; D544 keeps
/// a Mac's link joins out of it): the uninstall touches nothing the installer needs, so when
/// the last command fails, running it again recovers, and the text says so. The `infraternal`
/// on `PATH` is still this install's when the uninstall runs, and nothing after it names it.
#[cfg(target_os = "macos")]
fn installed_start_over_steps(address: &str) -> String {
    let commands = [
        macos::manual::REINSTALL_COMMANDS[0].to_owned(),
        macos::manual::REINSTALL_COMMANDS[1].to_owned(),
        r#"test -s "$fresh/install.sh""#.to_owned(),
        "sudo infraternal uninstall --system".to_owned(),
        format!(r#"sh "$fresh/install.sh" --join {address} --root"#),
    ];
    format!(
        "These commands save the installer in a new folder only you can open, uninstall this install, then run the installer, which checks the download and joins this Mac as a new device. They stop at the first one that fails. If only the last one fails, nothing is lost: run that line again in the same terminal.\n{}",
        macos::manual::chained(&commands)
    )
}

/// [`fresh_copy_step`] on a Mac (#876, #901): the installer
/// commands (`macos::manual::REINSTALL_COMMANDS`), joined by `&&`, which save the installer to
/// a new folder only the person can open, and run it; it checks the download's signature and
/// notarization and runs `up` for this Mac's system mode itself. Nothing of the refused
/// program is copied or named in a command. The framing is Linux's.
#[cfg(target_os = "macos")]
fn fresh_copy_step() -> String {
    format!(
        "Get a fresh copy, which the installer checks, in a new folder only you can open. These commands stop at the first one that fails, and the last one runs up for you:\n{}",
        macos::manual::chained(&macos::manual::REINSTALL_COMMANDS)
    )
}

/// `path` as `up` may print it beside a refusal: any control character escaped, so a path
/// from disk can't start a new line or move the cursor (`install::inspect::shown` on Linux;
/// a Mac escapes with `str::escape_debug`, since that module is built on Linux only).
fn shown_path(path: &Path) -> String {
    #[cfg(target_os = "linux")]
    {
        install::inspect::shown(&path.to_string_lossy()).into_owned()
    }
    #[cfg(not(target_os = "linux"))]
    {
        path.to_string_lossy().escape_debug().to_string()
    }
}

/// Refuse to ask sudo to run `executable` as root unless only root or `person` (the account
/// running `up`, which asks sudo) can change it or any folder on the way to it (#901).
/// The walk starts at the machine's root and goes down one held folder at a
/// time ([`pinned::walk_owned`], never following a link), so no folder can be swapped between
/// two checks; every folder and the program must be root's or the person's and not writable
/// by group or others, and the program a regular file. Last, the file must be the one this
/// process runs (same device and inode); the helper checks that again from its side, as a
/// consistency check only.
///
/// sudo finds the file again by its path when it runs it. Only root or the person could
/// change it in between, and that is no new power: anything running as the person can
/// already change what their `sudo` runs (their shell, its startup files, their `PATH`). So a
/// program in the person's own folders, where the install script puts it, is run. One that
/// any other account could change is refused, with [`fresh_copy_step`] as the way out.
///
/// # Errors
/// [`JoinRefusalReason::LocalExecutable`], with the path and the way out printed.
fn trusted_image(machine: &Machine, executable: &Path, person: u32) -> Result<(), Failure> {
    // A Mac's install has no scratch root: its paths are the system's.
    #[cfg(target_os = "linux")]
    let machine_root = machine.root.as_path();
    #[cfg(target_os = "macos")]
    let machine_root = Path::new("/");
    let refuse = || {
        eprintln!(
            "infraternal up: {} can be changed by an account other than root or yours, so up won't ask for administrator access to run it. {}",
            shown_path(executable),
            fresh_copy_step()
        );
        Failure::Refused(JoinRefusalReason::LocalExecutable)
    };
    let relative = executable
        .strip_prefix(machine_root)
        .map_err(|_| refuse())?;
    let (Some(name), Some(folders)) = (
        relative.file_name().and_then(std::ffi::OsStr::to_str),
        relative.parent().and_then(Path::to_str),
    ) else {
        return Err(refuse());
    };
    let owners = [machine.owner, person];
    let root = pinned::open_root_owned(machine_root, &owners).map_err(|_| refuse())?;
    let folder = if folders.is_empty() {
        root
    } else {
        pinned::walk_owned(&root, folders, &owners)
            .ok()
            .flatten()
            .ok_or_else(refuse)?
    };
    let program = pinned::stat_at(&folder, name)
        .ok()
        .flatten()
        .ok_or_else(refuse)?;
    if !pinned::is(&program, nix::libc::S_IFREG)
        || !owners.contains(&program.st_uid)
        || program.st_mode & 0o022 != 0
    {
        return Err(refuse());
    }
    // The file checked must be the one this process runs, whose device and inode go to the
    // helper in `image_frame`; otherwise the path was changed since `up` started.
    #[cfg(all(test, target_os = "linux"))]
    let substituted = TEST_EXECUTABLE.with_borrow(Option::is_some);
    #[cfg(not(all(test, target_os = "linux")))]
    let substituted = false;
    if !substituted {
        let running = running_image().map_err(|_| refuse())?;
        if (running.dev(), running.ino()) != pinned::identity(&program) {
            eprintln!(
                "infraternal up: {} changed since infraternal up started. Nothing was changed. Run infraternal up again.",
                executable.display()
            );
            return Err(Failure::Refused(JoinRefusalReason::LocalExecutable));
        }
    }
    Ok(())
}

/// The first bytes of every private input `up` gives its root helper: [`IMAGE_FRAME`] and the
/// device and inode of the program this process runs. The helper compares them with its own
/// before it does anything as root, so the program sudo started is the very file `up` was
/// started from, checked by [`trusted_image`] (#901). It is a consistency check
/// only: the trust comes from the root-only path `trusted_image` proved.
///
/// # Errors
/// This process's own program cannot be read.
fn image_frame() -> io::Result<Vec<u8>> {
    let image = running_image()?;
    let mut frame = IMAGE_FRAME.to_vec();
    frame.extend_from_slice(&image.dev().to_be_bytes());
    frame.extend_from_slice(&image.ino().to_be_bytes());
    Ok(frame)
}

/// The root helper's first step: read [`image_frame`] from `input` and refuse unless it names
/// the program this process runs.
///
/// # Errors
/// [`JoinRefusalReason::LocalExecutable`] for a missing or different frame.
fn check_image(input: &mut dyn Read) -> Result<(), Failure> {
    let refused = || Failure::Refused(JoinRefusalReason::LocalExecutable);
    let mut sent = [0; IMAGE_FRAME.len() + 16];
    input.read_exact(&mut sent).map_err(|_| refused())?;
    let own = image_frame().map_err(|_| refused())?;
    if sent.as_slice() != own.as_slice() {
        eprintln!(
            "infraternal up: the program sudo started isn't the one infraternal up was started from. Nothing was changed. Run infraternal up again."
        );
        return Err(refused());
    }
    Ok(())
}

/// The one sudo invocation: a root-owned sudo runs this binary's hidden helper.
fn sudo_command(
    machine: &Machine,
    executable: &Path,
    server: &str,
    json_output: bool,
) -> Result<Command, Failure> {
    let mut command = Command::new(machine.tool(&machine.sudo, Failure::SudoUnavailable)?);
    command
        .arg("--")
        .arg(executable)
        .arg("__up-system")
        .arg(server);
    if json_output {
        command.arg("--json");
    }
    Ok(command)
}

/// The first of `candidates` that exists, if only root can replace it.
/// `missing` is the failure when none exists.
fn trusted_tool(candidates: &[&str], missing: Failure) -> Result<PathBuf, Failure> {
    trusted_program(candidates, 0).map_err(|error| match error {
        ToolError::Missing => missing,
        ToolError::Untrusted => Failure::UntrustedTool,
    })
}

/// Send enrollment input privately and preserve local preflight refusals from the helper.
#[cfg_attr(
    target_os = "linux",
    allow(
        dead_code,
        reason = "a Linux device joins by link (#801 L1); macOS and the tests still use it"
    )
)]
async fn invoke_sudo(
    command: Command,
    payload: &[u8],
    json_output: bool,
    cancelled: &Cancellation,
) -> Result<(), Failure> {
    if cancelled.received().is_some() {
        eprintln!("{}", nothing_installed());
        return Err(Failure::Failed);
    }
    system_elevation_prompt().print_to_stderr(json_output);
    run_sudo_helper(command, payload, cancelled)
        .await
        .map(|_| ())
}

/// Run one root helper through `sudo` with its private input, read its bounded result, and
/// return its output when it succeeded, for result lines beyond the shared ones.
async fn run_sudo_helper(
    command: Command,
    payload: &[u8],
    cancelled: &Cancellation,
) -> Result<Vec<u8>, Failure> {
    let mut child = tokio::process::Command::from(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|_| Failure::SudoUnavailable)?;
    let mut stdin = child.stdin.take().ok_or(Failure::Runtime)?;
    let mut stdout = child.stdout.take().ok_or(Failure::Runtime)?;
    // The helper first checks that it is the program `up` runs (#901).
    let payload = &[
        image_frame()
            .map_err(|_| Failure::Refused(JoinRefusalReason::LocalExecutable))?
            .as_slice(),
        payload,
    ]
    .concat();
    let mut output = Vec::new();
    let (status, sent, read) = tokio::join!(
        cancelled.wait_for_child(&mut child),
        async move { cancelled.during(stdin.write_all(payload)).await },
        stdout.read_to_end(&mut output),
    );
    let status = status.map_err(|_| Failure::Partial)?;
    read.map_err(|_| Failure::Partial)?;
    judge_helper(&output, status, sent.is_ok()).map(|()| output)
}

/// Read the root helper's result from its text markers (`UP_RESULT=`, `UP_STAGE=`,
/// `UP_REASON=` and the preflight markers) and its exit status. `sent` says whether its
/// private input was written in full, which tells a refused sudo from a helper that failed.
///
/// # Errors
/// The helper's [`Failure`].
fn judge_helper(
    output: &[u8],
    status: std::process::ExitStatus,
    sent: bool,
) -> Result<(), Failure> {
    if output
        .split(|byte| *byte == b'\n')
        .any(|line| line == b"UP_PREFLIGHT_REFUSED")
    {
        return Err(Failure::InstallConflict);
    }
    if output
        .split(|byte| *byte == b'\n')
        .any(|line| line == MISSING_NFT_MARKER.as_bytes())
    {
        return Err(Failure::MissingNft(Distribution::current()));
    }
    for (refusal, marker) in LINK_REFUSAL_MARKERS {
        if output
            .split(|byte| *byte == b'\n')
            .any(|line| line == marker.as_bytes())
        {
            return Err(Failure::Link(refusal));
        }
    }
    let installation_started = output
        .split(|byte| *byte == b'\n')
        .any(|line| line == b"UP_STAGE=installation");
    if let Some(code) = parse_result_marker(output) {
        if code == 0 {
            return Ok(());
        }
        if !installation_started {
            eprintln!("{}", nothing_installed());
        }
        if code == Failure::Permission.exit_code()
            && let Some(reason) = parse_reason_marker(output)
        {
            return Err(Failure::Refused(reason));
        }
        return Err(Failure::from_code(code).unwrap_or(Failure::Partial));
    }
    if installation_started {
        eprintln!(
            "{}",
            crate::cli::output::stderr_status(
                infraternal_plugin_api::present::Glyph::Failed,
                "The system installer did not confirm cleanup. Check the local installation before retrying."
            )
        );
    } else {
        eprintln!("{}", nothing_installed());
    }
    if status.code() == Some(1) && sent {
        Err(Failure::SudoDenied)
    } else {
        Err(Failure::Partial)
    }
}

/// Parse the bounded `UP_RESULT=` exit-code marker emitted by the privileged install helper.
fn parse_result_marker(output: &[u8]) -> Option<u8> {
    std::str::from_utf8(output)
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("UP_RESULT=")?.parse().ok())
}

/// Parse the last bounded `UP_REASON=` marker emitted by the privileged install helper (#669).
fn parse_reason_marker(output: &[u8]) -> Option<JoinRefusalReason> {
    std::str::from_utf8(output)
        .ok()?
        .lines()
        .rev()
        .find_map(|line| JoinRefusalReason::parse(line.strip_prefix("UP_REASON=")?))
}

/// Check the host before approval and repeat as root before installing anything.
/// Refuse a host that cannot take a fresh installation, before anything asks
/// for an approval or writes. The result lets the Linux installer start without
/// repeating the pass it just made.
fn install_preflight(machine: &Machine) -> Result<Preflighted, Failure> {
    #[cfg(target_os = "linux")]
    let system = install::preflight(&machine.root, machine.owner);
    #[cfg(target_os = "macos")]
    let system = {
        let _ = machine;
        macos::preflight()
    };
    finish_install_preflight(system, crate::remote::default_data)
}

/// Only macOS shares a single helper across user and system modes.
fn finish_install_preflight(
    system: io::Result<Preflighted>,
    user_data: impl FnOnce() -> io::Result<std::path::PathBuf>,
) -> Result<Preflighted, Failure> {
    #[cfg(target_os = "linux")]
    let result = {
        let _ = user_data;
        system
    };
    #[cfg(target_os = "macos")]
    let result = system.and_then(|accepted| {
        if let Ok(data) = user_data() {
            match fs::symlink_metadata(data.join("identity.json")) {
                Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists, "An infraternal agent identity already exists for this user. Manage that installation instead of running infraternal up.")),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {},
                Err(error) => return Err(error),
            }
        }
        Ok(accepted)
    });
    result.map_err(|error| {
        eprintln!("{error}");
        Failure::InstallConflict
    })
}

/// What a passed [`install_preflight`] hands the installer: on Linux the proof
/// it can start from, on a Mac nothing.
#[cfg(target_os = "linux")]
type Preflighted = install::Accepted;
/// See the Linux definition; the Mac installer repeats its own cheap checks.
#[cfg(target_os = "macos")]
type Preflighted = ();

/// Exercise the same transaction as enrollment without contacting a server.
#[cfg(all(test, target_os = "linux"))]
fn install_system_service(
    root: &Path,
    source: &Path,
    systemctl: &Path,
    expected_uid: u32,
) -> io::Result<()> {
    if nix::unistd::Uid::effective().as_raw() != expected_uid {
        return Err(permission_error());
    }
    install::Install::begin(root, expected_uid, systemctl)?.activate(source)
}

/// Check directory ownership and replacement permissions without changing its mode.
fn check_directory(metadata: &fs::Metadata, owner: u32) -> io::Result<()> {
    if !metadata.is_dir() || metadata.uid() != owner || metadata.permissions().mode() & 0o022 != 0 {
        return Err(permission_error());
    }
    Ok(())
}

/// SHA-256 of everything `input` yields, copying it to `output` on the way.
fn hash_stream(input: &mut impl Read, mut output: Option<&mut fs::File>) -> io::Result<[u8; 32]> {
    let mut hasher = openssl::sha::Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = match input.read(&mut buffer) {
            Ok(0) => return Ok(hasher.finish()),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(&buffer[..read]);
        if let Some(output) = output.as_deref_mut() {
            output.write_all(&buffer[..read])?;
        }
    }
}

/// Render the single system service installed by a fresh host join.
///
/// `ExecStartPre` relabels the binary `bin_t` before every start (#401).
/// Install labels it once, but a later `restorecon` or full relabel puts it
/// back to `/var/lib`'s `var_lib_t`, which systemd refuses with `203/EXEC`
/// before the agent could heal itself. `+` runs the step as root, `-` means it
/// can never fail the unit, and the selinuxfs check makes it a no-op where
/// `SELinux` is absent or disabled. The SSH installer's root unit carries the
/// same step.
#[cfg(target_os = "linux")]
fn systemd_unit() -> String {
    format!(
        "[Unit]\nDescription=Infraternal host service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStartPre=-+/bin/sh -c \"[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t {SERVICE_BINARY}\"\nExecStart={SERVICE_BINARY} agent run --data {SERVICE_DATA}\nRestart=on-failure\nRestartSec=2\nKillMode=process\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

/// Render the agent's root firewall unit so its saved input rules load before network setup.
#[cfg(all(
    target_os = "linux",
    any(feature = "plugin-mesh", feature = "plugin-server")
))]
fn host_firewall_systemd_unit() -> String {
    format!(
        "{}\n[Unit]\nDescription=infraternal host input firewall\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target\nWants=network-pre.target\n\n[Service]\nType=oneshot\nExecStart={SERVICE_BINARY} __host-firewall-apply\nRemainAfterExit=yes\n\n[Install]\nWantedBy=network-pre.target\n",
        host_firewall::HOST_FIREWALL_UNIT_MARKER
    )
}

/// Run a trusted service manager with a fixed environment and optional output check.
#[cfg(target_os = "linux")]
fn run_systemctl(
    systemctl: &Path,
    arguments: &[&str],
    expected_output: Option<&str>,
) -> io::Result<()> {
    // Root runs systemctl with a fixed environment, not whatever sudo kept.
    use std::os::unix::process::CommandExt;
    let mut command = Command::new(systemctl);
    if !matches!(arguments.first().copied(), Some("is-active" | "show")) {
        // A manager write must finish before the installer can revert it.
        command.process_group(0);
    }
    let output = command
        .args(arguments)
        .env_clear()
        .env("PATH", HELPER_PATH)
        .output()?;
    if !output.status.success()
        || expected_output.is_some_and(|expected| {
            std::str::from_utf8(&output.stdout).ok().map(str::trim) != Some(expected)
        })
    {
        return Err(permission_error());
    }
    Ok(())
}

fn permission_error() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "system install refused")
}

/// Map remote setup errors to the operator-facing install outcomes.
fn map_remote_failure(error: &io::Error) -> Failure {
    match crate::remote::Failure::of(error) {
        Some(
            crate::remote::Failure::Dns(_)
            | crate::remote::Failure::Connect
            | crate::remote::Failure::Tls
            | crate::remote::Failure::Upgrade
            | crate::remote::Failure::AgentLink,
        ) => Failure::Unreachable,
        Some(crate::remote::Failure::JoinRefused(reason)) => Failure::Refused(reason),
        Some(
            crate::remote::Failure::Refused
            | crate::remote::Failure::IdentityMismatch
            | crate::remote::Failure::SharedFile,
        ) => Failure::Permission,
        _ => Failure::LocalState,
    }
}

/// The typed `data` of a failed `up`'s JSON result. `data.link` names how link mode ended,
/// never the link itself: `server init` reads it to offer a new link, to say the approval may
/// already have gone through, or to print the start-over recovery (#901 G2).
fn failure_data(failure: Failure) -> serde_json::Value {
    match failure {
        Failure::Refused(reason) => json!({ "reason": reason.as_str() }),
        Failure::Link(refusal) => json!({ "link": refusal.as_str() }),
        Failure::LinkEnded(kind) => json!({ "link": kind.as_str() }),
        _ => json!({}),
    }
}

/// Report the join failure with the original script message and a human recovery step.
fn fail(json_output: bool, failure: Failure) -> ExitCode {
    fail_for(json_output, failure, None)
}

/// [`fail`] for a join to `server`: an unreachable server is named in both the text and the
/// JSON message, so the person sees which address to check (#802, D311).
fn fail_for(json_output: bool, failure: Failure, server: Option<&str>) -> ExitCode {
    if let Some(steps) = server.and_then(|server| printed_steps(failure, server)) {
        eprintln!("infraternal up: {steps}");
    }
    emit(failure_result(failure, server), json_output, failure.exit())
}

/// The result [`fail_for`] prints for `failure`, before [`emit`] stamps `ok` and `error` from
/// the exit code. Tests render exactly this to read it as `server init` does (#901).
fn failure_result(failure: Failure, server: Option<&str>) -> CommandResult<serde_json::Value> {
    let (message, next) = failure.text();
    let named = server.and_then(|server| named_failure(failure, server));
    let next = server
        .and_then(|server| named_next(failure, server))
        .unwrap_or_else(|| next.to_owned());
    let data = failure_data(failure);
    CommandResult::new(
        "up",
        failure.state(),
        named.as_deref().unwrap_or(failure.message()),
        data,
    )
    .with_text_message(named.as_deref().unwrap_or(message))
    .with_text_next(vec![next])
}

/// The sentence for `failure` with the server named, when naming it helps: the failures of
/// [`check_server`], which are about that address. `None` keeps the generic sentence.
fn named_failure(failure: Failure, server: &str) -> Option<String> {
    let server = server.trim_end_matches('/');
    match failure {
        Failure::Unreachable => Some(format!("Couldn't reach {server} over HTTPS.")),
        Failure::Certificate => Some(format!(
            "Couldn't verify the HTTPS certificate of {server}."
        )),
        Failure::NotInfraternal => Some(format!("No infraternal server answered at {server}.")),
        _ => None,
    }
}

/// The next step for `failure` with the server's real address in the command, when the step
/// is a command that needs it: starting over takes the address (#901). On an installed
/// device the step points at the commands [`printed_steps`] printed with the address in them
/// (#801 L1). `None` keeps the generic step, which names `<address>` or asks for the
/// address, as it does when the address can't stand in a command ([`command_address`]).
fn named_next(failure: Failure, server: &str) -> Option<String> {
    match failure {
        Failure::Link(crate::up_link::LinkRefusal::StartOver) => Some(format!(
            "To join it again as a new device, run sudo infraternal up {}{SYSTEM_MODE_FLAG} --start-over.",
            command_address(server)?
        )),
        Failure::Link(crate::up_link::LinkRefusal::InstalledStartOver) => {
            printed_steps(failure, server).map(|_| INSTALLED_STEPS_NEXT.to_owned())
        }
        _ => None,
    }
}

/// The server's address as `up` prints it in a command a person pastes into a root shell:
/// the join link's canonical origin (`server_origin`'s form: `https://`, the host in lower
/// case with no trailing dot, the port only when it isn't 443), never the text the person
/// typed, as one shell word. `None` when it can't be one, and the caller then names
/// `<address>`.
///
/// The word follows the server's and the web page's rule for the same sentence (keep the
/// three the same): the origin must be `https://`, then DNS labels (lower-case letters,
/// digits and inner hyphens, 1 to 63 characters each, at most 253 in all) or a bracketed IPv6
/// literal (hex digits, colons and dots), then an optional port of one to five digits, and
/// nothing else, so no shell syntax can pass. A bracketed address comes back in single quotes,
/// since a shell reads the brackets as a pattern; nothing inside can break out of them. A name
/// comes back as it is.
pub(crate) fn command_address(server: &str) -> Option<String> {
    let origin = infraternal_roster::join_link::canonical_origin(server).ok()?;
    let rest = origin.strip_prefix("https://")?;
    let (bracketed, port) = if let Some(inside) = rest.strip_prefix('[') {
        let (literal, port) = inside.split_once(']')?;
        let literal_ok = !literal.is_empty()
            && literal
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f' | b':' | b'.'));
        if !literal_ok {
            return None;
        }
        (true, port)
    } else {
        let end = rest.find(':').unwrap_or(rest.len());
        let (host, port) = rest.split_at(end);
        let label = |label: &str| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
                && !label.starts_with('-')
                && !label.ends_with('-')
        };
        if host.is_empty() || host.len() > 253 || !host.split('.').all(label) {
            return None;
        }
        (false, port)
    };
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|digits| {
            (1..=5).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
        });
    if !port_ok {
        return None;
    }
    Some(if bracketed {
        format!("'{origin}'")
    } else {
        origin
    })
}

/// The two `up` entry points over a private machine (#713, #714).
#[cfg(all(test, target_os = "linux"))]
#[path = "up_entry_tests.rs"]
mod entry_tests;

/// Local enrollment, privilege, and transactional installation regressions.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{
        Failure, JoinInvitation, MACOS_USER_REFRESH_MESSAGE, Mode, SUDO_CANDIDATES, ToolError,
        approval_qr, encode_handoff, install_system_service, invoke_sudo, machine_key_short,
        map_remote_failure, named_failure, read_handoff, sudo_command, trusted_program,
    };

    /// A stored and a requested origin are one server with or without a trailing DNS dot,
    /// in either order, and as the Mac entry points read them: the requested side in
    /// `server_origin`'s form, the stored side as written (#901).
    #[test]
    fn a_trailing_dot_names_the_same_server_both_ways() {
        let dotted = super::server_url("https://Infra.Example.org.:443/").unwrap();
        let plain = super::server_url("https://infra.example.org").unwrap();
        for requested in [&dotted, &plain] {
            let requested = super::server_origin(requested).unwrap();
            assert_eq!(requested, "https://infra.example.org");
            for stored in ["https://infra.example.org.", "https://infra.example.org"] {
                assert!(super::same_server(stored, &requested), "{stored}");
                assert!(super::same_server(&requested, stored), "{stored}");
            }
            assert!(!super::same_server(
                "https://other.example.org.",
                &requested
            ));
        }
        assert!(!super::same_server(
            "not an origin",
            "https://infra.example.org"
        ));
    }

    /// A join that must start over reaches the person as that typed refusal, with the
    /// server's real address in the command, both on the first failure (the failed start in
    /// the root helper, carried back by its marker) and on the retry (#901). Only
    /// without an address does the text name `<address>`.
    #[test]
    fn a_start_over_names_the_whole_command_on_the_first_failure_and_the_retry() {
        use crate::up_link::LinkRefusal;
        use std::os::unix::process::ExitStatusExt as _;
        let start_over = Failure::Link(LinkRefusal::StartOver);
        // First failure: the helper's failed start is the typed refusal, not a partial one.
        let failed = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            crate::up_link_helper::MustStartOver,
        );
        assert_eq!(super::activation_failure(&failed), start_over);
        assert_eq!(
            super::activation_failure(&std::io::Error::other("the service did not start")),
            Failure::Partial
        );
        let output = format!(
            "UP_STAGE=installation\n{}\nUP_RESULT={}\n",
            super::START_OVER_MARKER,
            start_over.exit_code()
        );
        let status = std::process::ExitStatus::from_raw(i32::from(start_over.exit_code()) << 8);
        assert_eq!(
            super::judge_helper(output.as_bytes(), status, true),
            Err(start_over)
        );
        // The retry ends the same way (`Started::StartOver`), and both print the command with
        // the server's address.
        let next = super::named_next(start_over, "https://infra.example.org/").unwrap();
        assert!(
            next.contains("sudo infraternal up https://infra.example.org --start-over"),
            "{next}"
        );
        let (_, generic) = start_over.text();
        assert!(
            generic.contains("sudo infraternal up <address> --start-over"),
            "{generic}"
        );
    }

    /// The address in a printed command is the canonical origin as one shell word, never
    /// the text typed (#801 L1): a name in lower case with no trailing dot or default port,
    /// a bracketed IPv6 address in single quotes (a shell would read the brackets as a
    /// pattern), and nothing at all for an address that can't stand in a command, so the
    /// step names `<address>` instead.
    #[test]
    fn a_printed_address_is_the_canonical_origin_as_one_shell_word() {
        for (typed, word) in [
            (
                "https://infra.example.org/",
                Some("https://infra.example.org"),
            ),
            (
                "https://Infra.Example.ORG.:443/",
                Some("https://infra.example.org"),
            ),
            (
                "https://infra.example.org:8443",
                Some("https://infra.example.org:8443"),
            ),
            ("https://192.0.2.7:8443/", Some("https://192.0.2.7:8443")),
            (
                "https://[2001:DB8::1]:8443/",
                Some("'https://[2001:db8::1]:8443'"),
            ),
            ("https://[::1]", Some("'https://[::1]'")),
            ("http://infra.example.org", None),
            ("https://infra.example.org/path", None),
            ("https://user@infra.example.org", None),
            (
                "https://xn--bcher-kva.example",
                Some("https://xn--bcher-kva.example"),
            ),
            (
                "https://bücher.example",
                Some("https://xn--bcher-kva.example"),
            ),
            ("https://under_score.example", None),
            ("not an address; rm -rf ~", None),
        ] {
            assert_eq!(super::command_address(typed).as_deref(), word, "{typed}");
        }
        let start_over = Failure::Link(crate::up_link::LinkRefusal::StartOver);
        let next = super::named_next(start_over, "https://[2001:db8::1]/").unwrap();
        assert!(
            next.contains("sudo infraternal up 'https://[2001:db8::1]' --start-over."),
            "{next}"
        );
        assert_eq!(
            super::named_next(start_over, "https://under_score.example"),
            None
        );
    }

    /// `--start-over` on an installed device prints the way out as one list with the server's
    /// address in it, and the next step points at it (#801 L1). An IPv6 address is one quoted
    /// word; an address that can't stand in a command prints nothing and asks for the address.
    #[test]
    fn start_over_on_an_installed_device_prints_the_way_out_with_the_address() {
        let installed = Failure::Link(crate::up_link::LinkRefusal::InstalledStartOver);
        let (message, generic) = installed.text();
        assert_eq!(message, "This device already has an infraternal install.");
        assert_eq!(
            super::named_next(installed, "https://infra.example.org/").as_deref(),
            Some("To join it again as a new device, run the commands printed above.")
        );
        let trusted = super::chained(&super::TRUSTED_COPY_COMMANDS);
        assert_eq!(
            super::printed_steps(installed, "https://infra.example.org/").unwrap(),
            format!(
                "These commands make a new folder only you can open, check that no other account can change it, get a fresh copy there, which the installer checks, check the copy the same way, uninstall this install with that copy, then join with it as a new device. They stop at the first one that fails:\n{trusted} &&\n  sudo \"$copy\" uninstall --system &&\n  sudo \"$copy\" up https://infra.example.org"
            )
        );
        assert!(
            super::printed_steps(installed, "https://[2001:db8::1]:8443")
                .unwrap()
                .ends_with("\n  sudo \"$copy\" up 'https://[2001:db8::1]:8443'")
        );
        for unusable in ["https://under_score.example", "not an address"] {
            assert_eq!(
                super::printed_steps(installed, unusable),
                None,
                "{unusable}"
            );
            assert_eq!(super::named_next(installed, unusable), None, "{unusable}");
        }
        assert_eq!(
            generic,
            "To join it again as a new device, run this again with the server's address as its join link shows it."
        );
        for other in [
            Failure::Link(crate::up_link::LinkRefusal::StartOver),
            Failure::Unreachable,
        ] {
            assert_eq!(
                super::printed_steps(other, "https://infra.example.org"),
                None
            );
        }
    }

    /// Where the installer gives no fresh copy (any Linux but x86-64, #1014), no way out
    /// prints the fresh-copy commands (#801 L1): the untrusted program's step names Add device,
    /// and an installed device's start-over and the preflight's refusal print the uninstall with
    /// the device's own program, then Add device. On x86-64 the commands are there.
    #[test]
    fn without_a_fresh_copy_every_way_out_says_what_works() {
        super::TEST_ARCH.set(Some("aarch64"));
        assert_eq!(super::fresh_copy_commands(), None);
        assert_eq!(
            super::fresh_copy_step(),
            "Add this device from Devices in the app instead, which installs the build for this device: up can get a fresh copy of infraternal only on x86-64 Linux."
        );
        let uninstall = "up can get a fresh copy of infraternal only on x86-64 Linux, so to join this device again as a new device, run this command, which uninstalls this install with its own program, then add the device from Devices in the app:\n  sudo infraternal uninstall --system";
        let installed = Failure::Link(crate::up_link::LinkRefusal::InstalledStartOver);
        assert_eq!(
            super::printed_steps(installed, "https://infra.example.org").as_deref(),
            Some(uninstall)
        );
        assert_eq!(
            super::installed_preflight_steps(),
            format!(
                "This device already has a finished infraternal up install, so up changed nothing. {uninstall}"
            )
        );
        super::TEST_ARCH.set(Some("x86_64"));
        assert_eq!(
            super::fresh_copy_commands(),
            Some(super::FRESH_COPY_COMMANDS)
        );
        assert!(super::fresh_copy_step().contains(super::FRESH_COPY_COMMANDS[0]));
        super::TEST_ARCH.set(None);
    }

    /// Every way a join link ends is a refusal with the same D303 exit, and only the end
    /// after a signature tells the person to check Devices instead of asking for a new link.
    /// The words say "device", never "host" (D469).
    #[test]
    fn a_link_that_ended_after_a_signature_is_told_apart() {
        use crate::up_link::LinkEndKind;
        let kinds = [
            LinkEndKind::Expired,
            LinkEndKind::Ended,
            LinkEndKind::CommitUnknown,
        ];
        for kind in kinds {
            let failure = Failure::LinkEnded(kind);
            assert_eq!(failure.exit(), super::Exit::NotAllowed, "{kind:?}");
            let (cause, next) = failure.text();
            assert_eq!(failure.message(), cause);
            assert!(!format!("{cause} {next}").contains("host"), "{kind:?}");
        }
        let (_, unknown) = Failure::LinkEnded(LinkEndKind::CommitUnknown).text();
        assert!(unknown.contains("Devices"), "{unknown}");
        for kind in [LinkEndKind::Expired, LinkEndKind::Ended] {
            let (_, next) = Failure::LinkEnded(kind).text();
            assert!(next.contains("new link"), "{kind:?}: {next}");
        }
    }

    /// `up --json` names how link mode ended with a stable code and nothing else, so
    /// `server init` can offer a new link or print the start-over recovery (#901 G2).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_link_names_its_end_in_json_data_only() {
        use crate::up_link::{LinkEndKind, LinkRefusal};
        use serde_json::json;
        let data = super::failure_data;
        for (kind, code) in [
            (LinkEndKind::Expired, "expired"),
            (LinkEndKind::CommitUnknown, "commit_unknown"),
            (LinkEndKind::Ended, "ended"),
        ] {
            assert_eq!(data(Failure::LinkEnded(kind)), json!({ "link": code }));
        }
        assert_eq!(
            data(Failure::Link(LinkRefusal::StartOver)),
            json!({ "link": "start_over" })
        );
        assert_eq!(
            data(Failure::Link(LinkRefusal::NoTerminal)),
            json!({ "link": "no_terminal" })
        );
        assert_eq!(
            data(Failure::Link(LinkRefusal::RelayedSession)),
            json!({ "link": "relayed" })
        );
        assert_eq!(
            data(Failure::Link(LinkRefusal::AlreadyInRoster)),
            json!({ "link": "in_roster" })
        );
        assert_eq!(
            data(Failure::Link(LinkRefusal::InstalledStartOver)),
            json!({ "link": "installed_start_over" })
        );
        assert_eq!(data(Failure::Failed), json!({}));
    }

    /// Only a ready infraternal server's health answer lets `up` go on (#802).
    #[test]
    fn health_answers_decide_whether_up_goes_on() {
        use super::health_answer;
        use hyper::StatusCode;
        assert_eq!(health_answer(StatusCode::OK, br#"{"status":"ok"}"#), Ok(()));
        assert_eq!(
            health_answer(
                StatusCode::SERVICE_UNAVAILABLE,
                br#"{"status":"unavailable"}"#
            ),
            Err(Failure::Unreachable)
        );
        for (status, body) in [
            (StatusCode::OK, &b"<html>welcome</html>"[..]),
            (StatusCode::OK, br#"{"status":"healthy"}"#),
            (StatusCode::NOT_FOUND, b"not found"),
        ] {
            assert_eq!(health_answer(status, body), Err(Failure::NotInfraternal));
        }
    }

    /// The probe's failures name the address that failed (#802).
    #[test]
    fn server_check_failures_name_the_server() {
        let origin = "https://infra.example.org";
        assert_eq!(
            named_failure(Failure::Certificate, origin).as_deref(),
            Some("Couldn't verify the HTTPS certificate of https://infra.example.org.")
        );
        assert_eq!(
            named_failure(Failure::NotInfraternal, origin).as_deref(),
            Some("No infraternal server answered at https://infra.example.org.")
        );
        assert_eq!(Failure::Certificate.exit_code(), 5);
        assert_eq!(Failure::NotInfraternal.exit_code(), 4);
    }

    /// An unreachable server is named in the failure; other failures keep their sentence (#802).
    #[test]
    fn unreachable_join_names_the_server() {
        assert_eq!(
            named_failure(Failure::Unreachable, "https://infra.example.org/").as_deref(),
            Some("Couldn't reach https://infra.example.org over HTTPS.")
        );
        assert_eq!(
            named_failure(Failure::Expired, "https://infra.example.org"),
            None
        );
    }
    use crate::cli::output::Exit;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::Path,
        sync::atomic::{AtomicU64, Ordering},
    };

    /// The Linux system install is independent of an existing per-user enrollment.
    #[test]
    fn linux_system_preflight_keeps_the_invoking_users_identity() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let user_data = fixture.0.join("user-data");
        fs::create_dir(&user_data).unwrap();
        let identity = user_data.join("identity.json");
        fs::write(&identity, b"existing user identity").unwrap();
        let system = super::install::preflight(&fixture.0, nix::unistd::geteuid().as_raw());
        assert!(super::finish_install_preflight(system, || Ok(user_data)).is_ok());
        assert_eq!(fs::read(identity).unwrap(), b"existing user identity");
    }

    /// Child half of `the_machine_name_comes_from_the_kernel_not_the_environment`.
    #[test]
    #[ignore = "run only as a child process with a chosen environment"]
    fn print_local_hostname() {
        // On its own line: libtest prints the test name before the output.
        println!("\nLOCAL_HOSTNAME={}", super::local_hostname());
    }

    #[test]
    fn the_machine_name_comes_from_the_kernel_not_the_environment() {
        // J134 P2-3: shells do not export HOSTNAME, so it is usually unset.
        let kernel = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        let expected = super::shown_hostname(kernel.trim());
        assert_ne!(expected, "linux-host");
        for decoy in [None, Some("decoy-from-environment")] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child.args([
                "--exact",
                "up::tests::print_local_hostname",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ]);
            match decoy {
                None => child.env_remove("HOSTNAME"),
                Some(value) => child.env("HOSTNAME", value),
            };
            let output = child.output().unwrap();
            assert!(output.status.success());
            let stdout = String::from_utf8(output.stdout).unwrap();
            let shown = stdout
                .lines()
                .find_map(|line| line.strip_prefix("LOCAL_HOSTNAME="))
                .unwrap_or_else(|| panic!("no LOCAL_HOSTNAME line in {stdout:?}"));
            assert_eq!(shown, expected, "HOSTNAME={decoy:?}");
        }
        assert_eq!(super::shown_hostname("a\u{202e}b c"), "a-b-c");
    }

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TemporaryDirectory(std::path::PathBuf);

    impl TemporaryDirectory {
        fn new() -> Self {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "infraternal-up-test-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TemporaryDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Each half block represents the same QR bits as the underlying matrix.
    #[test]
    fn approval_qr_renders_half_blocks_with_a_quiet_zone() {
        let link = "https://mesh.example.org/#join=AbCdEfGhIjKlMnOp";
        let rendered = approval_qr(link).unwrap();
        let rows = rendered.lines().collect::<Vec<_>>();
        let qr = qrcodegen::QrCode::encode_text(link, qrcodegen::QrCodeEcc::Low).unwrap();
        let size = usize::try_from(qr.size()).unwrap();
        assert_eq!(rows.len(), (size + 8).div_ceil(2));
        for (row, text) in rows.iter().enumerate() {
            assert_eq!(text.chars().count(), size + 8);
            for (column, glyph) in text.chars().enumerate() {
                let x = i32::try_from(column).unwrap() - 4;
                let y = i32::try_from(row * 2).unwrap() - 4;
                assert_eq!(matches!(glyph, '█' | '▀'), qr.get_module(x, y));
                assert_eq!(matches!(glyph, '█' | '▄'), qr.get_module(x, y + 1));
            }
        }
    }

    /// The join confirmation shows the same short machine label as inventory.
    #[test]
    fn joined_confirmation_uses_the_inventory_name() {
        assert_eq!(super::joined_message("MBP.local"), "mbp joined the server.");
        assert_eq!(
            super::joined_message("localhost"),
            "This host joined the server."
        );
    }

    /// The browser key label groups the first sixteen fingerprint characters.
    #[test]
    fn browser_key_label_groups_the_first_sixteen_fingerprint_characters() {
        assert_eq!(
            machine_key_short("SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCde"),
            Some("AbCd EfGh IjKl MnOp".to_owned())
        );
    }

    /// The caller runs exactly one trusted `sudo`, with this binary's hidden helper and
    /// the server.
    #[test]
    fn one_sudo_command_runs_the_hidden_system_enrollment_helper() {
        let Ok(command) = sudo_command(
            &super::Machine::this(),
            Path::new("/home/user/bin/infraternal"),
            "https://mesh.example.org",
            false,
        ) else {
            // A host without a root-owned sudo refuses before any approval.
            assert_eq!(
                trusted_program(&SUDO_CANDIDATES, 0),
                Err(ToolError::Missing)
            );
            return;
        };
        // Never a PATH lookup: the trusted, canonical sudo file itself.
        assert!(Path::new(command.get_program()).is_absolute());
        assert_eq!(
            Ok(Path::new(command.get_program()).to_path_buf()),
            trusted_program(&SUDO_CANDIDATES, 0)
        );
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                std::ffi::OsStr::new("--"),
                std::ffi::OsStr::new("/home/user/bin/infraternal"),
                std::ffi::OsStr::new("__up-system"),
                std::ffi::OsStr::new("https://mesh.example.org"),
            ]
        );
    }

    /// #713: a machine without `nft` is refused before approval, with the command that
    /// installs it. Root's unreadable Nix profile counts only where a Nix store exists.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    #[test]
    fn a_missing_nft_is_named_before_approval() {
        let temporary = TemporaryDirectory::new();
        fs::set_permissions(&temporary.0, fs::Permissions::from_mode(0o700)).unwrap();
        let store = temporary.0.join("nix/store");
        let hidden = temporary.0.join("root");
        fs::create_dir(&hidden).unwrap();
        let tool = temporary.0.join("sbin/nft");
        let hidden_tool = hidden.join("nft");
        let candidates = [tool.to_str().unwrap(), hidden_tool.to_str().unwrap()];
        let check = || super::require_nft(&candidates, &store, me());
        assert!(matches!(check(), Err(Failure::MissingNft(_))));
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads everything, so the unreadable case exists only for other accounts.
        if me() != 0 {
            assert!(
                matches!(check(), Err(Failure::MissingNft(_))),
                "no Nix store"
            );
            fs::create_dir_all(&store).unwrap();
            assert_eq!(check(), Ok(()), "root's Nix profile may hold it");
            fs::remove_dir_all(temporary.0.join("nix")).unwrap();
        }
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(temporary.0.join("sbin")).unwrap();
        fs::set_permissions(temporary.0.join("sbin"), fs::Permissions::from_mode(0o755)).unwrap();
        crate::test_executable::write(&tool, "#!/bin/sh\n", 0o755);
        assert_eq!(check(), Ok(()));
    }

    /// #713: the package command follows the distribution, and no failed install advises a
    /// command that its own rollback removed.
    #[test]
    fn install_failures_name_a_next_step_that_still_exists() {
        use super::Distribution;
        for (release, command) in [
            (
                "ID=debian\nVERSION_ID=\"12\"\n",
                "sudo apt-get install nftables",
            ),
            (
                "ID=ubuntu\nID_LIKE=debian\n",
                "sudo apt-get install nftables",
            ),
            (
                "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
                "sudo dnf install nftables",
            ),
            ("ID=endeavouros\nID_LIKE=arch\n", "sudo pacman -S nftables"),
            (
                "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n",
                "sudo zypper install nftables",
            ),
            ("ID=gentoo\n", "package manager"),
        ] {
            let (message, next) =
                Failure::MissingNft(Distribution::from_os_release(release)).text();
            assert!(message.contains("nft"), "{message}");
            assert!(next.contains(command), "{release}: {next}");
        }
        let (message, next) = Failure::Partial.text();
        assert!(!next.contains("infraternal status"), "{next}");
        assert!(!message.contains("joined"), "{message}");
    }

    /// The test account, which stands in for root as the trusted owner.
    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    /// Both public names must reach the installed system image.
    #[test]
    fn system_install_copies_the_running_binary_links_path_and_enables_one_unit() {
        let temporary = TemporaryDirectory::new();
        let source = temporary.0.join("running-infraternal");
        let systemctl = temporary.0.join("systemctl");
        let calls = temporary.0.join("systemctl-calls");
        fs::write(&source, b"running version bytes").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        crate::test_executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" != is-active ] || echo active\n",
                calls.display()
            ),
            0o755,
        );

        install_system_service(
            &temporary.0,
            &source,
            &systemctl,
            nix::unistd::geteuid().as_raw(),
        )
        .unwrap();

        let binary = temporary.0.join("var/lib/infraternal/bin/infraternal");
        let link = temporary.0.join("usr/local/bin/infraternal");
        let unit = temporary
            .0
            .join("etc/systemd/system/infraternal-agent.service");
        assert_eq!(fs::read(&binary).unwrap(), b"running version bytes");
        assert_eq!(
            fs::read_link(&link).unwrap(),
            Path::new("/var/lib/infraternal/bin/infraternal")
        );
        assert_eq!(
            fs::read_link(link.with_file_name("infra")).unwrap(),
            Path::new("infraternal")
        );
        let unit_text = fs::read_to_string(unit).unwrap();
        assert!(unit_text.contains("ExecStart=/var/lib/infraternal/bin/infraternal agent run"));
        assert!(unit_text.contains("--data /var/lib/infraternal/agent"));
        assert_eq!(
            fs::read_to_string(calls).unwrap(),
            "daemon-reload\nenable --now infraternal-agent.service\nis-active infraternal-agent.service\n"
        );
    }

    /// A late service failure retires only the alias inode created by this attempt.
    #[test]
    fn rollback_after_alias_creation_preserves_preexisting_aliases() {
        for kind in ["absent", "file", "directory", "foreign-link", "owned-link"] {
            let temporary = TemporaryDirectory::new();
            let commands = temporary.0.join("usr/local/bin");
            fs::create_dir_all(&commands).unwrap();
            let alias = commands.join("infra");
            match kind {
                "file" => fs::write(&alias, b"foreign infra").unwrap(),
                "directory" => fs::create_dir(&alias).unwrap(),
                "foreign-link" => std::os::unix::fs::symlink("foreign-command", &alias).unwrap(),
                "owned-link" => std::os::unix::fs::symlink("infraternal", &alias).unwrap(),
                _ => {}
            }
            let before = fs::symlink_metadata(&alias).ok();
            let source = temporary.0.join("source");
            fs::write(&source, b"binary").unwrap();
            let systemctl = temporary.0.join("systemctl");
            let reached = temporary.0.join("activation-reached");
            // Activation's reload fails once the alias is there; the rollback's reload after
            // it works, as a rollback needs before it can finish (#801 L1).
            fs::write(
                &systemctl,
                format!(
                    "#!/bin/sh\n[ \"$1\" != stop ] || exit 0\nif [ \"$1\" = daemon-reload ] && [ -e '{}' ]; then exit 0; fi\n[ -e '{}' ] || [ -L '{}' ] || exit 2\nprintf reached > '{}'\nexit 1\n",
                    reached.display(), alias.display(), alias.display(), reached.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&systemctl, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(install_system_service(&temporary.0, &source, &systemctl, me()).is_err());
            assert_eq!(fs::read(&reached).unwrap(), b"reached", "{kind}");
            match before {
                None => assert!(
                    alias.symlink_metadata().is_err(),
                    "new infra survived rollback"
                ),
                Some(before) => {
                    use std::os::unix::fs::MetadataExt;
                    let after = fs::symlink_metadata(&alias).unwrap();
                    assert_eq!(
                        (after.dev(), after.ino()),
                        (before.dev(), before.ino()),
                        "{kind}"
                    );
                    match kind {
                        "file" => assert_eq!(fs::read(&alias).unwrap(), b"foreign infra"),
                        "directory" => assert_eq!(fs::read_dir(&alias).unwrap().count(), 0),
                        "foreign-link" => {
                            assert_eq!(
                                fs::read_link(&alias).unwrap(),
                                Path::new("foreign-command")
                            );
                        }
                        "owned-link" => {
                            assert_eq!(fs::read_link(&alias).unwrap(), Path::new("infraternal"));
                        }
                        _ => unreachable!(),
                    }
                }
            }
            assert!(!temporary.0.join("var").exists(), "{kind}");
            assert!(!temporary.0.join("etc").exists(), "{kind}");
            assert!(!commands.join("infraternal").exists(), "{kind}");
        }
    }

    /// A first join on a device that never had infraternal (#1061): there is no
    /// `/var/lib/infraternal` yet, and the join folder is opened before any install. It makes
    /// the data folder as the installer would (this account's, mode 0711) and the join folder
    /// inside it, then `up`'s preflight does not read that folder as another install and a
    /// full install over it succeeds, leaving the folder as the installer itself leaves it.
    /// Before the fix the first step failed with "No such file or directory".
    #[test]
    fn a_first_join_on_a_fresh_device_makes_the_data_folder_install_accepts() {
        use std::os::unix::fs::MetadataExt as _;
        let temporary = TemporaryDirectory::new();
        // A fresh device: /var/lib is the system's, nothing of infraternal's is there.
        fs::create_dir_all(temporary.0.join("var/lib")).unwrap();
        let base = temporary.0.join("var/lib/infraternal");
        let join = base.join("join");
        assert!(!base.exists());

        crate::up_link_helper::open_join_folder(&join).unwrap();

        let owner = nix::unistd::geteuid().as_raw();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&base), crate::up_link_helper::DATA_FOLDER_MODE);
        assert_eq!(mode(&base), 0o711, "others pass through, never list");
        assert_eq!(fs::metadata(&base).unwrap().uid(), owner);
        assert_eq!(mode(&join), 0o700, "the pending join stays private");
        // Opening it again changes nothing and is not refused.
        crate::up_link_helper::open_join_folder(&join).unwrap();
        assert_eq!(mode(&base), 0o711);

        // `up`'s preflight finds no install it didn't make, and a full install goes over it.
        super::install::preflight(&temporary.0, owner).unwrap();
        let source = temporary.0.join("running-infraternal");
        let systemctl = temporary.0.join("systemctl");
        fs::write(&source, b"binary").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        crate::test_executable::write(
            &systemctl,
            "#!/bin/sh\n[ \"$1\" != is-active ] || echo active\n",
            0o755,
        );
        install_system_service(&temporary.0, &source, &systemctl, owner).unwrap();
        assert_eq!(
            mode(&base),
            0o711,
            "the installer keeps the folder as it found it"
        );
        assert_eq!(mode(&base.join("agent")), 0o700);
    }

    /// A first join cut off after the data folder was staged and before it was published
    /// (#1061 review): nothing exists under `/var/lib/infraternal`, only the staging folder,
    /// already 0711, so no folder with a wrong mode can stop every later run. The next run
    /// removes that leftover, publishes the folder 0711 and leaves no staging entry behind.
    /// Anything under the staging name that is not an empty folder of this account's is
    /// refused and left as it is.
    #[test]
    fn a_first_join_cut_off_before_the_data_folder_is_published_recovers() {
        use crate::up_link_helper::{DataFolderSeam, data_folder_seam};
        let temporary = TemporaryDirectory::new();
        fs::create_dir_all(temporary.0.join("var/lib")).unwrap();
        let base = temporary.0.join("var/lib/infraternal");
        let join = base.join("join");
        let staging = temporary.0.join("var/lib/.infraternal-up-data.pending");
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;

        data_folder_seam(DataFolderSeam::StopBeforePublish);
        let stopped = crate::up_link_helper::open_join_folder(&join);
        data_folder_seam(DataFolderSeam::Off);
        assert_eq!(stopped.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
        assert!(
            fs::symlink_metadata(&base).is_err(),
            "nothing is under the data folder's name before the publish"
        );
        assert_eq!(mode(&staging), 0o711, "staged with its final mode");

        crate::up_link_helper::open_join_folder(&join).unwrap();
        assert_eq!(mode(&base), 0o711);
        assert_eq!(mode(&join), 0o700);
        assert!(
            fs::symlink_metadata(&staging).is_err(),
            "no staging entry is left"
        );
        let names: Vec<_> = fs::read_dir(temporary.0.join("var/lib"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from("infraternal")]);

        // Something under the staging name that no cut-off run left is refused, never removed.
        let other = TemporaryDirectory::new();
        fs::create_dir_all(other.0.join("var/lib")).unwrap();
        let foreign = other.0.join("var/lib/.infraternal-up-data.pending");
        fs::create_dir(&foreign).unwrap();
        fs::write(foreign.join("kept"), b"").unwrap();
        let refused =
            crate::up_link_helper::open_join_folder(&other.0.join("var/lib/infraternal/join"));
        assert!(refused.is_err());
        assert!(foreign.join("kept").exists());
        assert!(fs::symlink_metadata(other.0.join("var/lib/infraternal")).is_err());
    }

    /// On a filesystem without the no-replace rename (#1061 review), a first join makes
    /// nothing: no data folder, no staging folder, and a plain refusal. With the rename back,
    /// the next run makes the folder 0711.
    #[test]
    fn a_first_join_without_a_no_replace_rename_makes_nothing() {
        use crate::up_link_helper::{DataFolderSeam, data_folder_seam};
        let temporary = TemporaryDirectory::new();
        fs::create_dir_all(temporary.0.join("var/lib")).unwrap();
        let base = temporary.0.join("var/lib/infraternal");
        let join = base.join("join");
        data_folder_seam(DataFolderSeam::Unsupported);
        let refused = crate::up_link_helper::open_join_folder(&join);
        data_folder_seam(DataFolderSeam::Off);
        let error = refused.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert!(
            error.to_string().contains("can't make that folder safely"),
            "{error}"
        );
        assert!(fs::symlink_metadata(&base).is_err(), "no data folder");
        assert_eq!(
            fs::read_dir(temporary.0.join("var/lib")).unwrap().count(),
            0,
            "no staging left"
        );

        crate::up_link_helper::open_join_folder(&join).unwrap();
        assert_eq!(
            fs::metadata(&base).unwrap().permissions().mode() & 0o7777,
            0o711
        );
    }

    /// A data folder another run made just before this one's publish (#1061 review) is never
    /// replaced and is held to the same rule as one that was already there: one that others
    /// can write is refused, and no join folder is made in it. One that passes is used.
    #[test]
    fn a_data_folder_that_appears_at_publish_is_checked_before_join() {
        use crate::up_link_helper::{DataFolderSeam, data_folder_seam};
        let staging = |root: &Path| root.join("var/lib/.infraternal-up-data.pending");
        let temporary = TemporaryDirectory::new();
        fs::create_dir_all(temporary.0.join("var/lib")).unwrap();
        let base = temporary.0.join("var/lib/infraternal");
        data_folder_seam(DataFolderSeam::AppearsWithMode(0o777));
        let refused = crate::up_link_helper::open_join_folder(&base.join("join"));
        data_folder_seam(DataFolderSeam::Off);
        assert_eq!(
            refused.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(
            !base.join("join").exists(),
            "no join folder in a folder others can write"
        );
        assert!(fs::symlink_metadata(staging(&temporary.0)).is_err());
        assert_eq!(
            fs::metadata(&base).unwrap().permissions().mode() & 0o7777,
            0o777,
            "never replaced"
        );
        // The same folder, already there on a later run, is refused by the same rule.
        assert_eq!(
            crate::up_link_helper::open_join_folder(&base.join("join"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );

        let other = TemporaryDirectory::new();
        fs::create_dir_all(other.0.join("var/lib")).unwrap();
        let base = other.0.join("var/lib/infraternal");
        data_folder_seam(DataFolderSeam::AppearsWithMode(0o711));
        let opened = crate::up_link_helper::open_join_folder(&base.join("join"));
        data_folder_seam(DataFolderSeam::Off);
        opened.unwrap();
        assert!(base.join("join").is_dir());
        assert!(fs::symlink_metadata(staging(&other.0)).is_err());
    }

    /// A fresh install exposes its CLI while keeping enrollment state private.
    #[test]
    fn the_path_command_is_reachable_by_other_users_while_state_stays_private() {
        // A fresh layout must remain traversable even with a private umask.
        let temporary = TemporaryDirectory::new();
        let source = temporary.0.join("running-infraternal");
        let systemctl = temporary.0.join("systemctl");
        fs::write(&source, b"binary").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        crate::test_executable::write(
            &systemctl,
            "#!/bin/sh\n[ \"$1\" != is-active ] || echo active\n",
            0o755,
        );
        let base = temporary.0.join("var/lib/infraternal");

        install_system_service(
            &temporary.0,
            &source,
            &systemctl,
            nix::unistd::geteuid().as_raw(),
        )
        .unwrap();

        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&base), 0o711, "others must pass through, not list");
        assert_eq!(mode(&base.join("bin")), 0o755);
        assert_eq!(mode(&base.join("bin/infraternal")), 0o755);
        assert_eq!(mode(&base.join("agent")), 0o700, "state stays private");
    }

    /// J134 P3-4: the root helper installs the image it is running (`/proc/self/exe`), byte
    /// for byte, never a file found by path.
    #[test]
    fn root_installs_the_running_image_byte_for_byte() {
        let temporary = TemporaryDirectory::new();
        let systemctl = temporary.0.join("systemctl");
        crate::test_executable::write(
            &systemctl,
            "#!/bin/sh\n[ \"$1\" != is-active ] || echo active\n",
            0o755,
        );

        install_system_service(
            &temporary.0,
            Path::new(super::RUNNING_IMAGE),
            &systemctl,
            nix::unistd::geteuid().as_raw(),
        )
        .unwrap();

        let installed = fs::read(temporary.0.join("var/lib/infraternal/bin/infraternal")).unwrap();
        let running = fs::read(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(
            openssl::sha::sha256(&installed),
            openssl::sha::sha256(&running),
            "installed binary is not the running test binary"
        );
        assert_eq!(super::RUNNING_IMAGE, "/proc/self/exe");
    }

    /// On a server device the command on the PATH is the server's published CLI (a root link
    /// to [`RELEASE_CLI_IMAGE`]): the install goes on and leaves that link as it is (orch +
    /// JU5 on r13d).
    #[test]
    fn system_install_keeps_a_servers_published_command() {
        let temporary = TemporaryDirectory::new();
        let source = temporary.0.join("running-infraternal");
        let systemctl = temporary.0.join("systemctl");
        fs::write(&source, b"running version bytes").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        crate::test_executable::write(
            &systemctl,
            "#!/bin/sh\n[ \"$1\" != is-active ] || echo active\n",
            0o755,
        );
        let bin_dir = temporary.0.join("usr/local/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let link = bin_dir.join("infraternal");
        super::install::place_release_image(&temporary.0);
        std::os::unix::fs::symlink(super::RELEASE_CLI_IMAGE, &link).unwrap();

        install_system_service(
            &temporary.0,
            &source,
            &systemctl,
            nix::unistd::geteuid().as_raw(),
        )
        .unwrap();
        assert_eq!(
            fs::read_link(&link).unwrap(),
            Path::new(super::RELEASE_CLI_IMAGE)
        );
        assert_eq!(
            fs::read(temporary.0.join("var/lib/infraternal/bin/infraternal")).unwrap(),
            b"running version bytes"
        );
    }

    #[test]
    fn system_install_refuses_to_replace_a_different_path_command() {
        let temporary = TemporaryDirectory::new();
        let source = temporary.0.join("running-infraternal");
        let systemctl = temporary.0.join("systemctl");
        fs::write(&source, b"binary").unwrap();
        crate::test_executable::write(&systemctl, "#!/bin/sh\nexit 0\n", 0o755);
        let bin_dir = temporary.0.join("usr/local/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("infraternal"), b"another command").unwrap();

        assert!(
            install_system_service(
                &temporary.0,
                &source,
                &systemctl,
                nix::unistd::geteuid().as_raw()
            )
            .is_err()
        );
    }

    /// A foreign command is refused before any data or service directories are created.
    #[test]
    fn foreign_cli_preflight_is_read_only() {
        let temporary = TemporaryDirectory::new();
        let path = temporary.0.join("usr/local/bin");
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("infraternal"), b"foreign").unwrap();
        let source = temporary.0.join("source");
        fs::write(&source, b"binary").unwrap();
        assert!(
            install_system_service(&temporary.0, &source, Path::new("/bin/false"), me()).is_err()
        );
        assert!(!temporary.0.join("var").exists());
        assert!(!temporary.0.join("etc").exists());
        assert_eq!(fs::read(path.join("infraternal")).unwrap(), b"foreign");
    }

    /// Existing machine enrollment belongs to its original install even if startup failed.
    #[test]
    fn existing_machine_preflight_is_read_only() {
        let temporary = TemporaryDirectory::new();
        let base = temporary.0.join("var/lib/infraternal");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(base.join("agent"))
            .unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(base.join("agent/keep"), b"existing enrollment").unwrap();
        let source = temporary.0.join("source");
        fs::write(&source, b"binary").unwrap();
        assert!(
            install_system_service(&temporary.0, &source, Path::new("/bin/false"), me()).is_err()
        );
        assert_eq!(
            fs::metadata(&base).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(!base.join("bin").exists());
        assert!(!temporary.0.join("usr").exists());
        assert_eq!(
            fs::read(base.join("agent/keep")).unwrap(),
            b"existing enrollment"
        );
    }

    /// An installed server with a custom data directory is still a server host.
    #[test]
    fn installed_server_preflight_is_read_only() {
        let temporary = TemporaryDirectory::new();
        let units = temporary.0.join("etc/systemd/system");
        fs::create_dir_all(&units).unwrap();
        let contents = b"[Service]\nExecStart=/opt/infraternal server --data /srv/private\n";
        fs::write(units.join("custom-infraternal.service"), contents).unwrap();
        let source = temporary.0.join("source");
        fs::write(&source, b"binary").unwrap();
        assert!(
            install_system_service(&temporary.0, &source, Path::new("/bin/false"), me()).is_err()
        );
        assert!(!temporary.0.join("var").exists());
        assert_eq!(
            fs::read(units.join("custom-infraternal.service")).unwrap(),
            contents
        );
    }

    /// A refusal on a server host must preserve its private data byte for byte.
    #[test]
    fn server_preflight_preserves_modes_and_contents() {
        let temporary = TemporaryDirectory::new();
        let base = temporary.0.join("var/lib/infraternal");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&base)
            .unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(base.join("infraternal.sqlite"), b"server data").unwrap();
        let path = temporary.0.join("usr/local/bin");
        fs::create_dir_all(&path).unwrap();
        std::os::unix::fs::symlink("/opt/infraternal/server", path.join("infraternal")).unwrap();
        let source = temporary.0.join("source");
        fs::write(&source, b"binary").unwrap();
        println!(
            "fake server before: mode={:o} entries={}",
            fs::metadata(&base).unwrap().permissions().mode() & 0o777,
            fs::read_dir(&base).unwrap().count()
        );
        assert!(
            install_system_service(&temporary.0, &source, Path::new("/bin/false"), me()).is_err()
        );
        assert_eq!(
            fs::metadata(&base).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
        assert_eq!(
            fs::read(base.join("infraternal.sqlite")).unwrap(),
            b"server data"
        );
        assert_eq!(
            fs::read_link(path.join("infraternal")).unwrap(),
            Path::new("/opt/infraternal/server")
        );
        println!(
            "fake server after: mode={:o} entries={} contents=unchanged cli_link=unchanged",
            fs::metadata(&base).unwrap().permissions().mode() & 0o777,
            fs::read_dir(&base).unwrap().count()
        );
    }

    /// Unwinding during enrollment preserves a pre-existing base and the CLI link.
    #[test]
    fn enrollment_unwind_preserves_existing_paths() {
        let temporary = TemporaryDirectory::new();
        let base = temporary.0.join("var/lib/infraternal");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&base)
            .unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o711)).unwrap();
        let commands = temporary.0.join("usr/local/bin");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&commands)
            .unwrap();
        let link = commands.join("infraternal");
        std::os::unix::fs::symlink(super::SERVICE_BINARY, &link).unwrap();
        let before = fs::symlink_metadata(&link).unwrap();
        let unwind = std::panic::catch_unwind(|| {
            let _install =
                super::install::Install::begin(&temporary.0, me(), Path::new("/bin/false"))
                    .unwrap();
            fs::write(base.join("agent/partial-join"), b"fixture enrollment").unwrap();
            panic!("fixture enrollment failed");
        });
        assert!(unwind.is_err());
        assert_eq!(
            fs::metadata(&base).unwrap().permissions().mode() & 0o777,
            0o711
        );
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        assert_eq!(
            fs::read_link(&link).unwrap(),
            Path::new(super::SERVICE_BINARY)
        );
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&fs::symlink_metadata(&link).unwrap()),
            std::os::unix::fs::MetadataExt::ino(&before)
        );
    }

    /// A service-start failure removes install paths and retains only the empty private lock journal.
    #[test]
    fn failed_install_rolls_back_new_paths() {
        let temporary = TemporaryDirectory::new();
        let source = temporary.0.join("source");
        fs::write(&source, b"binary").unwrap();
        fs::write(temporary.0.join("keep"), b"existing").unwrap();
        let manager = temporary.0.join("systemctl");
        crate::test_executable::write(&manager, "#!/bin/sh\n[ \"$1\" != is-active ]\n", 0o755);
        assert!(install_system_service(&temporary.0, &source, &manager, me()).is_err());
        let mut names = fs::read_dir(&temporary.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            [".infraternal-up.journal", "keep", "source", "systemctl"]
        );
        let journal = temporary.0.join(".infraternal-up.journal");
        assert_eq!(fs::read(&journal).unwrap(), Vec::<u8>::new());
        assert_eq!(
            fs::metadata(journal).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert_eq!(fs::read(temporary.0.join("keep")).unwrap(), b"existing");
    }

    #[test]
    fn up_failures_use_the_d303_exit_codes() {
        assert_eq!(Failure::InvalidServer.exit_code(), 2);
        assert_eq!(Failure::Permission.exit_code(), 3);
        assert_eq!(Failure::Expired.exit_code(), 3);
        assert_eq!(Failure::Unreachable.exit_code(), 5);
        assert_eq!(Failure::Partial.exit_code(), 6);
    }

    /// Check that the Mac refresh prompt names each replaced component.
    #[test]
    fn macos_user_refresh_message_names_every_replaced_component() {
        for component in [
            "CLI",
            "mesh helper",
            "infraternal-desktop-helper",
            "InfraternalCaptureHelper.app",
            "infraternal agent",
        ] {
            assert!(MACOS_USER_REFRESH_MESSAGE.contains(component));
        }
    }

    #[test]
    fn an_unclassified_local_join_error_is_not_reported_as_server_refusal() {
        let error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "local data");
        let failure = map_remote_failure(&error);

        assert_eq!(failure.exit(), Exit::Failed);
        assert!(failure.message().contains("local"));
    }

    /// A missing sudo executable reports which local dependency is unavailable.
    #[test]
    fn missing_sudo_has_a_local_not_found_cause() {
        let temporary = TemporaryDirectory::new();
        let command = std::process::Command::new(temporary.0.join("missing-sudo"));

        let failure = super::termination::scope(|cancelled| async move {
            invoke_sudo(command, b"", false, &cancelled)
                .await
                .unwrap_err()
        })
        .unwrap();

        assert_eq!(failure.exit(), Exit::NotFound);
        assert!(failure.message().contains("sudo"));
    }

    /// A sudo refusal stays a local permission error even if the child never reads stdin.
    #[test]
    fn sudo_denial_has_a_local_permission_cause() {
        let temporary = TemporaryDirectory::new();
        let sudo = temporary.0.join("sudo");
        crate::test_executable::write(&sudo, "#!/bin/sh\nexit 1\n", 0o755);
        let command = std::process::Command::new(sudo);

        let failure = super::termination::scope(|cancelled| async move {
            invoke_sudo(command, b"", false, &cancelled)
                .await
                .unwrap_err()
        })
        .unwrap();

        assert_eq!(failure.exit(), Exit::NotAllowed);
        assert!(failure.message().contains("sudo"));
    }

    /// Run the system elevation boundary with the test's sudo fixture and real signal handlers.
    #[test]
    #[ignore = "run only in the password-prompt test's private terminal"]
    fn sudo_password_prompt_child() {
        let fixture = std::env::var_os("INFRATERNAL_TEST_SUDO_FIXTURE").unwrap();
        let mut sudo = std::process::Command::new(Path::new(&fixture).join("sudo"));
        sudo.current_dir(fixture);
        // End libtest's status line before the CLI emits its JSON envelope.
        println!();
        let _ = super::with_cancellation(
            None,
            |cancelled| async move {
                invoke_sudo(sudo, b"", true, &cancelled).await?;
                Ok(std::process::ExitCode::SUCCESS)
            },
            true,
        );
    }

    /// Ctrl-C at the password prompt leaves the system installation baseline intact.
    #[test]
    fn ctrl_c_at_sudo_password_prompt_leaves_a_clean_baseline() {
        use nix::{
            poll::{PollFd, PollFlags, poll},
            pty::openpty,
        };
        use std::{
            io::{Read, Write},
            os::{fd::AsFd, unix::process::ExitStatusExt},
            process::{Command, Stdio},
        };

        let temporary = TemporaryDirectory::new();
        fs::write(temporary.0.join("keep"), b"existing").unwrap();
        crate::test_executable::write(
            &temporary.0.join("sudo"),
            "#!/bin/sh\nprintf 'Password: ' >/dev/tty\nread -r password </dev/tty || exit 1\n: >installed\n",
            0o755,
        );
        let tty = openpty(None, None).unwrap();
        let mut terminal = fs::File::from(tty.master);
        // A private controlling terminal delivers VINTR to the CLI and sudo's foreground group.
        let mut command = Command::new("setsid");
        command
            .arg("--ctty")
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "up::tests::sudo_password_prompt_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("INFRATERNAL_TEST_SUDO_FIXTURE", &temporary.0)
            .env("TERM", "xterm")
            .env_remove("NO_COLOR")
            .stdin(tty.slave.try_clone().unwrap())
            .stdout(Stdio::piped())
            .stderr(tty.slave);
        infraternal_shim::prepare_child(&mut command);
        let mut child = crate::restart_binary::fixture::ChildGuard::new(command.spawn().unwrap());
        drop(command);

        let mut prompt = Vec::new();
        while !prompt.ends_with(b"Password: ") {
            let mut ready = [PollFd::new(terminal.as_fd(), PollFlags::POLLIN)];
            assert_eq!(poll(&mut ready, 5000_u16).unwrap(), 1, "no password prompt");
            let mut bytes = [0; 1024];
            let count = terminal.read(&mut bytes).unwrap();
            assert_ne!(count, 0, "terminal closed before the password prompt");
            prompt.extend_from_slice(&bytes[..count]);
        }
        terminal.write_all(b"\x03").unwrap();

        let mut done = [PollFd::new(
            child.process().stdout.as_ref().unwrap().as_fd(),
            PollFlags::POLLHUP,
        )];
        assert_eq!(poll(&mut done, 5000_u16).unwrap(), 1, "sudo kept running");
        let output = child.output();
        assert_eq!(output.status.signal(), Some(nix::libc::SIGINT));
        let stdout = String::from_utf8(output.stdout).unwrap();
        let envelopes: Vec<serde_json::Value> = stdout
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        assert_eq!(envelopes.len(), 1, "{stdout}");
        assert_eq!(envelopes[0]["error"]["code"], "interrupted");
        assert!(!temporary.0.join("installed").exists());
        assert_eq!(fs::read(temporary.0.join("keep")).unwrap(), b"existing");
        let prompt = String::from_utf8(prompt).unwrap();
        let action = prompt
            .find("Infraternal needs administrator privileges")
            .unwrap();
        let benefit = prompt.find("If you grant it, you get:").unwrap();
        let loss = prompt.find("If you don't, you won't be able to").unwrap();
        assert!(action < benefit && benefit < loss);
        assert!(!prompt.contains('\x1b'), "JSON mode styled the prompt");
    }

    #[test]
    /// Keep enrollment secrets and the host policy together on the private helper input stream.
    fn sudo_handoff_keeps_invitation_and_exact_key_together_on_private_input() {
        let invitation = JoinInvitation {
            host_id: uuid::Uuid::from_u128(1),
            mode: Mode::Rootful,
            execution_uid: 0,
            public_origin: "https://mesh.example.org".to_owned(),
            token: "A".repeat(43),
            ca_der: "public-ca".to_owned(),
            https_der: None,
            https_system_roots: true,
            endpoint: None,
            server_name: "mesh.example.org".to_owned(),
        };
        let key = b"pkcs8 private test bytes";
        let digest = [7; 32];
        let admin_rules = vec!["wt0,10.69.69.0/24,tcp,22".to_owned()];
        let encoded = encode_handoff(&invitation, key, &digest, &admin_rules).unwrap();
        let mut cursor = std::io::Cursor::new(&encoded[..]);
        let decoded = read_handoff(&mut cursor).unwrap();

        let expected_invitation = serde_json::to_vec(&invitation).unwrap();
        assert_eq!(
            decoded.invitation.as_slice(),
            expected_invitation.as_slice()
        );
        assert_eq!(&*decoded.key_pkcs8, key);
        assert_eq!(decoded.key_digest, digest);
        assert_eq!(decoded.admin_rules, admin_rules);
    }

    /// Save the active SSH port from any source, together with configured administrator paths.
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn agent_host_policy_keeps_the_live_ssh_port_and_extra_admin_rule() {
        let rules = super::agent_host_firewall_rules(
            &["eth0,10.69.0.99,tcp,7011".to_owned()],
            Some("10.69.69.5 43122 10.69.69.89 2222"),
        )
        .expect("an active SSH path is recorded");

        assert_eq!(
            rules,
            vec![
                "eth0,10.69.0.99,tcp,7011".to_owned(),
                "*,*,tcp,2222".to_owned()
            ]
        );
    }

    /// J555 review (P1): `infraternal up` over SSH must not leave the machine
    /// reachable over SSH only from the one address the installer happened to
    /// use. A second administrator, or the same one after their address
    /// changes, connects from 192.0.2.6 and is dropped by the default-drop
    /// table that `up` now installs on every joined Linux machine.
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn review_j555_up_over_ssh_does_not_pin_ssh_to_one_source_address() {
        use infraternal_plugin_mesh::host_firewall::{
            AllowRule, Policy, validate_ssh_connection_on,
        };
        let rules = super::agent_host_firewall_rules(&[], Some("192.0.2.5 43122 192.0.2.89 22"))
            .expect("an active SSH path supplies the administrator rule");
        let policy = Policy {
            admin_rules: rules
                .iter()
                .map(|rule| rule.parse::<AllowRule>().expect("saved rule parses"))
                .collect(),
            ..Policy::default()
        };
        let next_session =
            validate_ssh_connection_on(&policy, "192.0.2.6 50000 192.0.2.89 22", None);
        assert!(
            next_session.is_ok(),
            "SSH from another administrator address is dropped; saved rules: {rules:?}"
        );
    }

    /// J555 review (P2): running `infraternal up` in a local terminal (no SSH
    /// session, no `--host-firewall-allow`) must still join the machine.
    /// It used to be refused before approval because the host firewall
    /// demanded a TCP/22 administrator rule on every agent install.
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn review_j555_local_up_without_ssh_still_joins() {
        let result = super::agent_host_firewall_rules(&[], None);
        assert!(result.is_ok(), "local up is refused: {result:?}");
    }

    /// Apply the agent's saved host input policy before system networking starts.
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn agent_firewall_unit_runs_before_network_pre() {
        let unit = super::host_firewall_systemd_unit();

        assert!(unit.contains("DefaultDependencies=no"));
        assert!(unit.contains("Before=network-pre.target"));
        assert!(unit.contains("WantedBy=network-pre.target"));
        assert!(unit.contains("__host-firewall-apply"));
    }

    /// #401: the root unit `up` installs relabels its binary before every
    /// start, so a `restorecon` or a full relabel can't leave systemd refusing
    /// `/var/lib/infraternal/bin/infraternal` (`var_lib_t`) with `203/EXEC`.
    /// The line never fails the unit (`-`) and is a no-op without `SELinux`.
    #[test]
    fn the_unit_relabels_its_binary_before_every_start() {
        let unit = super::systemd_unit();
        let lines: Vec<&str> = unit.lines().collect();
        assert!(lines.contains(&"After=network-online.target"));
        assert!(lines.contains(&"Wants=network-online.target"));
        let relabel = lines.iter().position(|line| {
            *line
                == r#"ExecStartPre=-+/bin/sh -c "[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t /var/lib/infraternal/bin/infraternal""#
        });
        let start = lines.iter().position(|line| line.starts_with("ExecStart="));
        assert!(relabel.is_some(), "{unit}");
        assert!(relabel < start, "{unit}");
    }

    /// #616: `infraternal up` selects the Linux system install elevation prompt
    /// matching whether this build includes the host input firewall.
    #[test]
    fn system_elevation_prompt_matches_linux_features() {
        assert_eq!(
            super::system_elevation_prompt(),
            super::ElevationPrompt::LinuxSystemInstall {
                host_firewall: cfg!(any(feature = "plugin-mesh", feature = "plugin-server")),
            }
        );
    }

    /// #669: `up` distinguishes local handoff, invitation mismatch, clock skew, and
    /// server refusal reasons, and prints the stable reason code in plain words.
    #[test]
    fn up_refusal_reasons_are_distinguished_and_printed_in_plain_words() {
        use super::{JoinMode, JoinRefusalReason, parse_reason_marker, validate_invitation};
        use base64::Engine;

        // Bad handoff reports `handoff_invalid` instead of a generic server refusal.
        let bad_handoff = read_handoff(&mut &b"not-a-handoff"[..]);
        assert_eq!(
            bad_handoff.err(),
            Some(Failure::Refused(JoinRefusalReason::HandoffInvalid))
        );

        // Origin mismatch reports `invitation_mismatch`.
        let invitation = JoinInvitation {
            host_id: uuid::Uuid::new_v4(),
            mode: Mode::Rootful,
            execution_uid: 0,
            public_origin: "https://other.example.test".to_owned(),
            token: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]),
            ca_der: String::new(),
            https_der: None,
            https_system_roots: true,
            endpoint: None,
            server_name: "other.example.test".to_owned(),
        };
        assert_eq!(
            validate_invitation(
                &invitation,
                "https://expected.example.test",
                None,
                JoinMode::System
            ),
            Err(Failure::Refused(JoinRefusalReason::InvitationMismatch))
        );

        // Helper marker parsing uses the last known code and ignores unknown text (J1449 Nit 9).
        assert_eq!(
            parse_reason_marker(
                b"UP_REASON=invitation_invalid\nUP_STAGE=enrollment\nUP_REASON=ca_locked\nUP_RESULT=3\n"
            ),
            Some(JoinRefusalReason::CaLocked)
        );
        assert_eq!(
            parse_reason_marker(b"UP_REASON=untrusted_free_text\nUP_RESULT=3\n"),
            None
        );

        // Permanent 503 remote_unavailable stops approval polling immediately (J1449 P2-4);
        // transient or headerless 503 continues polling.
        assert_eq!(
            super::server_error_redeem_failure(Some(JoinRefusalReason::RemoteUnavailable)),
            Some(Failure::Refused(JoinRefusalReason::RemoteUnavailable))
        );
        assert_eq!(
            super::server_error_redeem_failure(Some(JoinRefusalReason::StorageUnavailable)),
            None
        );
        assert_eq!(super::server_error_redeem_failure(None), None);

        // Plain-language message includes the stable reason code and keeps D303 exit 3.
        let failure = Failure::Refused(JoinRefusalReason::CertificateNotYetValid);
        assert_eq!(failure.exit_code(), 3);
        let (headline, next) = failure.text();
        assert!(headline.contains("certificate_not_yet_valid"), "{headline}");
        assert!(headline.contains("clock"), "{headline}");
        assert!(next.contains("clock"), "{next}");
    }
}
