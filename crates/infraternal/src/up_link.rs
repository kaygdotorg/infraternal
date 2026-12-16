//! Link mode for `up`: the host's side of the join link (#801, D498, `contracts/join-link.md`).
//!
//! A host that joins interactively shows a link that carries a one-time 256-bit secret `s` in
//! its fragment. The person opens it on their own device, which proves itself to the host with
//! an HMAC keyed by `s`; the server never sees `s`, so it can forge neither side's tag (§1).
//! This module holds the parts of link mode that live in `up` itself:
//!
//! - [`check_link_mode`]: whether link mode may start at all, checked before `s` exists (§4,
//!   §7 "Re-joining");
//! - [`draw_secret`]: forbid core dumps, then draw `s` (§2);
//! - [`link_text`]: the exact link text for the configured server (§3);
//! - [`link_qr`] and [`show_on_terminal`]: the QR code and the link, written only to the
//!   controlling terminal, never to stdout or stderr (§4).
//!
//! The secret, the origin, the link text, the offer, the tags and the host's checks on a
//! proposal come from the shared join-link core (`infraternal_roster::join_link`) and the host
//! roster; nothing here re-implements them.

use std::io::{self, Write};

use infraternal_roster::join_link;
use zeroize::Zeroizing;

/// The three ways a join link ends without a join, as `up` reports them: the
/// wait's `up_link_wait::LinkEnd` without the broken key holder, which is no link end. It
/// carries no error, so it is `Copy` and fits in `up`'s failure kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkEndKind {
    /// Nothing was signed before the request's lifetime ran out: a new link is needed.
    Expired,
    /// This device signed, and no commit it could verify arrived: it may already be added.
    CommitUnknown,
    /// The server ended the request before anything was signed.
    Ended,
}

impl LinkEndKind {
    /// The stable machine-readable name, for command output data (`data.link`).
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::CommitUnknown => "commit_unknown",
            Self::Ended => "ended",
        }
    }
}

/// Why `up` refuses link mode, checked in this order before `s` is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkRefusal {
    /// No controlling terminal (cloud-init, CI, a service): use a setup key instead (§4, §8).
    NoTerminal,
    /// Inside a terminal session the infraternal server relays, whose output the server sees
    /// (§4). Use a terminal that does not pass through the server, or a setup key.
    RelayedSession,
    /// This host already keeps a roster: `up --rejoin` joins again (§7 "Re-joining").
    AlreadyInRoster,
    /// An earlier join's first start made a link and failed, so its keys cannot be kept:
    /// `up --start-over` joins it again as a new device, with a new ID and keys, so the
    /// earlier record can't be used by anything (its cleanup is #1008). No step in Devices:
    /// nothing there can remove it yet (#801 L1).
    StartOver,
    /// The agent's folder holds keys this join did not make, with no install records: it
    /// may hold Secrets, so `up` never changes it. It prints the exact commands that move it,
    /// and whatever else that install left, into a root-only folder the person keeps (D545).
    ForeignAgentFolder,
    /// An agent folder no install journal records is to be set aside, and the infraternal
    /// agent service is not shown stopped: nothing moves until the person stops it (#901).
    AgentRunning,
    /// `--start-over` found the infraternal agent's install files (its unit, enablement link,
    /// program folder or command link) with no install journal: they are not this join's, so
    /// `up` never moves them. It prints the exact commands that do (D545).
    AgentInstalled,
    /// The agent's unit in /etc, or a drop-in or enablement link for it, is not one `up`
    /// writes: `up` never moves it, and prints the exact commands that do (D545).
    UnknownAgentUnit,
    /// `--start-over` on a device with a finished install: starting over is for a pending
    /// join, and joining again as a new device takes the install away first. The way out is
    /// `uninstall --agent --system`, then a fresh `up` (#801 L1). Re-identifying an installed device in
    /// place is #1009. A plain `up` on such a device is [`LinkRefusal::AlreadyInRoster`].
    InstalledStartOver,
}

/// Every refusal, in the order of [`LinkRefusal::code`]: the root helper sends a refusal to
/// `up` as its index in this list plus one (#901).
const LINK_REFUSALS: [LinkRefusal; 9] = [
    LinkRefusal::NoTerminal,
    LinkRefusal::RelayedSession,
    LinkRefusal::AlreadyInRoster,
    LinkRefusal::StartOver,
    LinkRefusal::ForeignAgentFolder,
    LinkRefusal::AgentRunning,
    LinkRefusal::AgentInstalled,
    LinkRefusal::UnknownAgentUnit,
    LinkRefusal::InstalledStartOver,
];

impl LinkRefusal {
    /// The one byte the root helper sends for this refusal, so `up` names exactly it and its
    /// next step: the set aside runs in the helper, whose refusals `up` reports.
    pub(crate) fn code(self) -> u8 {
        let index = LINK_REFUSALS
            .iter()
            .position(|refusal| *refusal == self)
            .unwrap_or_default();
        u8::try_from(index + 1).unwrap_or_default()
    }

    /// The refusal [`LinkRefusal::code`] sent as `code`, or `None` for any other byte.
    pub(crate) fn from_code(code: u8) -> Option<Self> {
        LINK_REFUSALS
            .get(usize::from(code).checked_sub(1)?)
            .copied()
    }
}

impl LinkRefusal {
    /// The stable code `up --json` reports for this refusal in `data.link`, so a caller such
    /// as `server init` can tell a start-over from a headless run without parsing words.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NoTerminal => "no_terminal",
            Self::RelayedSession => "relayed",
            Self::AlreadyInRoster => "in_roster",
            Self::StartOver => "start_over",
            Self::ForeignAgentFolder => "foreign_agent",
            Self::AgentRunning => "agent_running",
            Self::AgentInstalled => "agent_installed",
            Self::UnknownAgentUnit => "unknown_agent_unit",
            Self::InstalledStartOver => "installed_start_over",
        }
    }
}

/// What link mode needs to know about where `up` runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "link mode checks four independent facts in the contract's refusal order"
)]
pub(crate) struct LinkSituation {
    /// `/dev/tty` can be opened: there is a controlling terminal.
    pub(crate) terminal: bool,
    /// The infraternal agent's session marker (`INFRATERNAL_SESSION`) is set and non-empty, in
    /// this process or in an ancestor (`relayed_session`).
    pub(crate) relayed: bool,
    /// The host holds a roster anchor.
    pub(crate) holds_anchor: bool,
    /// The person asked for `--rejoin`.
    pub(crate) rejoin: bool,
}

/// Decide whether link mode may start. The terminal checks come first, so a relayed or
/// headless run is refused the same way with or without `--rejoin`, and nothing is drawn or
/// changed before this passes.
///
/// # Errors
/// The first [`LinkRefusal`] that applies.
pub(crate) fn check_link_mode(situation: LinkSituation) -> Result<(), LinkRefusal> {
    if !situation.terminal {
        Err(LinkRefusal::NoTerminal)
    } else if situation.relayed {
        Err(LinkRefusal::RelayedSession)
    } else if situation.holds_anchor && !situation.rejoin {
        Err(LinkRefusal::AlreadyInRoster)
    } else {
        Ok(())
    }
}

/// Forbid core dumps, then draw a fresh join secret `s` from the operating system's random
/// source through the shared core ([`join_link::JoinSecret::random`]). Each start request draws
/// its own; a retried or restarted `up` never reuses one (§2). The secret lives only in memory
/// and is wiped when dropped.
///
/// # Errors
/// The core-dump limits or the random source could not be used; no secret exists then.
pub(crate) fn draw_secret() -> io::Result<join_link::JoinSecret> {
    forbid_core_dumps()?;
    join_link::JoinSecret::random().map_err(|_| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "no operating system random source",
        )
    })
}

/// Set `RLIMIT_CORE` to 0, and on Linux `PR_SET_DUMPABLE` to 0, for the rest of this process,
/// so no crash or debugger request writes `s` to disk (§2).
///
/// # Errors
/// Either limit could not be set.
pub(crate) fn forbid_core_dumps() -> io::Result<()> {
    nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0)
        .map_err(io::Error::from)?;
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_dumpable(false).map_err(io::Error::from)?;
    Ok(())
}

/// The join link for `server` (the configured server URL), the start reply's user code and
/// `secret`, in a buffer wiped on drop. The origin and the link text both come from the shared
/// core ([`join_link::canonical_origin`], [`join_link::format_link`]), so the host and every
/// approver agree on the exact bytes (§3).
///
/// # Errors
/// The server URL is not a bare `https` origin, or the user code is not the server's shape.
pub(crate) fn link_text(
    server: &str,
    user_code: &str,
    secret: &join_link::JoinSecret,
) -> Result<Zeroizing<String>, join_link::LinkError> {
    // A configured server URL may carry a trailing slash; the canonical origin never does.
    let origin = join_link::canonical_origin(server)?;
    join_link::format_link(&origin, user_code, secret)
}

/// The QR code of `link`: the exact link string as one byte-mode segment at error correction
/// level M (§4), never a text mode chosen for it.
pub(crate) fn link_code(link: &str) -> Option<qrcodegen::QrCode> {
    let segments = [qrcodegen::QrSegment::make_bytes(link.as_bytes())];
    qrcodegen::QrCode::encode_segments(&segments, qrcodegen::QrCodeEcc::Medium).ok()
}

/// [`link_code`] as terminal block characters, two module rows per line, with a four-module
/// quiet zone. Wiped on drop, since it encodes `s`.
pub(crate) fn link_qr(link: &str) -> Option<Zeroizing<String>> {
    let code = link_code(link)?;
    let size = code.size();
    let width = usize::try_from(size + 8).ok()?;
    // Each cell needs at most three UTF-8 bytes. Reserve the whole drawing
    // so no earlier allocation can retain part of the secret QR.
    let mut rendered = Zeroizing::new(String::with_capacity(width.div_ceil(2) * (width * 3 + 1)));
    for y in (-4..size + 4).step_by(2) {
        for x in -4..size + 4 {
            rendered.push(match (code.get_module(x, y), code.get_module(x, y + 1)) {
                (true, true) => '\u{2588}',
                (true, false) => '\u{2580}',
                (false, true) => '\u{2584}',
                (false, false) => ' ',
            });
        }
        rendered.push('\n');
    }
    Some(rendered)
}

/// The trusted-terminal warning (paper §6.1, #901). Both `up` and `server init`
/// print it before any link, so the person checks the terminal path (the console, or SSH from
/// their own device) before a secret is on the screen. One string for both, so the two
/// prompts cannot drift.
pub(crate) const TRUSTED_TERMINAL: &str = "This terminal will show a link that adds this computer as a device.\nUse it only in a terminal you trust: this computer's console, or SSH\nfrom your own device.";

/// Write the trusted-terminal warning, then the link, its QR code and the closing warning to
/// `terminal`, which is the controlling terminal (`/dev/tty`) and never stdout or stderr
/// (§4). The warning comes first, before any byte of the link.
///
/// # Errors
/// The terminal could not be written.
pub(crate) fn show_on_terminal(terminal: &mut impl Write, link: &str, qr: &str) -> io::Result<()> {
    let mut shown = Zeroizing::new(String::with_capacity(
        TRUSTED_TERMINAL.len() + link.len() + qr.len() + 160,
    ));
    shown.push_str(TRUSTED_TERMINAL);
    shown.push_str("\n\n");
    shown.push_str("Open this link on your phone or computer to approve this device:\n\n");
    shown.push_str(link);
    shown.push_str("\n\n");
    shown.push_str(qr);
    shown.push_str("\nDon't paste this link anywhere but your own device.\n");
    terminal.write_all(shown.as_bytes())?;
    terminal.flush()
}

/// Link mode against the contract vectors and the refusal order.
#[cfg(test)]
#[path = "up_link_tests.rs"]
mod tests;
