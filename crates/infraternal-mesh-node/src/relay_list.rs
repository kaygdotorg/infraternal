//! Relay lists and role requests received over the authenticated coordinator link.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// The coordinator-to-node action that carries a [`RelayList`].
pub const ACTION: &str = "mesh.relays";
/// Local socket through which the HTTP process gives encrypted streams to its relay role.
pub const STREAM_SOCKET: &str = "relay-stream.sock";
/// WebSocket path on the node's enrolled HTTPS origin.
pub const STREAM_PATH: &str = "/remote/mesh-relay";
/// Bridge-socket kind byte of a framed chunk of handshake bytes from the relay role. The role
/// side is `infraternal_plugin_relay::stream::bridge::BRIDGE_DATA`; the two must stay equal.
pub const STREAM_BRIDGE_DATA: u8 = 0;
/// Bridge-socket kind byte the relay role sends once, when it admits the client's host. After
/// it the role's bytes are raw (see `infraternal_plugin_relay::stream::bridge`).
pub const STREAM_BRIDGE_ADMITTED: u8 = 1;
/// Largest framed chunk on the bridge socket, matching the role's `BRIDGE_CHUNK_MAX`.
pub const STREAM_BRIDGE_CHUNK_MAX: usize = 16 * 1024;

/// Most relays one list names. D402 Q9 keeps a node on at most four relays at once.
pub const MAX_RELAYS: usize = 8;
/// Most addresses one relay lists.
pub const MAX_ADDRESSES: usize = 4;
/// Most recent revoked hosts considered for a relay list. A revoked host past this many still
/// reaches nobody, because its peers dropped its mesh key (D166); older entries also age out
/// after the seven-day leaf lifetime. The encoder trims the oldest entries again when the
/// certificates make the action exceed its frame budget.
pub const MAX_REVOKED: usize = 128;
/// Largest relay leaf (certificate and key PEM) or CA root PEM accepted.
pub const MAX_PEM: usize = 3 * 1024;
/// Most CA roots a relay role accepts host leaves from.
pub const MAX_ROOTS: usize = 2;

/// What `mesh.relays` carries to one node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayList {
    /// The relays this node may use, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<RelayEntry>,
    /// Run the relay role (only in the server node's list in slice 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve: Option<ServeRelay>,
}

/// One relay a node may connect to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayEntry {
    /// The DNS name in the relay's leaf. The node verifies it and binds pair tokens to it.
    pub name: String,
    /// The relay's UDP port.
    pub port: u16,
    /// Addresses to dial, in order. Empty means: resolve `name`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<IpAddr>,
    /// This relay also accepts connections at [`STREAM_PATH`] on the enrolled HTTPS origin.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub websocket: bool,
}

impl RelayEntry {
    /// The first listed address usable by the IPv4 relay path.
    #[must_use]
    pub fn listed_ipv4(&self) -> Option<SocketAddr> {
        self.addresses
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .map(|address| SocketAddr::new(address, self.port))
    }
}

/// The relay role a node runs (D402 Q3, Q4). It holds the relay leaf's private key, so it is
/// never written to disk by the node and its `Debug` output hides the key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeRelay {
    /// The DNS name the leaf certifies; relay clients verify it.
    pub name: String,
    /// The UDP port to bind. When it is taken (or not allowed) the role does not serve and
    /// reports no port, so the coordinator lists no relay; it never moves to another port.
    pub port: u16,
    /// Open the local entrance for the server's HTTPS WebSocket route.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub websocket: bool,
    /// The relay leaf certificate PEM followed by its PKCS#8 key PEM.
    pub leaf: String,
    /// The deployment CA roots host leaves must chain to, as PEM.
    pub roots: Vec<String>,
    /// Hosts whose leaves the relay refuses although they still verify (revoked or removed
    /// before their 7-day leaf expired), as canonical UUID text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<String>,
}

impl std::fmt::Debug for ServeRelay {
    /// Report the relay metadata while redacting its private key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServeRelay")
            .field("name", &self.name)
            .field("port", &self.port)
            .field("websocket", &self.websocket)
            .field("leaf", &"[REDACTED]")
            .field("roots", &self.roots.len())
            .field("revoked", &self.revoked.len())
            .finish()
    }
}

/// A node's answer to `mesh.relays`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaysReply {
    /// The node took the list.
    pub accepted: bool,
    /// The node will activate the list after its protected host DNS scope is ready.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dns_pending: bool,
    /// The UDP port its relay role listens on, while it serves one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serving: Option<u16>,
    /// The local stream entrance is listening.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub websocket: bool,
    /// Why the relay role asked for could not bind its UDP port, so the server can log the
    /// cause in its own journal: the role runs in the infraternal agent, whose log lines do
    /// not reach the operator reading the server's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_refused: Option<BindRefused>,
}

/// Why a relay role's UDP port could not be bound. A fixed set, not the OS text, so the reply
/// stays small and strictly parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindRefused {
    /// Another program already holds the port (`EADDRINUSE`).
    InUse,
    /// The account may not bind it, for example a port below 1024 without root (`EACCES`).
    NotAllowed,
    /// Any other refusal.
    Other,
    /// The node was not handed the relay's socket and must not bind the port itself: it runs
    /// socket-activated, or without root on a port below 1024 (D436, #892 plan r10). The
    /// system install's `infraternal-server-relay-udp.socket` unit is missing or could not
    /// take the port, so reinstalling is the fix.
    NeedsSocketUnit,
    /// The socket the node was handed is bound to another port than the relay list asks for:
    /// the socket unit and the server's `--relay-port` disagree (#892 plan r8). Reinstalling
    /// writes the unit for the current options.
    SocketUnitMismatch,
}

impl BindRefused {
    /// The refusal for an OS error kind from binding the port.
    #[must_use]
    pub fn from_kind(kind: std::io::ErrorKind) -> Self {
        match kind {
            std::io::ErrorKind::AddrInUse => Self::InUse,
            std::io::ErrorKind::PermissionDenied => Self::NotAllowed,
            _ => Self::Other,
        }
    }

    /// The cause in plain words, for log lines.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::InUse => "another program already uses it",
            Self::NotAllowed => "this account may not bind it",
            Self::Other => "the system refused it",
            Self::NeedsSocketUnit => "the relay needs its socket unit, and this server has none",
            Self::SocketUnitMismatch => "the relay's socket unit is for another port",
        }
    }

    /// What the operator can do about it, for log lines. A socket-unit problem is fixed by
    /// reinstalling, never by root; a bind problem by another port or no relay.
    #[must_use]
    pub const fn fix(self) -> &'static str {
        match self {
            Self::InUse | Self::NotAllowed | Self::Other => {
                "start the server with --relay-port <port> to use another port, or --no-relay to \
                 turn the relay off"
            }
            Self::NeedsSocketUnit | Self::SocketUnitMismatch => {
                "reinstall with `sudo infraternal server init --system`, or start the server with \
                 --no-relay to turn the relay off"
            }
        }
    }
}

/// Whether a node that was handed no relay socket must leave the relay off instead of binding
/// `port` itself (D436, #892 plan r10 R10-2).
///
/// It must when the server is socket-activated (`activated`, from
/// `INFRATERNAL_SOCKET_ACTIVATED=1`, which the embedded infraternal agent inherits), because
/// the socket unit then owns the port. It must also when it runs without root (`root` false)
/// and `port` is below 1024, which only a socket unit could give it. Port 0 (any free port,
/// used by tests) and a high port on a development or test run still bind as before.
#[must_use]
pub fn needs_socket_unit(port: u16, root: bool, activated: bool) -> bool {
    activated || (!root && (1..1024).contains(&port))
}

/// Whether `name` is a plain DNS host name: 1–253 bytes of lowercase letters, digits, dots
/// and hyphens, no empty label. Relay names end up in certificates and log lines.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

impl RelayList {
    /// Check every bound and name. A node refuses a list that fails, and keeps its old one.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.relays.len() <= MAX_RELAYS
            && self.relays.iter().all(|relay| {
                valid_name(&relay.name) && relay.port != 0 && relay.addresses.len() <= MAX_ADDRESSES
            })
            && self.serve.as_ref().is_none_or(|serve| {
                valid_name(&serve.name)
                    && serve.leaf.len() <= MAX_PEM
                    && !serve.roots.is_empty()
                    && serve.roots.len() <= MAX_ROOTS
                    && serve.roots.iter().all(|root| root.len() <= MAX_PEM)
                    && serve.revoked.len() <= MAX_REVOKED
                    && serve.revoked.iter().all(|host| valid_host(host))
            })
            && serde_json::to_vec(self)
                .is_ok_and(|bytes| bytes.len() <= infraternal_plugin_api::MAX_ACTION_BYTES)
    }

    /// The same list without the relay role, which is what a node saves and shows.
    #[must_use]
    pub fn public(&self) -> Self {
        Self {
            relays: self.relays.clone(),
            serve: None,
        }
    }
}

/// Whether `host` is a canonical lowercase hyphenated UUID.
fn valid_host(host: &str) -> bool {
    host.len() == 36
        && host.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}
