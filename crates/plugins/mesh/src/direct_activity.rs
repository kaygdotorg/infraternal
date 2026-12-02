//! Report real outbound traffic from either Linux engine without a polling timer.
//!
//! A small nftables observer runs after policy filters on the shared mesh interface.
//! The kernel's token bucket admits the first packet, then at most two samples a
//! second per peer. NFLOG carries only the local selector. No packet bytes are copied.

use crate::{
    dataplane::Config,
    netlink::{self, Socket},
    policy::model::NodeId,
    wireguard::INTERFACE,
};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::socket::{NetlinkAddr, SockProtocol, recvfrom},
};
use std::{fmt::Write as _, io, path::PathBuf, sync::Arc};
use tokio::io::unix::AsyncFd;

/// The application-owned table and NFLOG group are local to this network namespace.
const TABLE: &str = "infraternal_direct_activity";
const GROUP: u16 = 53_705;
const NFLOG_PACKET: u16 = 4 << 8;
const NFLOG_CONFIG: u16 = NFLOG_PACKET + 1;
const NETLINK_ACK: u16 = 4;
const CONFIG_COMMAND: u16 = 1;
const CONFIG_MODE: u16 = 2;
const CONFIG_BIND: u8 = 1;
const COPY_METADATA: u8 = 1;
const ATTR_PREFIX: u16 = 10;

/// Bounded kernel notifications and the nftables transaction that enables them.
pub(crate) struct Activity {
    pub(crate) receiver: Arc<AsyncFd<Socket>>,
    nft: PathBuf,
    rules: String,
}

impl Activity {
    /// Bind before installing rules. Another subscriber's group is left alone.
    pub(crate) fn open() -> io::Result<Self> {
        let nft = crate::firewall::nft()?;
        let mut socket = Socket::open(SockProtocol::NetlinkNetFilter)?;
        let group = GROUP.to_be_bytes();
        let mut header = vec![0, 0, group[0], group[1]];
        netlink::attribute(&mut header, CONFIG_COMMAND, &[CONFIG_BIND])?;
        netlink::attribute(&mut header, CONFIG_MODE, &[0, 0, 0, 0, COPY_METADATA, 0])?;
        socket.request(NFLOG_CONFIG, NETLINK_ACK, &header)?;
        fcntl(&socket, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        Ok(Self {
            receiver: Arc::new(AsyncFd::new(socket)?),
            nft,
            rules: String::new(),
        })
    }

    /// Replace all selectors in one transaction after a successful mesh policy install.
    pub(crate) fn replace(&mut self, config: &Config) -> io::Result<()> {
        let rules = rules(config);
        if self.rules != rules {
            crate::firewall::run(&self.nft, &["-f", "-"], &rules)?;
            self.rules = rules;
        }
        Ok(())
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        if !self.rules.is_empty() {
            let _ = crate::firewall::run(
                &self.nft,
                &["-f", "-"],
                &format!("delete table inet {TABLE}\n"),
            );
        }
    }
}

/// Match routed destinations only after the packet has survived the access filter.
fn rules(config: &Config) -> String {
    let mut result =
        format!("add table inet {TABLE}\ndelete table inet {TABLE}\nadd table inet {TABLE}\n");
    let _ = writeln!(
        result,
        "add chain inet {TABLE} sample {{ type filter hook postrouting priority 300; policy accept; }}"
    );
    for (node, policy) in &config.peers {
        if !policy.has_network_access() {
            continue;
        }
        let routes = policy
            .peer
            .routed_addresses()
            .map(|ip| (ip.is_ipv4(), ip.to_string()))
            .chain(
                policy
                    .networks
                    .through
                    .iter()
                    .map(|route| (route.network.is_ipv4(), route.network.to_string())),
            );
        for (v4, route) in routes {
            let family = if v4 { "ip" } else { "ip6" };
            let _ = writeln!(
                result,
                "add rule inet {TABLE} sample oifname \"{INTERFACE}\" {family} daddr {route} limit rate 2/second burst 1 packets log prefix \"ifr:{}\" group {GROUP} queue-threshold 1",
                node.0
            );
        }
    }
    result
}

/// Wait for kernel metadata. Control records from userspace are never accepted.
pub(crate) async fn next(socket: &AsyncFd<Socket>, buffer: &mut [u8]) -> io::Result<Vec<NodeId>> {
    loop {
        let mut ready = socket.readable().await?;
        let received = ready.try_io(|fd| {
            use std::os::fd::AsRawFd as _;
            recvfrom::<NetlinkAddr>(fd.get_ref().as_raw_fd(), buffer).map_err(io::Error::from)
        });
        let Ok(received) = received else {
            continue;
        };
        let (length, sender) = match received {
            Err(error) if error.raw_os_error() == Some(nix::libc::ENOBUFS) => continue,
            result => result?,
        };
        if !sender.is_some_and(|sender| sender.pid() == 0) || length >= buffer.len() {
            continue;
        }
        if let Ok(peers) = decode(&buffer[..length]) {
            return Ok(peers);
        }
    }
}

/// Decode prefix metadata only. A malformed notification starts no probe.
fn decode(bytes: &[u8]) -> io::Result<Vec<NodeId>> {
    let group = GROUP.to_be_bytes();
    let mut peers = Vec::new();
    for message in netlink::messages(bytes)? {
        let [_, 0, high, low, attributes @ ..] = message.payload else {
            continue;
        };
        if message.kind != NFLOG_PACKET || [*high, *low] != group {
            continue;
        }
        for field in netlink::attributes(attributes)? {
            if field.kind == ATTR_PREFIX
                && let Some(peer) = field.payload.strip_prefix(b"ifr:")
                && let Some(peer) = peer.strip_suffix(&[0])
                && let Ok(peer) = std::str::from_utf8(peer)
                && let Ok(peer) = peer.parse()
            {
                peers.push(NodeId(peer));
            }
        }
    }
    Ok(peers)
}
