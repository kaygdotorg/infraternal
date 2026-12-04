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
use std::{fmt::Write as _, io, os::fd::OwnedFd, path::PathBuf, sync::Arc};
use tokio::io::{Interest, unix::AsyncFd};

/// The application-owned table is local to this network namespace.
const TABLE: &str = "infraternal_direct_activity";
/// Netlink message kind for a packet notification from the log group.
const NFLOG_PACKET: u16 = 4 << 8;
/// Netlink message kind for changing the log group configuration.
const NFLOG_CONFIG: u16 = NFLOG_PACKET + 1;
/// Netlink request flag that asks the kernel to acknowledge the change.
const NETLINK_ACK: u16 = 4;
/// Configuration attribute that carries a log group command.
const CONFIG_COMMAND: u16 = 1;
/// Configuration attribute that sets the packet copy mode.
const CONFIG_MODE: u16 = 2;
/// Command value for binding the listener to a log group.
const CONFIG_BIND: u8 = 1;
/// Copy mode that reports metadata without copying packet bytes.
const COPY_METADATA: u8 = 1;
/// Packet attribute that carries the label set by the sampling rule.
const ATTR_PREFIX: u16 = 10;
/// Identify the monitor's echo requests and replies so sampling does not feed itself.
pub(crate) const ECHO_MAGIC: [u8; 4] = *b"Ifdp";

/// Bounded kernel notifications and the nftables transaction that enables them.
pub(crate) struct Activity {
    pub(crate) receiver: Arc<Listener>,
    nft: PathBuf,
    rules: String,
}

/// Each watch has its own group while a previous socket finishes closing.
pub(crate) struct Listener {
    socket: AsyncFd<OwnedFd>,
    group: u16,
}

impl Activity {
    /// Bind before installing rules. Another subscriber's group is left alone.
    pub(crate) fn open() -> io::Result<Self> {
        let nft = crate::firewall::nft()?;
        let mut socket = Socket::open(SockProtocol::NetlinkNetFilter)?;
        let random = infraternal_mesh_node::direct_probe::challenge()
            .ok_or_else(|| io::Error::other("could not choose NFLOG group"))?;
        let group = 40_000 + u16::try_from(random % 20_000).map_err(io::Error::other)?;
        let [high, low] = group.to_be_bytes();
        let mut header = vec![0, 0, high, low];
        netlink::attribute(&mut header, CONFIG_COMMAND, &[CONFIG_BIND])?;
        netlink::attribute(&mut header, CONFIG_MODE, &[0, 0, 0, 0, COPY_METADATA, 0])?;
        socket.request(NFLOG_CONFIG, NETLINK_ACK, &header)?;
        fcntl(&socket, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        // SAFETY: This transfers an OwnedFd. Only this registration owns it,
        // and the listener never replaces or closes the fd behind Tokio.
        #[expect(
            unsafe_code,
            reason = "register the owned netlink descriptor with Tokio"
        )]
        let socket =
            unsafe { AsyncFd::register_with_interest(socket.into_fd(), Interest::READABLE) }
                .map_err(|error| error.into_parts().1)?;
        Ok(Self {
            receiver: Arc::new(Listener { socket, group }),
            nft,
            rules: String::new(),
        })
    }

    /// Replace all selectors in one transaction after a successful mesh policy install.
    pub(crate) fn replace(&mut self, config: &Config) -> io::Result<()> {
        let rules = rules(config, self.receiver.group);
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
fn rules(config: &Config, group: u16) -> String {
    let mut result =
        format!("add table inet {TABLE}\ndelete table inet {TABLE}\nadd table inet {TABLE}\n");
    let _ = writeln!(
        result,
        "add chain inet {TABLE} sample {{ type filter hook postrouting priority 300; policy accept; }}"
    );
    let _ = writeln!(
        result,
        "add chain inet {TABLE} peers\n\
         add rule inet {TABLE} sample oifname \"{INTERFACE}\" icmp type {{ echo-request, echo-reply }} @th,64,32 {:#010x} return\n\
         add rule inet {TABLE} sample oifname \"{INTERFACE}\" jump peers",
        u32::from_be_bytes(ECHO_MAGIC)
    );
    for (node, policy) in &config.peers {
        if !policy.has_network_access() {
            continue;
        }
        let chain = format!("p{}", node.0);
        let _ = writeln!(
            result,
            "add chain inet {TABLE} {chain}\nadd rule inet {TABLE} {chain} limit rate 2/second burst 1 packets log prefix \"ifr:{}\" group {group} queue-threshold 1",
            node.0
        );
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
                "add rule inet {TABLE} peers {family} daddr {route} goto {chain}",
            );
        }
    }
    result
}

/// Wait for kernel metadata. Control records from userspace are never accepted.
pub(crate) async fn next(listener: &Listener, buffer: &mut [u8]) -> io::Result<Vec<NodeId>> {
    loop {
        let mut ready = listener.socket.readable().await?;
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
        if sender.is_none_or(|sender| sender.pid() != 0) || length >= buffer.len() {
            continue;
        }
        if let Ok(peers) = decode(&buffer[..length], listener.group) {
            return Ok(peers);
        }
    }
}

/// Decode prefix metadata only. A malformed notification starts no probe.
fn decode(bytes: &[u8], group: u16) -> io::Result<Vec<NodeId>> {
    let group = group.to_be_bytes();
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

#[cfg(test)]
mod tests {
    //! A stale netlink group or malformed prefix selects no peer.
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Read only a tagged packet from this listener's group.
    #[test]
    fn stale_activity_never_arms_a_probe() {
        let mut payload = vec![2, 0, 0xa0, 0x01];
        netlink::attribute(&mut payload, ATTR_PREFIX, b"ifr:42\0").unwrap();
        netlink::attribute(&mut payload, ATTR_PREFIX, b"ifr:43").unwrap();
        let mut wire = Vec::new();
        netlink::append_request(&mut wire, NFLOG_PACKET, 0, 0, &payload).unwrap();
        assert_eq!(decode(&wire, 0xa001).unwrap(), vec![NodeId(42)]);
        assert_eq!(decode(&wire, 0xa002).unwrap(), Vec::<NodeId>::new());
    }
}
