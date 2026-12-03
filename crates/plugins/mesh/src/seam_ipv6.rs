//! Direct-path probes over the same UDP port on native IPv6 and on IPv4.

use super::{IPPROTO_RAW, SNAP, Seam, checksum, tap};
use infraternal_mesh_node::direct_probe::PING;
use socket2::{Domain, Protocol, SockAddr, SockFilter, Socket, Type};
use std::{
    io,
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
};

/// An authenticated-probe datagram in either family.
pub(crate) struct DirectPacket {
    pub(crate) source: SocketAddr,
    pub(crate) payload: Vec<u8>,
}

/// Optional IPv6 socket pair. A machine with IPv6 disabled still serves IPv4.
struct V6 {
    raw: Socket,
    tap: tokio::net::UdpSocket,
}

/// Read one control family from the port the engine already owns.
pub(crate) struct DirectSeam {
    v4: Seam,
    v6: Option<V6>,
}

impl DirectSeam {
    /// Open the two filtered sockets before any application traffic is sampled.
    pub(crate) fn open(port: u16) -> io::Result<Self> {
        const MAGIC: [u8; 4] = [PING, 0, 0, 0];
        const MASK: u32 = 0xfeff_ffff;
        Ok(Self {
            v4: Seam::open_for(port, MAGIC, MASK)?,
            v6: V6::open(port, MAGIC, MASK).ok(),
        })
    }

    /// Whether this direct socket can represent the active endpoint.
    pub(crate) fn supports(&self, destination: SocketAddr) -> bool {
        match destination {
            SocketAddr::V4(_) => true,
            SocketAddr::V6(destination) => self.v6.is_some() && destination.scope_id() == 0,
        }
    }

    /// Send one probe over the same underlay tuple as the installed mesh peer.
    pub(crate) fn send(&self, destination: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match destination {
            SocketAddr::V4(endpoint) => self.v4.send(endpoint, payload),
            SocketAddr::V6(endpoint) => self.v6.as_ref().ok_or(io::ErrorKind::Unsupported)?.send(
                self.v4.port(),
                endpoint,
                payload,
            ),
        }
    }

    /// Wait for a probe of either family without waking on unrelated packets.
    pub(crate) async fn recv(&self) -> io::Result<DirectPacket> {
        let v4 = async {
            let packet = self.v4.recv().await?;
            Ok(DirectPacket {
                source: packet.source.into(),
                payload: packet.payload,
            })
        };
        if let Some(v6) = &self.v6 {
            tokio::select! {
                packet = v4 => packet,
                packet = v6.recv(self.v4.port()) => packet,
            }
        } else {
            v4.await
        }
    }
}

impl V6 {
    /// Linux sets `HDRINCL` when `IPPROTO_RAW` is chosen. UDP header fields stay
    /// in our packet, including the engine's source port.
    fn open(port: u16, magic: [u8; 4], mask: u32) -> io::Result<Self> {
        let raw = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::from(IPPROTO_RAW)))?;
        raw.set_cloexec(true)?;
        raw.set_nonblocking(true)?;
        Ok(Self {
            raw,
            tap: tap(0x86dd, &filter(port, magic, mask))?,
        })
    }

    /// Get the route-selected local address without sending a datagram, then issue the probe.
    fn send(&self, port: u16, destination: SocketAddrV6, payload: &[u8]) -> io::Result<()> {
        let route = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
        route.connect(destination)?;
        let SocketAddr::V6(source) = route.local_addr()? else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let packet = datagram(*source.ip(), port, destination, payload)?;
        let mut address = destination;
        // A raw IPv6 socket interprets the sockaddr port as a protocol number.
        address.set_port(17);
        self.raw
            .send_to(&packet, &SockAddr::from(SocketAddr::V6(address)))?;
        Ok(())
    }

    /// The filter admits only a short UDP header with matching magic.
    async fn recv(&self, port: u16) -> io::Result<DirectPacket> {
        let mut bytes = [0; SNAP as usize];
        loop {
            let length = self.tap.recv(&mut bytes).await?;
            if let Some(packet) = parse(&bytes[..length], port) {
                return Ok(packet);
            }
        }
    }
}

/// Only incoming UDP without extension headers can be one of our IPv6 probes.
fn filter(port: u16, magic: [u8; 4], mask: u32) -> [SockFilter; 11] {
    [
        SockFilter::new(0x20, 0, 0, 0xffff_f004), // ancillary packet type
        SockFilter::new(0x15, 8, 0, 4),           // reject PACKET_OUTGOING
        SockFilter::new(0x30, 0, 0, 6),           // next header
        SockFilter::new(0x15, 0, 6, 17),          // UDP
        SockFilter::new(0x28, 0, 0, 42),          // destination port
        SockFilter::new(0x15, 0, 4, u32::from(port)),
        SockFilter::new(0x20, 0, 0, 48), // first word of the UDP payload
        SockFilter::new(0x54, 0, 0, mask),
        SockFilter::new(0x15, 0, 1, u32::from_be_bytes(magic)),
        SockFilter::new(0x06, 0, 0, SNAP),
        SockFilter::new(0x06, 0, 0, 0),
    ]
}

/// Encode a short IPv6 UDP datagram with its required checksum.
fn datagram(
    source: Ipv6Addr,
    port: u16,
    destination: SocketAddrV6,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let length = u16::try_from(8 + payload.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let source = source.octets();
    let target = destination.ip().octets();
    let mut bytes = Vec::with_capacity(40 + usize::from(length));
    bytes.extend_from_slice(&[0x60, 0, 0, 0]);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&[17, 64]);
    bytes.extend_from_slice(&source);
    bytes.extend_from_slice(&target);
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.extend_from_slice(&destination.port().to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(payload);
    let sum = checksum(&source, &target, &bytes[40..]);
    bytes[46..48].copy_from_slice(&sum.to_be_bytes());
    Ok(bytes)
}

/// Recover only the source and UDP payload from the bounded tap copy.
fn parse(packet: &[u8], port: u16) -> Option<DirectPacket> {
    if packet.first()? >> 4 != 6 || *packet.get(6)? != 17 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes(packet.get(4..6)?.try_into().ok()?));
    let udp = packet.get(40..40 + length)?;
    if u16::from_be_bytes(udp.get(2..4)?.try_into().ok()?) != port
        || usize::from(u16::from_be_bytes(udp.get(4..6)?.try_into().ok()?)) != length
    {
        return None;
    }
    let address = Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(8..24)?).ok()?);
    let source = u16::from_be_bytes(udp.get(..2)?.try_into().ok()?);
    Some(DirectPacket {
        source: SocketAddrV6::new(address, source, 0, 0).into(),
        payload: udp.get(8..)?.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    //! The raw socket's complete IPv6 datagram fits the bounded packet tap.
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The tap recovers the matching UDP tuple and rejects every truncation.
    #[test]
    fn ipv6_probe_round_trips() {
        let source = "2001:db8::1".parse().unwrap();
        let destination = "[2001:db8::2]:5001".parse().unwrap();
        let packet = datagram(source, 5000, destination, b"probe").unwrap();
        assert_eq!(
            parse(&packet, 5001).unwrap().source,
            SocketAddrV6::new(source, 5000, 0, 0).into()
        );
        assert_eq!(parse(&packet, 5001).unwrap().payload, b"probe");
        assert!(parse(&packet, 5002).is_none());
        for length in 0..packet.len() {
            assert!(parse(&packet[..length], 5001).is_none());
        }
    }
}
