//! Verify the data path with an ordinary echo inside the authenticated tunnel.

use socket2::{Domain, Protocol, SockFilter, SockRef, Socket, Type};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};

/// Identify echoes owned by the path check before waking the monitor.
const MAGIC: [u8; 4] = *b"Ifdp";
/// ICMP header, marker and nonce.
const LENGTH: usize = 20;

/// An interface-bound socket that only receives this monitor's echo replies.
pub(super) struct Echo(tokio::net::UdpSocket);

impl Echo {
    /// Keep checks in the mesh and let the normal traffic rules handle them.
    pub(super) fn open() -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
        socket.bind_device(Some(crate::wireguard::INTERFACE.as_bytes()))?;
        socket.attach_filter(&[
            SockFilter::new(0xb1, 0, 0, 0), // X = IPv4 header length.
            SockFilter::new(0x48, 0, 0, 0), // ICMP type and code.
            SockFilter::new(0x15, 0, 3, 0), // Echo reply with no code.
            SockFilter::new(0x40, 0, 0, 8), // Echo payload begins after its header.
            SockFilter::new(0x15, 0, 1, u32::from_be_bytes(MAGIC)),
            SockFilter::new(0x06, 0, 0, 80),
            SockFilter::new(0x06, 0, 0, 0),
        ])?;
        socket.set_nonblocking(true)?;
        Ok(Self(tokio::net::UdpSocket::from_std(socket.into())?))
    }

    /// Send one echo request without waiting for a socket writer.
    pub(super) fn send(&self, ip: Ipv4Addr, nonce: u64) -> io::Result<()> {
        SockRef::from(&self.0)
            .send_to(&request(nonce), &SocketAddr::from((ip, 0)).into())
            .map(|_| ())
    }

    /// Read a nonce from an echo reply addressed to this tunnel interface.
    pub(super) async fn receive(&self) -> io::Result<(Ipv4Addr, u64)> {
        let mut packet = [0; 80];
        loop {
            let (length, source) = self.0.recv_from(&mut packet).await?;
            if let SocketAddr::V4(source) = source
                && let Some(nonce) = reply(&packet[..length])
            {
                return Ok((*source.ip(), nonce));
            }
        }
    }
}

/// Form an IPv4 echo request with the nonce in its reflected payload.
fn request(nonce: u64) -> [u8; LENGTH] {
    let mut packet = [0; LENGTH];
    packet[0] = 8;
    packet[4..6].copy_from_slice(&MAGIC[..2]);
    packet[8..12].copy_from_slice(&MAGIC);
    packet[12..].copy_from_slice(&nonce.to_be_bytes());
    let checksum = checksum(&packet);
    packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// Validate the type, checksum and marker before returning the nonce.
fn reply(packet: &[u8]) -> Option<u64> {
    let first = *packet.first()?;
    let header = usize::from(first & 15) * 4;
    let message: &[u8; LENGTH] = packet.get(header..)?.try_into().ok()?;
    if first >> 4 != 4
        || header < 20
        || message[..2] != [0, 0]
        || message[8..12] != MAGIC
        || checksum(message) != 0
    {
        return None;
    }
    Some(u64::from_be_bytes(message[12..].try_into().ok()?))
}

/// The one's-complement checksum over the even-length ICMP message.
fn checksum(packet: &[u8; LENGTH]) -> u16 {
    let mut sum = 0_u32;
    for [high, low] in packet.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([*high, *low]));
    }
    while sum > u32::from(u16::MAX) {
        sum = (sum >> 16) + (sum & u32::from(u16::MAX));
    }
    !u16::try_from(sum).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    //! The receiver accepts a complete reply with the expected marker and checksum.

    use super::*;

    /// Reject truncation and a corrupted nonce in an otherwise matching packet.
    #[test]
    fn echo_reply_validates_the_header_and_payload() {
        let mut packet = [0; 20 + LENGTH];
        packet[0] = 0x45;
        let mut message = request(7);
        assert_eq!(checksum(&message), 0);
        message[0] = 0;
        message[2..4].fill(0);
        let sum = checksum(&message);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        packet[20..].copy_from_slice(&message);
        assert_eq!(reply(&packet), Some(7));
        assert_eq!(reply(&packet[..39]), None);
        packet[39] ^= 1;
        assert_eq!(reply(&packet), None);
    }
}
