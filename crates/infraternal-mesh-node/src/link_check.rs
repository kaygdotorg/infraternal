//! Define the bounded IPv4 tunnel echo admitted by both mesh policy engines (D235).
//!
//! An exact header and payload shape reserves this exchange for mesh addresses.
//! The nonce matches a reply to an outstanding check. It confers no application access.

use crate::policy::rules::TrafficPolicy;

/// Bytes that distinguish a tunnel check from an application echo.
pub const MAGIC: [u8; 4] = *b"Ifdp";
/// The reserved ICMP echo identifier.
pub const IDENTIFIER: u16 = u16::from_be_bytes([MAGIC[0], MAGIC[1]]);
/// Echo header, marker and nonce, in bytes.
pub const MESSAGE_LEN: usize = 20;
/// A header without options followed by the complete echo.
pub const PACKET_LEN: u16 = 40;
/// Maximum echo requests and replies per peer and direction per second.
pub const RATE: u64 = 2;

/// The two reserved ICMP types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// A node is checking whether its peer still receives traffic.
    Request,
    /// The peer echoes the nonce.
    Reply,
}

/// Whether the opening direction lacks an ordinary ICMP grant. Replies follow the
/// request's direction, so an already permitted exchange keeps its ordinary flow.
#[must_use]
pub fn needs_exception(
    incoming: bool,
    kind: Kind,
    inbound: &TrafficPolicy,
    outbound: &TrafficPolicy,
) -> bool {
    let request_from_peer = incoming == (kind == Kind::Request);
    !matches!(
        if request_from_peer { inbound } else { outbound },
        TrafficPolicy::All
    )
}

/// Build the fixed-size request. The kernel supplies the IPv4 header.
#[must_use]
pub fn request(nonce: u64) -> [u8; MESSAGE_LEN] {
    let mut message = [0; MESSAGE_LEN];
    message[0] = 8;
    message[4..6].copy_from_slice(&IDENTIFIER.to_be_bytes());
    message[8..12].copy_from_slice(&MAGIC);
    message[12..].copy_from_slice(&nonce.to_be_bytes());
    let sum = checksum(&message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    message
}

/// Recognise an unfragmented echo without IP options or extra payload.
#[must_use]
pub fn kind(packet: &[u8]) -> Option<Kind> {
    let packet: &[u8; PACKET_LEN as usize] = packet.try_into().ok()?;
    if packet[0] != 0x45
        || packet[2..4] != PACKET_LEN.to_be_bytes()
        || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
        || packet[9] != 1
        || packet[21] != 0
        || packet[24..26] != IDENTIFIER.to_be_bytes()
        || packet[26..28] != [0, 0]
        || packet[28..32] != MAGIC
    {
        return None;
    }
    match packet[20] {
        8 => Some(Kind::Request),
        0 => Some(Kind::Reply),
        _ => None,
    }
}

/// Verify the reflected checksum and read the nonce from a reserved reply.
#[must_use]
pub fn reply(packet: &[u8]) -> Option<u64> {
    if kind(packet) != Some(Kind::Reply) || checksum(packet.get(20..)?.try_into().ok()?) != 0 {
        return None;
    }
    Some(u64::from_be_bytes(packet.get(32..)?.try_into().ok()?))
}

/// The one's-complement checksum over the even-length ICMP message.
fn checksum(message: &[u8; MESSAGE_LEN]) -> u16 {
    let mut sum = 0_u32;
    for [high, low] in message.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([*high, *low]));
    }
    while sum > u32::from(u16::MAX) {
        sum = (sum >> 16) + (sum & u32::from(u16::MAX));
    }
    !u16::try_from(sum).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    //! Normal echoes and malformed reserved frames must take the ordinary policy path.

    use super::*;

    /// Exact requests and replies match. Fragments, different identifiers and extra data do not.
    #[test]
    fn link_echo_has_one_wire_shape() {
        let mut packet = [0; PACKET_LEN as usize];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&PACKET_LEN.to_be_bytes());
        packet[9] = 1;
        let mut message = request(7);
        assert_eq!(checksum(&message), 0);
        packet[20..].copy_from_slice(&message);
        assert_eq!(kind(&packet), Some(Kind::Request));
        message[0] = 0;
        message[2..4].fill(0);
        let sum = checksum(&message);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        packet[20..].copy_from_slice(&message);
        assert_eq!(reply(&packet), Some(7));
        assert_eq!(reply(&packet[..39]), None);
        packet[39] ^= 1;
        assert_eq!(reply(&packet), None);
        packet[6] = 0x20;
        assert_eq!(kind(&packet), None);
        packet[6] = 0;
        packet[24] ^= 1;
        assert_eq!(kind(&packet), None);
    }
}
