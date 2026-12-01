//! Return a local path MTU error when a relayed peer cannot carry an IP packet.

use crate::packet_filter::{add_checksum_bytes, pmtu_quote};

/// Build local PMTU feedback for an admitted packet that cannot fit on its next hop.
///
/// The peer address is the next hop on the host-facing point-to-point tunnel. The error
/// goes straight to the source host and never traverses the relay.
pub(super) fn packet_too_big(packet: &[u8], mtu: u16) -> Option<Vec<u8>> {
    let packet = pmtu_quote(packet)?;
    if packet.len() <= usize::from(mtu) {
        return None;
    }
    match packet[0] >> 4 {
        4 => ipv4_error(packet, mtu),
        6 => ipv6_error(packet, mtu),
        _ => None,
    }
}

/// Assemble `ICMPv4` Destination Unreachable, Fragmentation Needed (RFC 1191).
fn ipv4_error(packet: &[u8], mtu: u16) -> Option<Vec<u8>> {
    const HEADER: usize = 20;
    const QUOTE: usize = HEADER + 8;
    let original = &packet[..packet.len().min(576 - QUOTE)];
    let mut reply = vec![0; QUOTE + original.len()];
    let length = u16::try_from(reply.len()).ok()?.to_be_bytes();
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&length);
    reply[8] = 64;
    reply[9] = 1;
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);
    reply[20] = 3;
    reply[21] = 4;
    reply[26..28].copy_from_slice(&mtu.to_be_bytes());
    reply[QUOTE..].copy_from_slice(original);
    let header_sum = checksum(&[&reply[..HEADER]]);
    reply[10..12].copy_from_slice(&header_sum.to_be_bytes());
    let icmp_sum = checksum(&[&reply[HEADER..]]);
    reply[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    Some(reply)
}

/// Assemble `ICMPv6` Packet Too Big with the exact observed next-hop limit (RFC 4443).
fn ipv6_error(packet: &[u8], mtu: u16) -> Option<Vec<u8>> {
    const HEADER: usize = 40;
    const QUOTE: usize = HEADER + 8;
    let original = &packet[..packet.len().min(1280 - QUOTE)];
    let mut reply = vec![0; QUOTE + original.len()];
    let length = u16::try_from(reply.len() - HEADER).ok()?;
    reply[0] = 0x60;
    reply[4..6].copy_from_slice(&length.to_be_bytes());
    reply[6] = 58;
    reply[7] = 64;
    reply[8..24].copy_from_slice(&packet[24..40]);
    reply[24..40].copy_from_slice(&packet[8..24]);
    reply[40] = 2;
    reply[44..48].copy_from_slice(&u32::from(mtu).to_be_bytes());
    reply[QUOTE..].copy_from_slice(original);
    let length = u32::from(length).to_be_bytes();
    let icmp_sum = checksum(&[&reply[8..40], &length, &[0, 0, 0, 58], &reply[HEADER..]]);
    reply[42..44].copy_from_slice(&icmp_sum.to_be_bytes());
    Some(reply)
}

/// Internet checksum across even-length pseudo-header parts and one final message.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0_u32;
    for part in parts {
        add_checksum_bytes(&mut sum, part);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or_default()
}

/// Check the sizes, addresses and checksums of local relay MTU feedback.
#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// Quote the IPv4 header and transport bytes with the exact next-hop MTU.
    #[test]
    fn oversized_ipv4_udp_gets_fragmentation_needed() {
        let mut original = vec![0_u8; 1260];
        original[0] = 0x45;
        original[2..4].copy_from_slice(&1260_u16.to_be_bytes());
        original[6] = 0x40;
        original[8] = 64;
        original[9] = 17;
        original[12..16].copy_from_slice(&[10, 254, 0, 1]);
        original[16..20].copy_from_slice(&[10, 254, 0, 2]);
        original[20..26].copy_from_slice(&[0x13, 0x88, 0x13, 0x89, 4, 216]);
        let reply = packet_too_big(&original, 1104).expect("IPv4 fragmentation needed");
        assert_eq!(&reply[12..20], &[10, 254, 0, 2, 10, 254, 0, 1]);
        assert_eq!(reply[9], 1);
        assert_eq!(&reply[20..22], &[3, 4]);
        assert_eq!(&reply[26..28], &1104_u16.to_be_bytes());
        assert_eq!(&reply[28..], &original[..reply.len() - 28]);
        assert!(reply.len() >= 28 + 20 + 8);
        assert_eq!(checksum(&[&reply[..20]]), 0);
        assert_eq!(checksum(&[&reply[20..]]), 0);
        assert!(packet_too_big(&original, 1260).is_none());
    }

    /// Advertise the measured budget and keep the `ICMPv6` packet within 1280 bytes.
    #[test]
    fn oversized_ipv6_udp_gets_packet_too_big() {
        let mut original = vec![0_u8; 1280];
        original[0] = 0x60;
        original[4..6].copy_from_slice(&1240_u16.to_be_bytes());
        original[6] = 17;
        original[7] = 64;
        original[8] = 0xfd;
        original[23] = 1;
        original[24] = 0xfd;
        original[39] = 2;
        original[40..46].copy_from_slice(&[0x13, 0x88, 0x13, 0x89, 4, 216]);
        let reply = packet_too_big(&original, 1104).expect("IPv6 packet too big");
        assert_eq!(reply[6], 58);
        assert_eq!(&reply[8..24], &original[24..40]);
        assert_eq!(&reply[24..40], &original[8..24]);
        assert_eq!(&reply[40..42], &[2, 0]);
        assert_eq!(&reply[44..48], &1104_u32.to_be_bytes());
        assert_eq!(reply.len(), 1280);
        assert_eq!(&reply[48..], &original[..1232]);
        assert_eq!(
            checksum(&[
                &reply[8..40],
                &1240_u32.to_be_bytes(),
                &[0, 0, 0, 58],
                &reply[40..]
            ]),
            0
        );
    }
}
