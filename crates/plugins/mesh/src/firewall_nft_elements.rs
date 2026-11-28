//! Atomic netlink updates of the existing mesh guard's two plain address sets.
//!
//! Full rulesets still go through the guard renderer. This module writes only literal address
//! elements to the fixed sets the renderer owns, in one acknowledged kernel transaction.

use super::TABLE;
use crate::netlink::{DATAGRAM_BYTES, NESTED, Socket, append_request, attribute};
use nix::sys::socket::SockProtocol;
use std::{
    collections::BTreeSet,
    io,
    net::{Ipv4Addr, Ipv6Addr},
};

/// The Netfilter subsystem for nftables in Linux's nfnetlink UAPI.
const NFTABLES: u16 = 10 << 8;
/// Batch framing uses an unspecified family and the nftables subsystem in network byte order.
const BATCH_HEADER: [u8; 4] = [0, 0, 0, 10];
/// Ordinary set operations name the `inet` family and use no resource ID.
const INET_HEADER: [u8; 4] = [1, 0, 0, 0];
/// Address additions create missing elements and accept elements already present.
const NEW_SET_ELEMENT: u16 = NFTABLES | 0x0c;
/// Address removals fail if the expected element is missing.
const DELETE_SET_ELEMENT: u16 = NFTABLES | 0x0e;

/// Addresses to add or delete in each of the guard's existing sets.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Elements {
    /// IPv4 addresses to insert.
    pub(super) add4: Vec<Ipv4Addr>,
    /// IPv4 addresses to remove.
    pub(super) remove4: Vec<Ipv4Addr>,
    /// IPv6 addresses to insert.
    pub(super) add6: Vec<Ipv6Addr>,
    /// IPv6 addresses to remove.
    pub(super) remove6: Vec<Ipv6Addr>,
}

impl Elements {
    /// Diff the guard's existing and wanted plain address sets.
    pub(super) fn between(
        old4: &BTreeSet<Ipv4Addr>,
        old6: &BTreeSet<Ipv6Addr>,
        new4: &BTreeSet<Ipv4Addr>,
        new6: &BTreeSet<Ipv6Addr>,
    ) -> Option<Self> {
        let changes = Self {
            add4: new4.difference(old4).copied().collect(),
            remove4: old4.difference(new4).copied().collect(),
            add6: new6.difference(old6).copied().collect(),
            remove6: old6.difference(new6).copied().collect(),
        };
        if changes.add4.is_empty()
            && changes.remove4.is_empty()
            && changes.add6.is_empty()
            && changes.remove6.is_empty()
        {
            None
        } else {
            Some(changes)
        }
    }

    /// Encode the four element lists into one bounded nfnetlink batch datagram and its
    /// operation sequence range.
    pub(super) fn encode_batch(&self) -> io::Result<(Vec<u8>, std::ops::RangeInclusive<u32>)> {
        let mut wire = Vec::new();
        append_request(&mut wire, 16, 0, 1, &BATCH_HEADER)?;
        let mut sequence = 2;
        append_elements(
            &mut wire,
            &mut sequence,
            b"mesh4\0",
            true,
            self.add4.iter().map(Ipv4Addr::octets),
        )?;
        append_elements(
            &mut wire,
            &mut sequence,
            b"mesh4\0",
            false,
            self.remove4.iter().map(Ipv4Addr::octets),
        )?;
        append_elements(
            &mut wire,
            &mut sequence,
            b"mesh6\0",
            true,
            self.add6.iter().map(Ipv6Addr::octets),
        )?;
        append_elements(
            &mut wire,
            &mut sequence,
            b"mesh6\0",
            false,
            self.remove6.iter().map(Ipv6Addr::octets),
        )?;
        if sequence == 2 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        append_request(&mut wire, 17, 0, sequence, &BATCH_HEADER)?;
        Ok((wire, 2..=sequence - 1))
    }

    /// Commit these four element lists atomically. Oversized changes or uncertain replies
    /// return an error so the caller can use the full ruleset transaction.
    pub(super) fn apply(&self) -> io::Result<()> {
        let (wire, operations) = self.encode_batch()?;
        Socket::open(SockProtocol::NetlinkNetFilter)?.acknowledge_batch(&wire, operations)
    }
}

/// Append one request for a nonempty list of plain addresses in a fixed guard set.
fn append_elements<const WIDTH: usize>(
    wire: &mut Vec<u8>,
    sequence: &mut u32,
    set: &[u8],
    add: bool,
    addresses: impl Iterator<Item = [u8; WIDTH]>,
) -> io::Result<()> {
    let mut elements = Vec::new();
    let mut data = Vec::new();
    let mut key = Vec::new();
    for address in addresses {
        // The nesting follows nftables' set-elem-list, list-elem and data attribute sets.
        data.clear();
        attribute(&mut data, 1, &address)?;
        key.clear();
        attribute(&mut key, 1 | NESTED, &data)?;
        attribute(&mut elements, 1 | NESTED, &key)?;
        if elements.len() > DATAGRAM_BYTES.saturating_sub(wire.len()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    if elements.is_empty() {
        return Ok(());
    }
    let mut payload = INET_HEADER.to_vec();
    attribute(&mut payload, 1, format!("{TABLE}\0").as_bytes())?;
    attribute(&mut payload, 2, set)?;
    attribute(&mut payload, 3 | NESTED, &elements)?;
    let (kind, flags) = if add {
        (NEW_SET_ELEMENT, 4 | 0x400)
    } else {
        (DELETE_SET_ELEMENT, 4)
    };
    append_request(wire, kind, flags, *sequence, &payload)?;
    *sequence += 1;
    Ok(())
}

/// Unit tests for bounded nfnetlink set-element batch encoding.
#[cfg(test)]
mod tests {
    use super::*;

    /// Batches within `DATAGRAM_BYTES` encode cleanly, while batches past 60 KiB return
    /// `InvalidInput` before touching a netlink socket so the caller falls back to full `nft`
    /// replacement (#260 J1357 P2).
    #[test]
    fn oversized_element_batch_returns_invalid_input_at_60_kib_boundary() {
        let addr6 = |index: u16| Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 1, index);
        // Each IPv6 element adds 28 bytes (4 list + 4 key + 4 data + 16 octets).
        // 2,000 elements fit comfortably under 60 KiB; 2,300 exceed DATAGRAM_BYTES.
        let within = Elements {
            add4: Vec::new(),
            remove4: Vec::new(),
            add6: (1..=2_000).map(addr6).collect(),
            remove6: Vec::new(),
        };
        let encoded = within.encode_batch();
        assert!(encoded.is_ok(), "2,000 IPv6 elements fit under 60 KiB");
        if let Ok((wire, ops)) = encoded {
            assert!(wire.len() <= DATAGRAM_BYTES);
            assert_eq!(ops, 2..=2);
        }

        let oversized = Elements {
            add4: Vec::new(),
            remove4: Vec::new(),
            add6: (1..=2_300).map(addr6).collect(),
            remove6: Vec::new(),
        };
        assert_eq!(
            oversized.encode_batch().map_err(|error| error.kind()),
            Err(io::ErrorKind::InvalidInput)
        );
        assert_eq!(
            oversized.apply().map_err(|error| error.kind()),
            Err(io::ErrorKind::InvalidInput)
        );
    }
}
