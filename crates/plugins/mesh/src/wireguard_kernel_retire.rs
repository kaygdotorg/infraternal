//! Moves a node that an earlier version left on a kernel `WireGuard` link to `GotaTun`, once, at
//! update (owner, 2026-12-05, #260).
//!
//! `GotaTun` is the only mesh engine. Since D346 every restart without the per-machine opt-out
//! already moved its node to `GotaTun`, so only a machine that had chosen kernel `WireGuard` can
//! still hold such a link when it updates. Its private key lives only inside the kernel device,
//! so this module reads it once from the proven link, saves it as the node's `GotaTun` key file
//! and deletes the link. The node then starts on `GotaTun` with the same public key: peers and
//! the coordinator see no change, and nothing is refused.
//!
//! This is not a way to run kernel `WireGuard`: nothing here creates, configures or adopts a
//! kernel link. Once every node has updated, this module and its caller can be deleted.

use super::{Device, Socket, attribute, netlink, parse_owner};
use crate::policy::model::PublicKey;
use nix::sys::socket::SockProtocol;
use std::io;
use zeroize::Zeroizing;

/// The owner marker on kernel links created since D340: it names the creating node's key.
const KERNEL_OWNER_PREFIX: &[u8] = b"infraternal.mesh.v2:";
/// The unbound marker on kernel links created before D340.
const KERNEL_ALIAS: &[u8] = b"infraternal.mesh.v1\0";

/// A marked kernel `WireGuard` link under the shared mesh name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KernelLink {
    ifindex: u32,
    /// The key its marker names; `None` for the unbound pre-D340 marker.
    owner: Option<PublicKey>,
}

/// Retire this installation's kernel link, if one holds the shared mesh name.
///
/// `accepted` lists the keys this installation can prove: its recorded interface key and the
/// keys of an open rotation, read from its own private records. The link is ours only when its
/// marker (if it names a key) and its device key are both accepted, so another installation's
/// link with the shared name is left alone. When `carry` is set (the node is enabled), the
/// device's private key goes to `save_key` before the link is deleted. Returns whether a link
/// was retired.
/// # Errors
/// Reports netlink failures or a refused key save. A link whose marker names one of our keys
/// but whose device holds another key is refused with `InvalidData`, after a notice on stderr
/// that names the link and the command that removes it.
pub(crate) fn retire(
    accepted: &[PublicKey],
    carry: bool,
    save_key: impl FnOnce(&[u8; 32], PublicKey) -> io::Result<()>,
) -> io::Result<bool> {
    let Some(link) = find()? else {
        return Ok(false);
    };
    if accepted.is_empty() || link.owner.is_some_and(|owner| !accepted.contains(&owner)) {
        return Ok(false);
    }
    match private_key(link.ifindex) {
        Ok(key) => {
            let (_, public) = crate::gotatun_node::secret_from_bytes(&key[..])?;
            if !accepted.contains(&public) {
                // An unbound link holding another key is another installation's.
                if link.owner.is_none() {
                    return Ok(false);
                }
                // Our marker on a link that holds another key: never adopt or delete it, but say
                // how to clear it, so a failing start is not left without a clue.
                infraternal_plugin_api::log_line!("{}", mismatch_notice(link.ifindex));
                return Err(io::ErrorKind::InvalidData.into());
            }
            if carry {
                save_key(&key, public)?;
            }
        }
        // A device without a key never carried a session; an unbound one cannot be proven.
        Err(error) if error.kind() == io::ErrorKind::InvalidData && link.owner.is_some() => {}
        Err(error) if error.kind() == io::ErrorKind::InvalidData => return Ok(false),
        Err(error) => return Err(error),
    }
    // Deleting the link drops its peers, addresses and peer routes with it.
    Device::delete_ifindex(link.ifindex)?;
    infraternal_plugin_api::log_line!(
        "infraternal mesh: this host ran kernel WireGuard, which is no longer supported; \
         it now runs the GotaTun engine with the same mesh key"
    );
    Ok(true)
}

/// The notice for a kernel link that carries this host's marker but holds a key this
/// installation cannot prove. It names the link and the exact command that removes it.
fn mismatch_notice(ifindex: u32) -> String {
    format!(
        "infraternal mesh: the kernel WireGuard link infraternal0 (index {ifindex}) carries this \
         host's marker but holds a different key, so the mesh cannot start. Nothing was \
         changed. If no other program uses that link, remove it and start again: \
         sudo ip link delete dev infraternal0"
    )
}

/// Read the kernel `WireGuard` link under the shared mesh name, if one carries our marker.
fn find() -> io::Result<Option<KernelLink>> {
    let mut payload = vec![0; 16];
    attribute(&mut payload, 3, b"infraternal0\0")?;
    let replies = match Socket::open(SockProtocol::NetlinkRoute)?.request(18, 4, &payload) {
        Ok(replies) => replies,
        Err(error) if matches!(error.raw_os_error(), Some(2 | 19)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let Some(reply) = replies.into_iter().next() else {
        return Ok(None);
    };
    let ifindex = netlink::u32_at(&reply, 4)?;
    let (mut alias, mut kind) = (None, None);
    for field in netlink::attributes(reply.get(16..).ok_or(io::ErrorKind::InvalidData)?)? {
        match field.kind {
            20 => alias = Some(field.payload),
            18 => {
                for info in netlink::attributes(field.payload)? {
                    if info.kind == 1 {
                        kind = Some(info.payload);
                    }
                }
            }
            _ => {}
        }
    }
    let (Some(b"wireguard\0"), Some(alias)) = (kind, alias) else {
        return Ok(None);
    };
    let owner = parse_owner(KERNEL_OWNER_PREFIX, alias);
    Ok((owner.is_some() || alias == KERNEL_ALIAS).then_some(KernelLink { ifindex, owner }))
}

/// Read the private key of the kernel `WireGuard` device at `ifindex` through generic netlink,
/// addressed by index so the read is bound to the proven link. Every reply buffer is zeroized on
/// drop, and so is the returned key.
/// # Errors
/// `InvalidData` for a device without a key or a malformed dump; netlink errors otherwise.
fn private_key(ifindex: u32) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut socket = Socket::open(SockProtocol::NetlinkGeneric)?;
    let family = socket.family("wireguard")?;
    // WG_CMD_GET_DEVICE, version 1, then WGDEVICE_A_IFINDEX.
    let mut payload = vec![0, 1, 0, 0];
    payload.extend(8_u16.to_ne_bytes());
    payload.extend(1_u16.to_ne_bytes());
    payload.extend(ifindex.to_ne_bytes());
    let mut key = Zeroizing::new([0; 32]);
    let mut found = false;
    for reply in socket.request(family, 0x300, &payload)? {
        let reply = Zeroizing::new(reply);
        for field in netlink::attributes(reply.get(4..).ok_or(io::ErrorKind::InvalidData)?)? {
            // WGDEVICE_A_PRIVATE_KEY
            if field.kind == 3 && field.payload.len() == 32 {
                key.copy_from_slice(field.payload);
                found = true;
            }
        }
    }
    if !found || *key == [0; 32] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(key)
}

/// Retirement against real kernel links in a disposable namespace (J1932).
#[cfg(test)]
#[path = "wireguard_kernel_retire_tests.rs"]
mod tests;
