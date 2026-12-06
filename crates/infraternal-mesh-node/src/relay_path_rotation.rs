//! Bind a traffic timeout to one relay registration and one list revision.
//!
//! When the list names a new address for a relay that a live carrier already uses, the
//! carrier stays on its working address. Only outbound traffic with no reply can ask its
//! driver to try the new address ([`AddressRotation::redial`]). The driver dials the new
//! address next to the working carrier and swaps only once the new registration is up.
//! If the new address does not answer, it is remembered in [`Unreachable`] and not tried
//! again until the list changes, so one-way traffic on a healthy carrier is never cut.

use super::{HostId, Live, RelayPaths, RelaySpec, Shared, live, lock, read};
use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
};

/// Permission to redial one live registration if its peer sees no delivered traffic.
pub struct AddressRotation {
    pool: Weak<Shared>,
    carrier: Weak<Live>,
    peer: HostId,
    replacement: SocketAddr,
    revision: u64,
}

/// Newly listed relay addresses that did not answer a dial while the old address worked.
///
/// The entries belong to one list revision. A newer revision ignores them, so any list
/// change (the only event that can fix a wrong address) allows one fresh attempt.
#[derive(Default)]
pub(super) struct Unreachable {
    revision: u64,
    addresses: Vec<(String, SocketAddr)>,
}

/// Find a different address the list now names for the relay of `selected`, the spec the
/// carrier was dialed for, compared with `dialed`, the address it actually reached. An
/// address that already failed under the current list does not count.
///
/// For a relay listed by name, a reconnect dials a fresh DNS answer, which can differ from
/// the list's address. That list address is then not newer: the carrier was selected with
/// it and the driver chose the fresh answer instead. Without this rule each reconnect would
/// be followed by one needless swap on a one-way flow (J1870 N4).
///
/// Side effect of that rule: when one direction of a one-way flow gets a fresh DNS answer
/// that differs from the list address, the list address is not reported as newer. The
/// carrier then keeps its current address until it closes and redials; it does not swap
/// early.
pub(super) fn newer_address(
    pool: &Shared,
    selected: &RelaySpec,
    dialed: Option<SocketAddr>,
) -> Option<SocketAddr> {
    let old = dialed?;
    let name = selected.name.as_str();
    let address = read(&pool.desired)
        .iter()
        .find(|entry| entry.name == name)
        .and_then(|entry| entry.address)
        .filter(|address| *address != old && Some(*address) != selected.address)?;
    // Read after the list: a revision newer than the list snapshot only drops old entries.
    let revision = *pool.list_revision.borrow();
    let failed = lock(&pool.unreachable);
    let known_dead = failed.revision == revision
        && failed
            .addresses
            .iter()
            .any(|(known, dead)| known == name && *dead == address);
    (!known_dead).then_some(address)
}

/// Remember that `address` for relay `name` failed while the list had `revision`.
///
/// A dial that started before a list change reports the older revision. Its failure says
/// nothing about the newer list, so it neither resets nor joins the newer entries (J1870
/// N1). Revisions only grow; a `u64` does not wrap in practice.
pub(super) fn mark_unreachable(pool: &Shared, revision: u64, name: &str, address: SocketAddr) {
    let mut failed = lock(&pool.unreachable);
    if revision < failed.revision {
        return;
    }
    if failed.revision != revision {
        *failed = Unreachable {
            revision,
            addresses: Vec::new(),
        };
    }
    if !failed
        .addresses
        .iter()
        .any(|(known, dead)| known == name && *dead == address)
    {
        failed.addresses.push((name.to_owned(), address));
    }
}

/// Allow the new address of relay `name` again. Used when the old address fails too: then
/// the earlier failure may have been this node's own network, not the new address.
pub(super) fn forget_unreachable(pool: &Shared, name: &str) {
    lock(&pool.unreachable)
        .addresses
        .retain(|(known, _)| known != name);
}

impl RelayPaths {
    /// An outbound payload can arm a check only while a newer same-name address is waiting.
    pub fn address_rotation(&self, peer: HostId) -> Option<AddressRotation> {
        let (carrier, _) = read(&self.shared.peers).get(&peer)?.current_relay()?;
        let replacement = newer_address(&self.shared, &carrier.target.spec, carrier.dialed)?;
        Some(AddressRotation {
            pool: Arc::downgrade(&self.shared),
            carrier: Arc::downgrade(&carrier),
            peer,
            replacement,
            revision: *self.shared.list_revision.borrow(),
        })
    }
}

impl AddressRotation {
    /// Authenticated progress from any pair can keep this shared registration in use.
    #[must_use]
    pub fn shares_registration(&self, other: &Self) -> bool {
        Weak::ptr_eq(&self.carrier, &other.carrier)
    }

    /// Ask the carrier's driver to try the replacement address, only if this pair still uses
    /// the carrier and the list still asks for the same replacement. The carrier keeps
    /// serving while the driver dials; it closes only after the new registration is up.
    pub fn redial(self) {
        let (Some(pool), Some(carrier)) = (self.pool.upgrade(), self.carrier.upgrade()) else {
            return;
        };
        if *pool.list_revision.borrow() != self.revision
            || newer_address(&pool, &carrier.target.spec, carrier.dialed) != Some(self.replacement)
            || live(&pool, carrier.index).is_none_or(|current| !Arc::ptr_eq(&carrier, &current))
        {
            return;
        }
        let still_waiting = read(&pool.peers).get(&self.peer).is_some_and(|peer| {
            let state = lock(&peer.state);
            !state.retired
                && !state.on_direct()
                && state
                    .active
                    .map_or(state.requested[carrier.index], |(slot, _)| {
                        slot == carrier.index
                    })
        });
        if still_waiting {
            carrier.rotate.notify_one();
        }
    }
}
