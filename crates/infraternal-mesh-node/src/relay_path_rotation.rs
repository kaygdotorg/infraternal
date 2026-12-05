//! Bind a traffic timeout to one relay registration and one list revision.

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

/// Find a different address advertised for this same QUIC registration.
pub(super) fn newer_address(pool: &Shared, current: &RelaySpec) -> Option<SocketAddr> {
    let old = current.address?;
    read(&pool.desired)
        .iter()
        .find(|entry| entry.name == current.name)
        .and_then(|entry| entry.address)
        .filter(|address| *address != old)
}

impl RelayPaths {
    /// An outbound payload can arm a check only while a newer same-name address is waiting.
    pub fn address_rotation(&self, peer: HostId) -> Option<AddressRotation> {
        let (carrier, _) = read(&self.shared.peers).get(&peer)?.current_relay()?;
        let replacement = newer_address(&self.shared, &carrier.target.spec)?;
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

    /// Stop the stalled carrier only if this pair still uses it and the list still asks
    /// for the same replacement. Its one driver closes it before dialing again.
    pub fn redial(self) {
        let (Some(pool), Some(carrier)) = (self.pool.upgrade(), self.carrier.upgrade()) else {
            return;
        };
        if *pool.list_revision.borrow() != self.revision
            || newer_address(&pool, &carrier.target.spec) != Some(self.replacement)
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
            carrier.client.close();
        }
    }
}
