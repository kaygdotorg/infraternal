//! Keep stable carrier slots while a relay list changes.

use super::{MAX_CONNECTED_RELAYS, RelaySpec};
use tokio::sync::watch;

/// A slot's current connection target. A standby has the same relay name as its primary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Target {
    /// Relay identity and address of the carrier.
    pub(super) spec: RelaySpec,
    /// Initial QUIC slot when this target is its HTTPS standby.
    pub(super) standby_for: Option<usize>,
    /// A candidate added while a pair still depends on an older carrier.
    pub(super) staged: bool,
}

/// The configured target for a carrier. An empty slot keeps its driver parked.
pub(super) type Slot = watch::Sender<Option<Target>>;

/// Fill the initial slots in coordinator order, then use spare slots for HTTPS standbys.
pub(super) fn initial(relays: &[RelaySpec], fallback: bool) -> Vec<Slot> {
    let targets = targets(relays, fallback);
    (0..MAX_CONNECTED_RELAYS)
        .map(|index| watch::channel(targets.get(index).cloned()).0)
        .collect()
}

/// List primary targets first, preserving the configured order.
fn targets(relays: &[RelaySpec], fallback: bool) -> Vec<Target> {
    let mut seen = std::collections::HashSet::new();
    let mut targets: Vec<_> = relays
        .iter()
        .filter(|spec| seen.insert(spec.name.as_str()))
        .take(MAX_CONNECTED_RELAYS)
        .map(|spec| Target {
            spec: spec.clone(),
            standby_for: None,
            staged: false,
        })
        .collect();
    if fallback {
        for index in 0..targets.len() {
            if targets.len() == MAX_CONNECTED_RELAYS {
                break;
            }
            if targets[index].spec.websocket && targets[index].spec.address.is_some() {
                targets[index].spec.websocket = false;
                targets.push(Target {
                    spec: RelaySpec {
                        lookup_port: None,
                        address: None,
                        websocket: true,
                        name: targets[index].spec.name.clone(),
                    },
                    standby_for: Some(index),
                    staged: false,
                });
            }
        }
    }
    targets
}

/// Whether the list still names this slot's transport. A live QUIC connection
/// must also match the exact address before it can prove the new list.
pub(super) fn allowed(target: &Target, desired: &[RelaySpec]) -> bool {
    desired.iter().any(|relay| {
        relay.name == target.spec.name
            && if target.spec.address.is_some() {
                relay.address.is_some()
            } else {
                relay.websocket
            }
    })
}

/// One slot owns each kind of registration at a relay. A different QUIC address
/// can still reach the same relay and replace its working registration.
fn matches(current: &Target, next: &Target) -> bool {
    current.spec.name == next.spec.name
        && current.spec.address.is_some() == next.spec.address.is_some()
}

/// Reconcile the targets without freeing an occupied slot that still carries a pair.
/// Its driver always closes one connection before opening another in the same slot.
pub(super) fn reconcile(
    current: &[Option<Target>],
    desired: &[RelaySpec],
    protected: &[bool],
    fallback: bool,
) -> Vec<Option<Target>> {
    let mut current = current.to_vec();
    let stage_new = current.iter().zip(protected).any(|(slot, protected)| {
        *protected && slot.as_ref().is_some_and(|old| !allowed(old, desired))
    });
    let targets = targets(desired, fallback);
    for (index, slot) in current.iter_mut().enumerate() {
        if !protected[index]
            && slot
                .as_ref()
                .is_some_and(|old| !targets.iter().any(|next| matches(old, next)))
        {
            *slot = None;
        }
    }
    let mut mapped: Vec<Option<usize>> = Vec::new();
    for target in targets {
        let standby_for = target.standby_for.and_then(|primary| mapped[primary]);
        // A retained primary from a full list already owns HTTPS fallback. Moving that
        // registration to a spare slot would disconnect any pair using it.
        if let Some(primary) = standby_for
            && current[primary]
                .as_ref()
                .is_some_and(|owner| owner.spec.websocket)
        {
            mapped.push(Some(primary));
            continue;
        }
        let existing = current
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|old| matches(old, &target)));
        let index = existing.or_else(|| current.iter().position(Option::is_none));
        if let Some(index) = index {
            let slot = &mut current[index];
            match slot {
                Some(old) => {
                    old.standby_for = standby_for;
                    if !protected[index] {
                        old.spec.address = target.spec.address;
                    }
                }
                None => {
                    *slot = Some(Target {
                        standby_for,
                        staged: stage_new,
                        ..target
                    });
                }
            }
        }
        mapped.push(index);
    }
    current
}

#[cfg(test)]
mod tests {
    //! Slot changes keep live carriers and wait for capacity.

    use super::*;

    /// A test relay has a loopback address and one QUIC carrier.
    fn relay(name: &str, port: u16) -> RelaySpec {
        RelaySpec {
            lookup_port: None,
            address: Some((std::net::Ipv4Addr::LOCALHOST, port).into()),
            websocket: false,
            name: name.into(),
        }
    }

    /// A second registration cannot evict a live carrier, even with room for it.
    /// Once the slot is free, its own driver can advance to the new address.
    #[test]
    fn same_relay_waits_for_its_live_carrier_before_rotating_address() {
        let old = relay("old", 1);
        let new = relay("old", 2);
        let current: Vec<_> = initial(&[old], true)
            .iter()
            .map(|slot| slot.borrow().clone())
            .collect();
        assert_eq!(
            reconcile(
                &current,
                std::slice::from_ref(&new),
                &[true, false, false, false],
                true
            ),
            current
        );
        let free = reconcile(&current, std::slice::from_ref(&new), &[false; 4], true);
        assert_eq!(free[0].as_ref().map(|target| &target.spec), Some(&new));
        assert!(free[1..].iter().all(Option::is_none));
    }

    /// Shrinking a full pool keeps the existing inline HTTPS registration as the only owner.
    #[test]
    fn shrinking_a_full_pool_reuses_its_inline_https_carrier() {
        let dual = RelaySpec {
            websocket: true,
            ..relay("a", 1)
        };
        let full = [dual.clone(), relay("b", 2), relay("c", 3), relay("d", 4)];
        let current: Vec<_> = initial(&full, true)
            .iter()
            .map(|slot| slot.borrow().clone())
            .collect();
        let next = reconcile(&current, &[dual], &[true, false, false, false], true);
        assert_eq!(next[0], current[0]);
        assert_eq!(next.iter().flatten().count(), 1);
    }

    /// Even a completely different list waits when all four carriers still carry pairs.
    #[test]
    fn a_candidate_waits_until_a_carrier_is_unprotected() {
        let old = [relay("a", 1), relay("b", 2), relay("c", 3), relay("d", 4)];
        let new = relay("e", 5);
        let current: Vec<_> = initial(&old, true)
            .iter()
            .map(|slot| slot.borrow().clone())
            .collect();
        assert_eq!(
            reconcile(&current, std::slice::from_ref(&new), &[true; 4], true),
            current
        );
        let next = reconcile(&current, &[new], &[true, false, true, true], true);
        assert_eq!(next.len(), MAX_CONNECTED_RELAYS);
        assert_eq!(next[0], current[0]);
        assert_eq!(
            next[1].as_ref().map(|target| target.spec.name.as_str()),
            Some("e")
        );
        assert_eq!(&next[2..], &current[2..]);
    }
}
