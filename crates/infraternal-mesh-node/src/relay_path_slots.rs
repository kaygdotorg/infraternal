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
}

/// The configured target for a carrier. An empty slot keeps its driver parked.
pub(super) type Slot = watch::Sender<Option<Target>>;

/// Fill the initial slots in coordinator order, then use spare slots for HTTPS standbys.
pub(super) fn initial(relays: Vec<RelaySpec>, fallback: bool) -> Vec<Slot> {
    let targets = targets(&relays, fallback);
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
                        address: None,
                        websocket: true,
                        name: targets[index].spec.name.clone(),
                    },
                    standby_for: Some(index),
                });
            }
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    //! Slot changes keep live carriers and wait for capacity.

    use super::*;

    /// A test relay has a loopback address and one QUIC carrier.
    fn relay(name: &str, port: u16) -> RelaySpec {
        RelaySpec {
            address: Some((std::net::Ipv4Addr::LOCALHOST, port).into()),
            websocket: false,
            name: name.into(),
        }
    }

    /// A replacement with the same identity reuses its existing slot and address.
    #[test]
    fn same_relay_reuses_the_live_carrier() {
        let old = relay("old", 1);
        let new = relay("old", 2);
        let current: Vec<_> = initial(vec![old], true)
            .iter()
            .map(|slot| slot.borrow().clone())
            .collect();
        assert_eq!(
            reconcile(&current, &[new], &[true, false, false, false], true),
            current
        );
    }

    /// Even a completely different list waits when all four carriers still carry pairs.
    #[test]
    fn a_candidate_waits_until_a_carrier_is_unprotected() {
        let old = [relay("a", 1), relay("b", 2), relay("c", 3), relay("d", 4)];
        let new = relay("e", 5);
        let current: Vec<_> = initial(old.to_vec(), true)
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

/// Read whether an occupied slot is still allowed by the desired list.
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

/// Reuse the registration for the same relay identity and carrier kind.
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
    let mut mapped = Vec::new();
    for target in targets {
        let standby_for = target.standby_for.and_then(|primary| mapped[primary]);
        let existing = current
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|old| matches(old, &target)));
        let index = existing.or_else(|| current.iter().position(Option::is_none));
        if let Some(index) = index {
            let slot = &mut current[index];
            match slot {
                Some(old) => old.standby_for = standby_for,
                None => {
                    *slot = Some(Target {
                        standby_for,
                        ..target
                    })
                }
            }
        }
        mapped.push(index);
    }
    current
}
