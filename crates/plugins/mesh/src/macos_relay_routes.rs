//! Validate and plan a relay MTU override inside a registered Mac mesh interface.

use crate::macos_user_mode::{
    MAX_IPV4_PREFIX, MAX_MTU, MIN_IPV4_PREFIX, MIN_MTU, Network, Refusal, Route, ipv4_route,
    ipv6_route,
};
use std::net::{IpAddr, Ipv4Addr};

/// Max changes the root helper will attempt in one monotonic second, across all callers.
const CHANGES_PER_SECOND: u16 = 32;

/// Shared across the short-lived helper processes while holding the root lock.
#[derive(Default, serde::Deserialize, serde::Serialize)]
pub(crate) struct RateLimit {
    /// Kernel monotonic second for the current window.
    second: i64,
    /// Attempts charged during that window.
    count: u16,
}

impl RateLimit {
    /// Consume one attempt. Failed route operations count because they also ask root to work.
    pub(crate) fn take(&mut self, second: i64) -> bool {
        if second != self.second {
            self.second = second;
            self.count = 0;
        }
        if self.count >= CHANGES_PER_SECOND {
            return false;
        }
        self.count += 1;
        true
    }
}

/// Refuse addresses and MTUs that cannot be used for a single mesh host route.
pub(crate) fn validate(address: IpAddr, mtu: Option<u16>) -> Result<(), Refusal> {
    if address.is_unspecified()
        || address.is_multicast()
        || address.is_loopback()
        || address == IpAddr::V4(Ipv4Addr::BROADCAST)
        || matches!(address, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
    {
        return Err(Refusal::Invalid(
            "a relay host route needs a unicast mesh address".to_owned(),
        ));
    }
    let (min, max) = if address.is_ipv4() {
        (576, MIN_MTU)
    } else {
        (MIN_MTU, MAX_MTU)
    };
    if mtu.is_some_and(|mtu| !(min..=max).contains(&mtu)) {
        return Err(Refusal::Invalid(format!(
            "the relay route MTU must be between {min} and {max}"
        )));
    }
    Ok(())
}

/// A change to one scoped host route. A missing operation leaves the routing table alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// Add a newly marked relay host route.
    Add(u16),
    /// Set the metric on a marked route.
    Update(u16),
    /// Remove the marked route so its mesh prefix route takes over.
    Clear,
}

/// Derive the exact hostname route needed by the relay path.
///
/// The helper reads `interface` from the passed utun descriptor and `local` from the kernel.
/// A valid bound prefix must already carry both addresses. An existing route without both
/// marker flags, or one that leads to a different interface, is always refused.
pub(crate) fn plan(
    interface: &str,
    local: IpAddr,
    address: IpAddr,
    mtu: Option<u16>,
    routes: &[(Route, bool)],
) -> Result<Option<Change>, Refusal> {
    validate(address, mtu)?;
    let mesh = routes
        .iter()
        .filter(|(route, _)| {
            route.interface == interface && mesh_contains(route.network, local, address)
        })
        .max_by_key(|(route, _)| route.network.prefix)
        .map(|(route, _)| route.network);
    let Some(mesh) = mesh.filter(|_| address != local) else {
        return Err(Refusal::Invalid(
            "the relay host is outside the caller's mesh prefix".to_owned(),
        ));
    };
    if routes.iter().any(|(route, _)| {
        route.interface != interface
            && route.network.prefix >= mesh.prefix
            && route.network.contains(address)
    }) {
        return Err(Refusal::Invalid(
            "the relay address is routed through another interface".to_owned(),
        ));
    }
    let host = Network {
        address,
        prefix: if address.is_ipv4() { 32 } else { 128 },
    };
    let mut same_host = routes.iter().filter(|(route, _)| route.network == host);
    let existing = same_host.next();
    if same_host.next().is_some()
        || existing.is_some_and(|(route, marked)| route.interface != interface || !marked)
    {
        return Err(Refusal::Invalid(
            "the existing host route belongs to another route owner".to_owned(),
        ));
    }
    Ok(match (mtu, existing) {
        (Some(mtu), Some(_)) => Some(Change::Update(mtu)),
        (Some(mtu), None) => Some(Change::Add(mtu)),
        (None, Some(_)) => Some(Change::Clear),
        (None, None) => None,
    })
}

/// Require a valid installed mesh prefix and exclude subnet endpoints as host routes.
fn mesh_contains(network: Network, local: IpAddr, address: IpAddr) -> bool {
    if !network.contains(address) || network.address == address {
        return false;
    }
    match (local, address) {
        (IpAddr::V4(local), IpAddr::V4(address)) => {
            let prefix = network.prefix;
            (MIN_IPV4_PREFIX..=MAX_IPV4_PREFIX).contains(&prefix)
                && ipv4_route(local, prefix) == Ok(network)
                && (u32::from(address) | (u32::MAX << (32 - prefix))) != u32::MAX
        }
        (IpAddr::V6(local), IpAddr::V6(_)) => ipv6_route(local) == Ok(network),
        _ => false,
    }
}

/// Check the addresses, route markers and rate limits the helper accepts.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A kernel row with the route helper's ownership and scope checks already applied.
    fn row(cidr: &str, interface: &str, owned: bool) -> (Route, bool) {
        let (address, bits) = cidr.split_once('/').unwrap();
        (
            Route {
                network: Network {
                    address: address.parse().unwrap(),
                    prefix: bits.parse().unwrap(),
                },
                interface: interface.to_owned(),
            },
            owned,
        )
    }

    /// Relay adds a scoped override. Returning to direct removes that override only.
    #[test]
    fn direct_to_relay_to_direct_changes_only_the_marked_host_route() {
        let local = "10.254.0.1".parse().unwrap();
        let peer = "10.254.0.27".parse().unwrap();
        let prefix = row("10.254.0.0/16", "utun7", false);
        assert_eq!(
            plan(
                "utun7",
                local,
                peer,
                Some(1104),
                std::slice::from_ref(&prefix)
            ),
            Ok(Some(Change::Add(1104)))
        );
        assert_eq!(
            plan("utun7", local, peer, None, std::slice::from_ref(&prefix)),
            Ok(None)
        );
        let routes = [prefix, row("10.254.0.27/32", "utun7", true)];
        assert_eq!(
            plan("utun7", local, peer, Some(1152), &routes),
            Ok(Some(Change::Update(1152)))
        );
        assert_eq!(
            plan("utun7", local, peer, None, &routes),
            Ok(Some(Change::Clear))
        );
    }

    /// The helper may not override a route another service or interface already owns.
    #[test]
    fn route_owner_and_scope_are_checked_for_set_and_clear() {
        let local = "10.254.0.1".parse().unwrap();
        let peer = "10.254.0.27".parse().unwrap();
        let prefix = row("10.254.0.0/16", "utun7", false);
        for foreign in [
            row("10.254.0.27/32", "utun7", false),
            row("10.254.0.27/32", "utun8", true),
            row("10.254.0.0/24", "en0", false),
        ] {
            let routes = [prefix.clone(), foreign];
            assert!(plan("utun7", local, peer, Some(1104), &routes).is_err());
            assert!(plan("utun7", local, peer, None, &routes).is_err());
        }
        assert!(plan("utun8", local, peer, Some(1104), &[prefix]).is_err());
    }

    /// Host requests never take a default, multicast, subnet endpoint or out-of-prefix route.
    #[test]
    fn address_and_prefix_refusals() {
        let local = "10.254.0.1".parse().unwrap();
        let routes = [row("10.254.0.0/16", "utun7", false)];
        for address in [
            "0.0.0.0",
            "224.0.0.1",
            "10.255.0.27",
            "10.254.0.0",
            "10.254.255.255",
            "10.254.0.1",
        ] {
            assert!(
                plan(
                    "utun7",
                    local,
                    address.parse().unwrap(),
                    Some(1104),
                    &routes
                )
                .is_err()
            );
        }
        let ipv6 = "fd12:3456:789a::1".parse().unwrap();
        let routes = [row("fd12:3456:789a::/48", "utun7", false)];
        for address in ["::", "ff02::1", "fd12:3456:798a::2"] {
            assert!(plan("utun7", ipv6, address.parse().unwrap(), Some(1280), &routes).is_err());
        }
    }

    /// IPv4 can use 1104. IPv6 must keep its 1280-byte route minimum.
    #[test]
    fn mtu_bounds_keep_the_ipv6_floor() {
        let v4 = "10.254.0.27".parse().unwrap();
        let v6 = "fd12:3456:789a::27".parse().unwrap();
        assert!(validate(v4, Some(575)).is_err());
        assert!(validate(v4, Some(1104)).is_ok());
        assert!(validate(v4, Some(1281)).is_err());
        assert!(validate(v6, Some(1279)).is_err());
        assert!(validate(v6, Some(1280)).is_ok());
        assert!(validate(v6, Some(1501)).is_err());
    }

    /// The root request accepts only native IPv4 or native IPv6 addresses.
    #[test]
    fn ipv4_mapped_ipv6_is_refused_at_the_request_boundary() {
        let mapped = "::ffff:10.254.0.27".parse().unwrap();
        assert!(validate(mapped, Some(1280)).is_err());
        assert!(validate(mapped, None).is_err());
    }

    /// Another helper process sees the same exhausted rate window.
    #[test]
    fn rate_limit_survives_a_new_helper_process() {
        let mut limit = RateLimit::default();
        for _ in 0..CHANGES_PER_SECOND {
            assert!(limit.take(9));
        }
        let bytes = serde_json::to_vec(&limit).unwrap();
        let mut resumed: RateLimit = serde_json::from_slice(&bytes).unwrap();
        assert!(!resumed.take(9));
        assert!(resumed.take(10));
    }
}
