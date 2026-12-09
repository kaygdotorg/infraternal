//! Resolve a coordinator relay wake from the keys both peers already know (D313).

use crate::{
    dataplane::{Config, PeerPolicy},
    policy::model::{NodeId, PublicKey},
};
use aws_lc_rs::digest::{Context, SHA256};

/// Derive the same selector at either end without putting a host ID on the wire.
///
/// This is a routing hint, not a credential. The coordinator admits the sender by its
/// authenticated connection and checks the current access view before forwarding.
#[must_use]
pub fn pair_selector(local: PublicKey, remote: PublicKey) -> [u8; 16] {
    let (first, second) = if local.0 < remote.0 {
        (local, remote)
    } else {
        (remote, local)
    };
    let mut digest = Context::new(&SHA256);
    digest.update(b"infraternal coordinator relay wake v1");
    digest.update(&first.0);
    digest.update(&second.0);
    let mut selector = [0; 16];
    selector.copy_from_slice(&digest.finish().as_ref()[..16]);
    selector
}

/// Resolve only a peer covered by the currently applied access view.
///
/// A key rotation needs no grace for this message. A stale selector is silently
/// discarded, while each active node can still initiate its own relay request.
#[must_use]
pub fn allowed_peer(config: &Config, selector: [u8; 16]) -> Option<(NodeId, &PeerPolicy)> {
    let local = config.local_key?;
    config.peers.iter().find_map(|(node, policy)| {
        (policy.has_network_access() && pair_selector(local, policy.peer.active_key()) == selector)
            .then_some((*node, policy))
    })
}

#[cfg(test)]
mod tests {
    //! A pair selector depends on both keys and matches across both endpoints.
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::policy::rules::TrafficPolicy;

    /// Endpoints agree on the selector and reject selectors for rekeyed pairs.
    #[test]
    fn selector_changes_when_either_key_changes() {
        let a = PublicKey([1; 32]);
        let b = PublicKey([2; 32]);
        let c = PublicKey([3; 32]);
        assert_eq!(pair_selector(a, b), pair_selector(b, a));
        assert_ne!(pair_selector(a, b), pair_selector(a, c));
        assert_ne!(pair_selector(a, b), pair_selector(c, b));
    }

    /// A selector gives no authority after losing the last active grant.
    #[test]
    fn a_selector_does_not_survive_an_access_revocation() {
        let a = PublicKey([1; 32]);
        let b = PublicKey([2; 32]);
        let peer = NodeId(2);
        let selector = pair_selector(a, b);
        let mut config: Config = serde_json::from_value(serde_json::json!({
            "local_key": a,
            "node": 1,
            "version": 7,
            "addresses": {"ipv4": "10.254.0.1", "ipv6": "fd01::1"},
            "default_policy": "Deny",
            "peers": {
                "2": {
                    "peer": {"key": b, "addresses": {"ipv4": "10.254.0.2", "ipv6": "fd01::2"}},
                    "inbound": "None",
                    "outbound": "All",
                },
            },
        }))
        .unwrap();
        assert_eq!(
            allowed_peer(&config, selector).map(|(peer, _)| peer),
            Some(peer)
        );
        config.peers.get_mut(&peer).unwrap().outbound = TrafficPolicy::None;
        assert!(allowed_peer(&config, selector).is_none());
    }
}
