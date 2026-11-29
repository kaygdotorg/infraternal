//! What the macOS app is told about this Mac's mesh, summarised from the running
//! infraternal agent's local answers [D238, #580].
//!
//! The app never guesses a connection. It shows "connected" only when a peer's
//! handshake is recent, and "signed in" only when the agent says its server link
//! is up. This module turns the replies of the `mesh.status` and `mesh.peers`
//! actions into those facts. It is plain code, so its tests run on any platform;
//! only the Mac build ships it.

use serde::Serialize;
use serde_json::Value;

/// A handshake this recent means packets get through now. A working session renews
/// its handshake within about two minutes and gives up after three. The iPhone app
/// uses the same limit, so both say "connected" under the same rule.
pub(crate) const FRESH_HANDSHAKE_SECS: u64 = 180;

/// The mesh as the app shows it.
#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct Mesh {
    /// The node's own word for itself: `On`, `Waiting`, `Off` or `Stopping`.
    pub state: Option<String>,
    /// This Mac's mesh IPv4 address, once the server has configured one.
    pub address: Option<String>,
    /// Whether the agent's link to its server is up.
    pub signed_in: bool,
    /// How many peers the installed configuration names.
    pub peers: u64,
    /// How many of those peers completed a handshake recently.
    pub answering: u64,
    /// How many of the answering peers are reached through a relay.
    pub relayed: u64,
}

/// Build [`Mesh`] from one `mesh.status` reply and every `mesh.peers` page.
///
/// `now` is the current Unix time in seconds. A field that is missing or has an
/// unexpected shape counts as "not known": it never adds a connection that was not
/// reported. A handshake stamped slightly in the future (clock rounding) counts
/// as fresh.
pub(crate) fn summarize(status: &Value, pages: &[Value], now: u64) -> Mesh {
    let text = |value: &Value| value.as_str().map(ToOwned::to_owned);
    let peers: Vec<&Value> = pages
        .iter()
        .filter_map(|page| page["peers"].as_array())
        .flatten()
        .collect();
    let answering: Vec<&&Value> = peers
        .iter()
        .filter(|peer| {
            peer["counters"]["handshake_secs"]
                .as_u64()
                .is_some_and(|at| at > 0 && now.saturating_sub(at) <= FRESH_HANDSHAKE_SECS)
        })
        .collect();
    // The node lists every pair it has put on a relay, answered or not. Only a pair
    // that also answers carries anything, so only those are shown as relayed.
    let relayed_pairs: Vec<u64> = status["relay"]["relayed"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|pair| pair["node"].as_u64())
        .collect();
    let relayed = answering
        .iter()
        .filter(|peer| {
            peer["node"]
                .as_u64()
                .is_some_and(|node| relayed_pairs.contains(&node))
        })
        .count();
    Mesh {
        state: text(&status["state"]),
        address: text(&status["addresses"]["ipv4"]),
        signed_in: matches!(
            status["server_link"]["kind"].as_str(),
            Some("Local" | "Fallback" | "Mesh")
        ),
        peers: peers.len() as u64,
        answering: answering.len() as u64,
        relayed: relayed as u64,
    }
}

/// Honest counting: no server link, no handshake and no field means no connection.
#[cfg(test)]
mod tests {
    use super::{FRESH_HANDSHAKE_SECS, Mesh, summarize};
    use serde_json::json;

    /// One peer row in the shape `mesh.peers` returns without presence.
    fn peer(handshake_secs: u64) -> serde_json::Value {
        node(1, handshake_secs)
    }

    /// A row for the peer with this node number.
    fn node(number: u64, handshake_secs: u64) -> serde_json::Value {
        json!({"node": number, "counters": {"handshake_secs": handshake_secs}, "path": "Unproven"})
    }

    #[test]
    fn a_server_link_alone_is_signed_in_with_no_peer_answering() {
        let status = json!({
            "state": "On",
            "addresses": {"ipv4": "100.64.0.7", "ipv6": "fd00::7"},
            "server_link": {"kind": "Fallback"},
        });
        let mesh = summarize(&status, &[json!({"peers": [peer(0), peer(0)]})], 10_000);
        assert_eq!(
            mesh,
            Mesh {
                state: Some("On".to_owned()),
                address: Some("100.64.0.7".to_owned()),
                signed_in: true,
                peers: 2,
                answering: 0,
                relayed: 0,
            }
        );
    }

    #[test]
    fn only_a_recent_handshake_answers_across_every_page() {
        let now = 100_000;
        let pages = [
            json!({"peers": [peer(now - FRESH_HANDSHAKE_SECS), peer(now - FRESH_HANDSHAKE_SECS - 1)]}),
            json!({"peers": [peer(now + 2), peer(0)]}),
        ];
        let mesh = summarize(&json!({}), &pages, now);
        assert_eq!((mesh.peers, mesh.answering), (4, 2));
    }

    #[test]
    fn a_disconnected_or_unknown_link_is_not_signed_in() {
        for link in [
            json!({"kind": "Disconnected"}),
            json!({"kind": "Other"}),
            json!(null),
        ] {
            let mesh = summarize(&json!({"server_link": link}), &[], 1);
            assert!(!mesh.signed_in);
        }
    }

    #[test]
    fn only_a_relayed_pair_that_answers_counts_as_relayed() {
        // Peers 2 and 3 sit on a relay; only 2 has answered. Peer 1 answers directly.
        let status = json!({"relay": {"relayed": [{"node": 2}, {"node": 3}]}});
        let page = json!({"peers": [node(1, 90), node(2, 90), node(3, 0)]});
        let mesh = summarize(&status, &[page], 100);
        assert_eq!((mesh.answering, mesh.relayed, mesh.peers), (2, 1, 3));
    }

    #[test]
    fn bad_shapes_add_nothing() {
        let status = json!({"relay": {"relayed": [{"node": 2}]}, "state": 4});
        let mesh = summarize(&status, &[json!({"peers": "none"}), json!({})], 1);
        assert_eq!((mesh.relayed, mesh.peers, mesh.state), (0, 0, None));
    }
}
