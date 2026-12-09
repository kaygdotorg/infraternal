//! What the macOS app is told about this Mac's mesh, summarised from the running
//! infraternal agent's local answers [D238, #580].
//!
//! The app never guesses a connection. It shows "connected" only when a peer's
//! handshake is recent, and "signed in" only when the agent says its server link
//! is up. This module turns the replies of the `mesh.status` and `mesh.peers`
//! actions into those facts. It is plain code, so its tests run on any platform;
//! only the Mac build ships it.

use infraternal_plugin_api::release_version::channel;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;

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
    // The node lists every pair it ever put on the relay path. `via` names the relay
    // that carries the pair now, and is null once it goes direct or before any relay
    // takes it. Only a carried pair that also answers is shown as relayed.
    let relayed_pairs: Vec<u64> = status["relay"]["relayed"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|pair| pair["via"].is_string())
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

/// The app's permission event from the capture app's own answer
/// (`screen_recording` and `device_control`). Anything else is `None`: an unreadable
/// answer is never a grant. Only the app-window (desktop) build asks for permissions.
#[cfg(any(feature = "desktop", test))]
pub(crate) fn permissions_event(answer: &[u8]) -> Option<Value> {
    let answer: Value = serde_json::from_slice(answer).ok()?;
    Some(serde_json::json!({
        "event": "permissions",
        "screen_recording": answer["screen_recording"].as_bool()?,
        "accessibility": answer["device_control"].as_bool()?,
    }))
}

/// What identifies a build well enough to order two of them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Build {
    /// The stamped release version.
    pub version: String,
    /// When the source was committed, in Unix seconds, if the build recorded it.
    pub built: Option<u64>,
}

/// How the installed files that differ from this build stand against it. Each entry is
/// one differing file's own build, or `None` when the file can't say one.
///
/// - `none`: nothing differs;
/// - `newer_installed`: at least one file is a newer build, so nothing may replace it;
/// - `update`: this build replaces what differs.
pub(crate) fn pending(differing: &[Option<Build>], ours: &Build) -> &'static str {
    if differing.is_empty() {
        "none"
    } else if differing
        .iter()
        .flatten()
        .any(|installed| order(installed, ours) == Some(Ordering::Greater))
    {
        "newer_installed"
    } else {
        "update"
    }
}

/// How `installed` orders against `ours`, if the two can be ordered at all. Release
/// stamps of one channel order first; equal stamps, and builds of different channels,
/// order by commit time.
fn order(installed: &Build, ours: &Build) -> Option<Ordering> {
    let numbers = |version: &str| {
        version
            .split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>()
    };
    let release = match (channel(&installed.version), channel(&ours.version)) {
        (Some("edge"), Some("edge")) => Some(installed.version.cmp(&ours.version)),
        (Some("stable"), Some("stable")) => {
            Some(numbers(&installed.version).cmp(&numbers(&ours.version)))
        }
        _ => None,
    };
    match release {
        Some(Ordering::Equal) | None => installed
            .built
            .zip(ours.built)
            .map(|(installed, ours)| installed.cmp(&ours)),
        decided => decided,
    }
}

/// Honest counting: no server link, no handshake and no field means no connection.
#[cfg(test)]
mod tests {
    use super::{Build, FRESH_HANDSHAKE_SECS, Mesh, pending, permissions_event, summarize};
    use serde_json::json;

    /// One peer row in the shape `mesh.peers` returns without presence.
    fn peer(handshake_secs: u64) -> serde_json::Value {
        node(1, handshake_secs)
    }

    /// A row for the peer with this node number.
    fn node(number: u64, handshake_secs: u64) -> serde_json::Value {
        json!({"node": number, "counters": {"handshake_secs": handshake_secs}, "path": "Unproven"})
    }

    /// Reaching the server is not reaching a peer.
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

    /// A peer answers only while its handshake is fresh, on every page of peers.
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

    /// Only a server link the app knows counts as signed in.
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

    /// A pair is relayed only while a relay carries it and its peer answers.
    #[test]
    fn only_a_relayed_pair_that_answers_counts_as_relayed() {
        // Peers 2 and 3 are carried by a relay; only 2 has answered. Peer 4 was put on the
        // relay list but no relay carries it, so it answers directly. Peer 1 was never listed.
        let status = json!({"relay": {"relayed": [
            {"node": 2, "via": "relay.example"},
            {"node": 3, "via": "relay.example"},
            {"node": 4, "via": null},
        ]}});
        let page = json!({"peers": [node(1, 90), node(2, 90), node(3, 0), node(4, 90)]});
        let mesh = summarize(&status, &[page], 100);
        assert_eq!((mesh.answering, mesh.relayed, mesh.peers), (3, 1, 4));
    }

    /// A build with this version and commit time.
    fn build(version: &str, built: Option<u64>) -> Build {
        Build {
            version: version.to_owned(),
            built,
        }
    }

    /// An older app never offers to replace a newer install.
    #[test]
    fn a_newer_installed_build_is_never_called_an_update() {
        let ours = build("0.2.0", Some(200));
        assert_eq!(pending(&[], &ours), "none");
        for newer in [
            Some(build("0.2.0", Some(201))),
            Some(build("0.10.0", Some(100))),
            Some(build("1.0.0", None)),
        ] {
            assert_eq!(
                pending(std::slice::from_ref(&newer), &ours),
                "newer_installed",
                "{newer:?}"
            );
        }
        for older in [
            Some(build("0.2.0", Some(199))),
            Some(build("0.1.9", Some(900))),
            // It cannot say: it predates the build query, so it is replaced.
            None,
            Some(build("0.2.0", None)),
        ] {
            assert_eq!(
                pending(std::slice::from_ref(&older), &ours),
                "update",
                "{older:?}"
            );
        }
        // One newer file is enough to keep the whole install.
        assert_eq!(
            pending(
                &[Some(build("0.1.0", Some(1))), Some(build("0.3.0", Some(1)))],
                &ours
            ),
            "newer_installed"
        );
    }

    /// Release stamps order builds of one channel; commit time orders the rest.
    #[test]
    fn release_stamps_order_by_channel_rules_and_then_by_commit_time() {
        let ours = build("edge-20261129T100000Z", Some(50));
        assert_eq!(
            pending(&[Some(build("edge-20261129T100001Z", Some(1)))], &ours),
            "newer_installed"
        );
        assert_eq!(
            pending(&[Some(build("edge-20261128T235959Z", Some(999)))], &ours),
            "update"
        );
        // Across channels only the commit time orders them.
        assert_eq!(pending(&[Some(build("9.0.0", Some(49)))], &ours), "update");
        assert_eq!(
            pending(&[Some(build("0.0.1", Some(51)))], &ours),
            "newer_installed"
        );
    }

    /// Only the capture app's exact two-boolean answer becomes an event.
    #[test]
    fn the_capture_apps_answer_becomes_the_permission_event() {
        assert_eq!(
            permissions_event(br#"{"device_control":false,"screen_recording":true}"#),
            Some(json!({"event": "permissions", "screen_recording": true, "accessibility": false}))
        );
        for answer in [
            &b"{}"[..],
            br#"{"screen_recording":"yes","device_control":true}"#,
            b"no",
        ] {
            assert_eq!(permissions_event(answer), None);
        }
    }

    /// Fields of an unexpected shape count for nothing.
    #[test]
    fn bad_shapes_add_nothing() {
        let status = json!({"relay": {"relayed": [{"node": 2}]}, "state": 4});
        let mesh = summarize(&status, &[json!({"peers": "none"}), json!({})], 1);
        assert_eq!((mesh.relayed, mesh.peers, mesh.state), (0, 0, None));
    }
}
