//! Which of the person's hosts are online, read from the mesh watch so the iPhone's Mesh
//! list can tell an offline host apart from one it has no path to (#726, 2026-12-10).
//!
//! The owner asked for it in these words: "we should also check and display if the hosts
//! are online? mbp is my laptop so it's periodically offline". The device's own mesh
//! policy carries no presence, and the phone's tunnel only sees its own handshakes, which
//! can't tell "the laptop is asleep" from "no route to the laptop".
//!
//! The server already knows. The Console's connection subscribes to the `mesh` topic,
//! the same watch the web's Mesh view uses, and reads each node's `live` flag. A node is
//! live while its infraternal agent's heartbeat is fresh or the server's own `WireGuard`
//! device saw it recently (`crates/plugins/mesh/src/presence.rs`), so the phone and the
//! web tell the same truth. The watch answers with a `snapshot`, then a `resync` when the
//! server's own mesh device sees a node come or go and when a heartbeat runs out. A host
//! that comes back by its agent's heartbeat is a stored change, and the watch only says
//! `changed` (with a revision) for those, as for every other edit. So a `changed` notice
//! asks for the list again with `mesh.list`, as the web's Mesh view does, and the app
//! still never polls.
//!
//! Nodes are keyed by their mesh node id, which the phone's tunnel also reports for each
//! peer. Reading presence is best effort and never ends the connection:
//! - A snapshot or resync replaces the whole list. A paged snapshot (a very large mesh)
//!   only lists its first page; the rest are left unknown, never marked offline.
//! - An `error` (the person may no longer see the mesh) clears the list, so nothing
//!   claims a host is offline on stale facts.
//! - A `changed` notice says the list is stale. The connection then calls `mesh.list`,
//!   one call at a time; notices that arrive meanwhile owe one more call, not one each.
//!   The call's result replaces the list like a resync; a refused call clears it.
//! - Anything unreadable or over 64 KiB says nothing.

use serde::Deserialize;

/// The largest mesh event read: the server's own frame cap for mesh work
/// (`MAX_MESH_FRAME_LEN`). Anything larger is ignored unparsed.
const MAX_EVENT: usize = 64 * 1024;
/// The most nodes kept from one snapshot. A 64 KiB page holds far fewer.
const MAX_NODES: usize = 4096;

/// Whether one mesh node is online, for the app's peer list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct HostPresence {
    /// The mesh node id, the same number the tunnel reports for the peer.
    pub node: u64,
    /// Whether the server sees the host now: its infraternal agent's heartbeat is fresh,
    /// or the server's mesh device saw its traffic.
    pub online: bool,
}

/// The parts of a mesh watch event that carry presence.
#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    snapshot: Option<Snapshot>,
}

/// A snapshot page; tags, grants and the starter rule are ignored.
#[derive(Deserialize)]
struct Snapshot {
    nodes: Vec<Node>,
}

/// One node; only its id and `live` are read.
#[derive(Deserialize)]
struct Node {
    node: Identity,
    live: bool,
}

/// The node's mesh-core identity; only the id is read.
#[derive(Deserialize)]
struct Identity {
    id: u64,
}

/// What a mesh watch event says about presence.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Heard {
    /// Nothing: an oversized or unreadable event.
    Nothing,
    /// The list changed on the server: read it again with `mesh.list`.
    Changed,
    /// The current list, replacing the last one. Empty after an `error`.
    Presence(Vec<HostPresence>),
}

/// Reads what a mesh watch event says about presence.
pub(crate) fn from_event(json: &[u8]) -> Heard {
    if json.len() > MAX_EVENT {
        return Heard::Nothing;
    }
    let Ok(event) = serde_json::from_slice::<Event>(json) else {
        return Heard::Nothing;
    };
    match (event.kind.as_str(), event.snapshot) {
        ("snapshot" | "resync", Some(snapshot)) => listed(snapshot),
        ("changed", _) => Heard::Changed,
        ("error", _) => Heard::Presence(Vec::new()),
        _ => Heard::Nothing,
    }
}

/// Reads the result of the `mesh.list` call a `changed` notice asked for: the same
/// snapshot a watch sends. A refused call clears the list, as a watch `error` does.
pub(crate) fn from_list(ok: bool, json: &[u8]) -> Heard {
    if !ok {
        return Heard::Presence(Vec::new());
    }
    if json.len() > MAX_EVENT {
        return Heard::Nothing;
    }
    serde_json::from_slice::<Snapshot>(json).map_or(Heard::Nothing, listed)
}

/// Each node of a snapshot with its `live` flag, at most `MAX_NODES` of them.
fn listed(snapshot: Snapshot) -> Heard {
    Heard::Presence(
        snapshot
            .nodes
            .into_iter()
            .take(MAX_NODES)
            .map(|node| HostPresence {
                node: node.node.id,
                online: node.live,
            })
            .collect(),
    )
}

/// What the presence reader makes of real and damaged `mesh` events.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A trimmed copy of a real `mesh` snapshot: the extra fields must be ignored.
    const SNAPSHOT: &str = r#"{"type":"snapshot","snapshot":{"revision":7,
        "starter_rule":"everyone","tags":[],"grants":[],
        "nodes":[
          {"node":{"id":3,"public_key":[0],"host":"10.254.0.3","tags":[]},
           "key_rotation_supported":true,"restore_safe":true,"live":true,
           "last_seen":1765300000,"last_rtt_us":null,"device":true},
          {"node":{"id":9,"public_key":[0],"host":"10.254.0.9","tags":["laptops"]},
           "key_rotation_supported":true,"restore_safe":true,"live":false,
           "last_seen":null,"last_rtt_us":null}
        ]}}"#;

    /// A snapshot lists every node with its `live` flag and drops every other field.
    #[test]
    fn a_snapshot_lists_each_node_and_whether_it_is_live() {
        assert_eq!(
            from_event(SNAPSHOT.as_bytes()),
            Heard::Presence(vec![
                HostPresence {
                    node: 3,
                    online: true
                },
                HostPresence {
                    node: 9,
                    online: false
                },
            ])
        );
    }

    /// A resync is a full list too, read the same way as a snapshot.
    #[test]
    fn a_resync_replaces_the_list_like_a_snapshot() {
        let resync = SNAPSHOT.replacen(r#""type":"snapshot""#, r#""type":"resync""#, 1);
        assert!(
            matches!(from_event(resync.as_bytes()), Heard::Presence(nodes) if nodes.len() == 2)
        );
    }

    /// An error empties the list (the person can't see the mesh); a change notice asks
    /// for the list again; unreadable bytes change nothing.
    #[test]
    fn an_error_clears_the_list_and_a_change_notice_asks_again() {
        assert_eq!(
            from_event(br#"{"type":"error","error":"forbidden"}"#),
            Heard::Presence(Vec::new())
        );
        assert_eq!(
            from_event(br#"{"type":"changed","revision":8}"#),
            Heard::Changed
        );
        assert_eq!(from_event(b"not json"), Heard::Nothing);
    }

    /// A `mesh.list` result is the bare snapshot, read like a watch's; a refusal clears
    /// the list and an unreadable result changes nothing.
    #[test]
    fn a_list_result_replaces_the_list_and_a_refusal_clears_it() {
        let start = SNAPSHOT.find(r#""snapshot":"#).unwrap() + r#""snapshot":"#.len();
        let bare = &SNAPSHOT[start..SNAPSHOT.len() - 1];
        assert_eq!(
            from_list(true, bare.as_bytes()),
            from_event(SNAPSHOT.as_bytes())
        );
        assert_eq!(
            from_list(false, br#"{"error":"forbidden"}"#),
            Heard::Presence(Vec::new())
        );
        assert_eq!(from_list(true, b"{"), Heard::Nothing);
    }

    /// An event over `MAX_EVENT` is dropped before it is parsed.
    #[test]
    fn an_oversized_event_is_ignored_unread() {
        let mut big = SNAPSHOT.to_owned();
        big.push_str(&" ".repeat(MAX_EVENT));
        assert_eq!(from_event(big.as_bytes()), Heard::Nothing);
    }
}
