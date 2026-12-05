//! Bounded impact pages for replacing the mesh-wide starter rule (D425).

use crate::{
    api::{MAX_MESH_FRAME_LEN, MeshApiError, MeshCursor},
    configuration::{AccessPolicy, MeshOwners, effective_reach, same_owner},
    dataplane::DefaultPolicy,
    review_ports::wire_policy,
};
use infraternal_mesh::{
    coordinator::Coordinator,
    model::NodeId,
    rules::{Port, Protocol, TrafficPolicy},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Maximum candidate pairs evaluated by one page, including unchanged pairs.
const CANDIDATE_PAGE: usize = 256;

/// Page exact machine, server and route changes. The cursor advances by
/// candidate slot, so a sparse or dense page never scans the pair matrix.
pub(crate) fn starter_preview(
    coordinator: &Coordinator,
    before: AccessPolicy,
    next: AccessPolicy,
    owners: &MeshOwners,
    control: &TrafficPolicy,
    revision: i64,
    cursor: Option<MeshCursor>,
    live: &BTreeSet<NodeId>,
) -> Result<Value, MeshApiError> {
    let revision = u64::try_from(revision).map_err(|_| MeshApiError::Storage)?;
    let stamp = crate::api::starter_review_stamp(revision, before, next, control);
    if cursor.is_some_and(|cursor| cursor.revision != stamp) {
        return Err(MeshApiError::Conflict);
    }
    let offset = cursor.map_or(0, |cursor| cursor.offset);
    let server = coordinator.server();
    let views = coordinator.views();
    let remote: Vec<_> = views
        .keys()
        .copied()
        .filter(|&node| node != server)
        .collect();
    let count = remote.len();
    let candidates = if before == next {
        0
    } else {
        count * (count + 1)
    };
    if offset > candidates {
        return Err(MeshApiError::InvalidInput);
    }
    let closes = before.default == DefaultPolicy::Allow && next.default == DefaultPolicy::Deny;
    let mut response = json!({
        "before_default_policy":before.default,
        "default_policy":next.default,
        "scope":"own_machines",
        "revision":revision,
        "live_connections":"unavailable",
    });
    if cursor.is_none() && views.values().map(|view| view.peers.len()).sum::<usize>() <= 4096 {
        // Ownership groups give the candidate total without walking pairs.
        let mut counts = std::collections::BTreeMap::<&str, usize>::new();
        for node in views.keys() {
            if let Some(owner) = owners.get(node) {
                *counts.entry(owner).or_default() += 1;
            }
        }
        let owned_pairs: usize = counts.values().map(|&size| size * (size - 1)).sum();
        let unchanged: usize = views
            .iter()
            .map(|(&from, view)| {
                view.peers
                    .iter()
                    .filter(|(to, peer)| {
                        same_owner(owners, from, **to)
                            && if **to == server {
                                // The outbound view always retains the route to the
                                // server. Its receiver's grant decides actual reach.
                                coordinator.granted(from, server) == TrafficPolicy::All
                            } else {
                                peer.outbound == TrafficPolicy::All
                            }
                    })
                    .count()
            })
            .sum();
        response["total_pairs"] = json!(if before == next {
            0
        } else {
            owned_pairs.saturating_sub(unchanged)
        });
    }
    let mut remaining = MAX_MESH_FRAME_LEN - 2048;
    let mut rows = Vec::new();
    let mut loses_reach = Vec::new();
    let mut ssh_cutoffs = Vec::new();
    let mut position = offset;
    while position < candidates && position - offset < CANDIDATE_PAGE {
        let (from, target) = candidate(server, &remote, position);
        if !same_owner(owners, from, target) {
            position += 1;
            continue;
        }
        let to = json!({"kind":"machine","id":target});
        let explicit = coordinator.granted(from, target);
        let server_inbound = target == server;
        let control_override = if server_inbound {
            control
        } else {
            &TrafficPolicy::None
        };
        let old = effective_reach(Some(&explicit), before, control_override);
        let new = effective_reach(Some(&explicit), next, control_override);
        let ssh = Port {
            protocol: Protocol::Tcp,
            number: 22,
        };
        let ssh_loss = server_inbound
            && before.reach(Some(&explicit)).allows(ssh)
            && !next.reach(Some(&explicit)).allows(ssh);
        if old == new && !ssh_loss {
            position += 1;
            continue;
        }
        let pending: BTreeSet<_> = [from, target]
            .into_iter()
            .filter(|id| *id != server && !live.contains(id))
            .collect();
        let row = json!({"from":from,"to":to,"before":wire_policy(&old),"after":wire_policy(&new),
            "offline_pending":pending});
        // The first array carries the exact policy. Account for the two
        // small index arrays as well, even when all three receive an entry.
        let bytes = row.to_string().len() + 64;
        if bytes > remaining {
            if rows.is_empty() {
                return Err(MeshApiError::Storage);
            }
            break;
        }
        remaining -= bytes;
        rows.push(row);
        if ssh_loss {
            ssh_cutoffs.push(from);
        }
        if closes && !server_inbound {
            loses_reach.push((from, target));
        }
        position += 1;
    }
    response["pairs"] = json!(rows);
    response["loses_reach"] = json!(loses_reach);
    response["loses_ssh_to_server"] = json!(ssh_cutoffs);
    response["next_cursor"] = json!((position < candidates).then_some(MeshCursor {
        revision: stamp,
        offset: position
    }));
    Ok(response)
}

/// Resolve a directed machine slot without walking the preceding pairs.
fn candidate(server: NodeId, remote: &[NodeId], slot: usize) -> (NodeId, NodeId) {
    let count = remote.len();
    if slot < count {
        return (server, remote[slot]);
    }
    if slot >= count * count {
        return (remote[slot - count * count], server);
    }
    let source = (slot - count) / (count - 1);
    let column = (slot - count) % (count - 1);
    (
        remote[source],
        remote[column + usize::from(column >= source)],
    )
}
