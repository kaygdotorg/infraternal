//! The Mac mesh node gets the host roster's peer gate and follows the roster (#876, D531).
//!
//! The node here is built without a state folder, so no utun or root is needed. The gate's
//! decisions (fresh host, restart, server reset) are tested in `host_roster_tests`; the node's
//! use of a gate in the mesh plugin's `macos_node` tests. This checks the wiring between them.

use super::{ExecutionMode, darwin_mesh_plugin, darwin_peer_gate};
use infraternal_plugin_mesh::policy::model::PublicKey;

/// A remote Mac's mesh node checks every peer against the host roster and follows its changes.
/// This test process holds no anchor, so, as on Linux until the join link lands (#801 L1, #994,
/// D532), the gate admits every key. A gate that admitted nothing here would mean the Mac had
/// left the shared rule.
#[tokio::test]
async fn a_remote_mac_mesh_node_gates_on_the_host_roster() {
    let gate = darwin_peer_gate(ExecutionMode::Remote);
    assert!(gate.is_some(), "every remote Mac gates its peers");
    let plugin = darwin_mesh_plugin(None, None, None, gate).expect("Mac mesh node");

    let gate = plugin.peer_gate().expect("the node holds the roster gate");
    assert!(
        gate.admits(&PublicKey([2; 32])),
        "an unanchored Mac admits every key until link join"
    );
    assert!(plugin.follows_peer_admission());
}
