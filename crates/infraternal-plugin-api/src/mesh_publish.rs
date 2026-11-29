//! The assignment cache records operator intent for status. It grants no publication or access.
//! The standalone action and file keep older nodes' strict mesh configuration readable (D295).

/// Control action for an authenticated coordinator to set or clear the local role.
pub const ACTION: &str = "mesh.publish.assignment";

/// Role marker beside the mesh snapshot, outside every file the previous release decodes.
pub const FILE: &str = "mesh-publish.assigned";

/// Complete contents of an assigned marker. Absence means unassigned.
pub const ASSIGNED: &[u8; 9] = b"assigned\n";

/// The coordinator's complete role state, including a clear for a node that was offline.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    /// Whether the coordinator assigned the role to this node.
    pub assigned: bool,
}

/// Check a file opened without following links, reading only the fixed marker size.
#[must_use]
pub fn is_assigned(mut file: &std::fs::File) -> bool {
    use std::io::Read as _;

    let mut marker = [0; ASSIGNED.len()];
    file.metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == ASSIGNED.len() as u64)
        && file.read_exact(&mut marker).is_ok()
        && &marker == ASSIGNED
}
