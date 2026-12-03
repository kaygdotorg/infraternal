//! What moves a peer of this node to a direct address for the relay paths (#580), kept
//! beside the node for the size of its file.

use super::{EngineKind, Node, io};

impl Node {
    /// A callback that moves `peer` to the direct address in `peer.endpoint` and starts
    /// a handshake there. The kernel engine cannot start one over a live session, so it
    /// gives none and a move stands on the probes.
    /// # Errors
    /// Reports a stopped or unavailable data plane.
    #[cfg(feature = "relay")]
    pub(crate) fn relay_direct_move(
        &self,
        peer: &crate::dataplane::Peer,
    ) -> io::Result<Option<infraternal_mesh_node::relay_path::DirectMove>> {
        match self.engine_kind {
            EngineKind::Kernel => Ok(None),
            EngineKind::GotaTun => {
                let endpoint = peer.endpoint.ok_or(io::ErrorKind::InvalidInput)?;
                let engine = self.gotatun.as_ref().ok_or(io::ErrorKind::NotConnected)?;
                // During key-rotation overlap target the peer's active key, matching Apple (#580).
                let key = crate::candidate_walks::active_peer_key(peer);
                Ok(Some(engine.direct_move(key, endpoint)))
            }
        }
    }

    /// Build an in-memory node with a public identity and key store for relay-path tests.
    #[cfg(all(test, feature = "relay", feature = "test-support"))]
    pub(crate) fn with_identity_and_store_for_test(
        identity: crate::dataplane::Identity,
        store: crate::node_state::Store,
    ) -> Self {
        Self {
            identity: Some(identity),
            store: Some(store),
            ..Self::default()
        }
    }
}
