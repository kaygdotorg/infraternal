//! Gives compiled plugins an admitted node capability over the existing actor, independent of TCP/QUIC [9,198,215].
use crate::embedded::EmbeddedAgent;
use infraternal_plugin_api::{PluginOperation, node_channel::NodeChannel};
use std::{net::IpAddr, time::Duration};
/// No credentials are exposed. Remote authority is checked at every plugin call.
pub(crate) struct NodeBridge {
    pub id: String,
    pub ip: IpAddr,
    pub server: bool,
    pub server_paths: bool,
    pub actor: EmbeddedAgent,
    #[cfg(feature = "remote")]
    pub authority: Option<crate::remote_guard::AuthorityGuard>,
    /// Opens the server-path listener on this node's mesh address when the coordinator makes it
    /// the server node: the server computer's own device, by the server agent mark (#1116). Held
    /// weakly, because the host registry holds this channel.
    #[cfg(feature = "remote")]
    pub listeners: Option<crate::remote_runtime::WeakRemoteHosts>,
    #[cfg(feature = "remote")]
    pub peer_routes: Option<crate::remote_runtime::PeerRouting>,
    /// Roster synchronization at this Linux mesh channel's rotation boundary.
    #[cfg(all(feature = "mesh", feature = "remote", target_os = "linux"))]
    pub roster_rotation: Option<crate::roster_rotation::Channel>,
}
impl NodeChannel for NodeBridge {
    fn id(&self) -> &str {
        &self.id
    }
    fn observed_ip(&self) -> IpAddr {
        self.ip
    }
    fn is_relay_host(&self) -> bool {
        self.server
    }
    fn supports_server_paths(&self) -> bool {
        self.server_paths
    }
    fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.actor.changes()
    }
    fn agent_restarts(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        self.server.then(|| self.actor.restarts())
    }
    #[cfg(feature = "mesh")]
    fn relay_wakes(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<infraternal_protocol::RelayWake>> {
        Some(self.actor.relay_wakes())
    }
    #[cfg(feature = "mesh")]
    fn relay_wake(&self, wake: infraternal_protocol::RelayWake) -> PluginOperation<'_, ()> {
        Box::pin(async move {
            #[cfg(feature = "remote")]
            if let Some(authority) = &self.authority {
                authority
                    .admit_operation()
                    .await
                    .map_err(|_| "Node authority ended.")?;
            }
            self.actor.offer_relay_wake(wake);
            Ok(())
        })
    }
    fn route_peer(
        &self,
        address: std::net::SocketAddr,
    ) -> PluginOperation<'_, Option<Box<dyn infraternal_plugin_api::server_path::ListenerLease>>>
    {
        Box::pin(async move {
            #[cfg(feature = "remote")]
            if let (Some(authority), Some(routes)) = (&self.authority, &self.peer_routes) {
                authority
                    .admit_operation()
                    .await
                    .map_err(|_| "Node authority ended.")?;
                return routes
                    .route_peer(authority.identity.host, address)
                    .await
                    .map(|lease| {
                        lease.map(|lease| {
                            Box::new(lease)
                                as Box<dyn infraternal_plugin_api::server_path::ListenerLease>
                        })
                    })
                    .map_err(|_| "Peer route refused.");
            }
            #[cfg(not(feature = "remote"))]
            let _ = address;
            Ok(None)
        })
    }
    fn listen_server(
        &self,
        address: IpAddr,
    ) -> PluginOperation<'_, Option<Box<dyn infraternal_plugin_api::server_path::ListenerLease>>>
    {
        Box::pin(async move {
            // The mesh plugin asks only on the server node's own channel and only for that node's
            // mesh address (#1116); a bind elsewhere fails with the address not being local.
            #[cfg(feature = "remote")]
            if let Some(listeners) = self
                .listeners
                .as_ref()
                .and_then(crate::remote_runtime::WeakRemoteHosts::upgrade)
            {
                // A revoked or replaced host opens nothing, as for every other call.
                if let Some(authority) = &self.authority {
                    authority
                        .admit_operation()
                        .await
                        .map_err(|_| "Node authority ended.")?;
                }
                return listeners
                    .listen(address)
                    .await
                    .map(|lease| {
                        lease.map(|lease| {
                            Box::new(lease)
                                as Box<dyn infraternal_plugin_api::server_path::ListenerLease>
                        })
                    })
                    .map_err(|_| "Server listener refused.");
            }
            #[cfg(not(feature = "remote"))]
            let _ = address;
            Ok(None)
        })
    }
    fn call(&self, action: &str, input: Vec<u8>) -> PluginOperation<'_, Vec<u8>> {
        let action = action.to_owned();
        Box::pin(async move {
            #[cfg(feature = "remote")]
            if let Some(authority) = &self.authority {
                authority
                    .admit_operation()
                    .await
                    .map_err(|_| "Node authority ended.")?;
            }
            #[cfg(all(feature = "mesh", feature = "remote", target_os = "linux"))]
            if let Some(rotation) = &self.roster_rotation
                && self.actor.reported_os().is_none_or(|os| os == "Linux")
            {
                rotation.before_call(&self.actor, &action).await?;
            }
            tokio::time::timeout(Duration::from_secs(5), self.actor.call(action, input))
                .await
                .map_err(|_| "Node control timed out.")?
                .map_err(|error| match error {
                    // The node answered and its plugin refused: callers may read this as the node's answer.
                    crate::embedded::AgentError::Rejected
                    | crate::embedded::AgentError::Refused(_) => {
                        infraternal_plugin_api::node_channel::CALL_REFUSED
                    }
                    // No answer arrived (lost channel, full queue, protocol fault): nothing about the node.
                    _ => "Node control unavailable.",
                })
        })
    }
}
