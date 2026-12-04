//! Persists accepted revisions and their route inventory.

use super::{AuthorityResetState, Config, EngineKind, Node};
use std::io;

impl Node {
    /// Persist the accepted config and local enabled choice without a replacement rollback base.
    pub(super) fn save(&self, config: Option<&Config>, enabled: bool) -> io::Result<()> {
        self.save_with_snapshot_base(config, enabled, None)
    }
    /// Persist an accepted config, using the exact old snapshot only for a complete replacement.
    /// # Errors
    /// Reports route-journal or public snapshot persistence failures.
    pub(super) fn save_with_snapshot_base(
        &self,
        config: Option<&Config>,
        enabled: bool,
        full_snapshot_base: Option<&Config>,
    ) -> io::Result<()> {
        if let Some(store) = &self.store {
            store.record_routes(&self.routes)?;
            let state = crate::node_state::State {
                enabled,
                config: config.cloned(),
                authority_reset_pending: full_snapshot_base.is_none()
                    && self.authority_reset == AuthorityResetState::AwaitingFullSnapshot,
                backend: self.firewall.backend(),
            };
            if let Some(base) = full_snapshot_base {
                store.save_full_snapshot(&state, base)?;
            } else {
                store.save(&state)?;
            }
            #[cfg(all(feature = "mesh-dns", target_os = "linux"))]
            if config.is_none() {
                store.clear_dns_handoff()?;
            }
        }
        Ok(())
    }
    /// Persist a stable apply using the prior accepted configuration as the journal base.
    pub(super) fn save_applied_revision(
        &self,
        config: &Config,
        snapshot_base: Option<&Config>,
        changed_routes: bool,
    ) -> io::Result<()> {
        if snapshot_base.is_none()
            && self.authority_reset == AuthorityResetState::Stable
            && self.engine_kind == EngineKind::GotaTun
            && let (Some(store), Some(previous)) = (&self.store, &self.config)
        {
            // The access-only path cannot change the route inventory. A topology change
            // still persists the reduced inventory after the kernel cleanup.
            if changed_routes {
                store.record_routes(&self.routes)?;
            }
            return store.save_peer_revision(previous, config, self.firewall.backend());
        }
        self.save_with_snapshot_base(Some(config), true, snapshot_base)
    }
}
