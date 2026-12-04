//! Persists accepted revisions and their route inventory.

use super::{AuthorityResetState, Config, EngineKind, Node};
use std::io;

impl Node {
    /// Saves the peer-free authority fence and any older DNS records still cached on this host.
    pub(super) fn save_authority_fence(&mut self, denied: &Config) -> io::Result<()> {
        #[cfg(feature = "mesh-dns")]
        let dns = self.record_dns_handoff(denied, self.dns_alias_for_apply(denied));
        self.config = Some(denied.clone());
        self.authority_reset = AuthorityResetState::AwaitingFullSnapshot;
        #[cfg(feature = "mesh-dns")]
        dns?;
        self.persist_retired_snapshot(denied)
    }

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
                #[cfg(feature = "mesh-dns")]
                if self.dns_host.promoting {
                    return store.save_dns_reuse(&state, base);
                }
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

    /// Normalizes a legacy snapshot's missing local key without changing runtime policy.
    pub(super) fn upgrade_legacy_binding(&mut self, config: Config) -> io::Result<bool> {
        // The staging fence has already matched a present binding to the enabled
        // kernel key. Only this previously absent metadata may change at an
        // accepted revision; compare every prior field after the final chunk.
        let old = self.config.as_ref().ok_or(io::ErrorKind::InvalidData)?;
        if old.local_key.is_some() || config.local_key.is_none() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bound = old.clone();
        bound.local_key = config.local_key;
        if bound != config {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.save(Some(&config), true)?;
        self.config = Some(config);
        Ok(true)
    }
}
