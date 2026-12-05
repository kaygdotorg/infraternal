//! Stages Linux DNS listeners and completes the host route handoff after mesh apply.
#[cfg(feature = "test-support")]
use super::BEFORE_HOST_DNS_UPDATE;
use super::{Device, EngineKind, Node};
use crate::{
    dataplane::Config,
    dns::Records,
    dns_integration::{DnsIntegration, LinuxForwarder, LinuxMode},
    node_dns_reuse::Reuse,
};
use std::{
    io,
    sync::{Arc, Mutex},
    thread::JoinHandle,
};

/// A host resolver switch that still needs confirmation, even if its old address is gone.
#[derive(Clone, Copy)]
pub(super) struct PendingDnsHandoff;

/// Resolver work is serial even though policy commits can supersede it while it runs.
pub(super) struct HostDns {
    backend: Arc<Mutex<DnsIntegration>>,
    forwarder: Arc<LinuxForwarder>,
    running: Option<(HostRoute, JoinHandle<io::Result<()>>)>,
    confirmed: Option<HostRoute>,
    mode: Option<LinuxMode>,
    generation: u64,
    /// Proof debt remains durable while a staged snapshot withholds address owners.
    reuse: Reuse,
    /// Cached proof for the current deferred policy generation.
    reuse_ready: bool,
    /// The exact persisted candidate is being installed after live withdrawal.
    pub(super) promoting: bool,
    /// Advances on every publication and teardown, so a relay refresh prepared
    /// for an older snapshot reports itself stale instead of finishing (#705).
    epoch: Arc<std::sync::atomic::AtomicU64>,
}

/// Identifies the published binding and protected names a backend job saw.
#[derive(Clone, PartialEq, Eq)]
struct HostRoute {
    generation: u64,
    protected: Vec<String>,
}

impl Default for HostDns {
    fn default() -> Self {
        let backend = DnsIntegration::default();
        Self {
            forwarder: backend.forwarder(),
            backend: Arc::new(Mutex::new(backend)),
            running: None,
            confirmed: None,
            mode: None,
            generation: 0,
            reuse: Reuse::default(),
            reuse_ready: false,
            promoting: false,
            epoch: Arc::default(),
        }
    }
}

impl HostDns {
    /// Reads the accepted resolver choice without waiting for a subprocess.
    fn mode(&self) -> Option<LinuxMode> {
        self.backend
            .try_lock()
            .map_or(self.mode, |backend| backend.installed_linux_mode())
    }

    /// Restores the backend that owned the previous host route.
    pub(super) fn recover(&mut self, mode: Option<LinuxMode>, reuse: Reuse) {
        self.reuse = reuse;
        self.mode = mode;
        self.backend
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recover_linux_mode(mode);
    }

    /// Publishes on the stable endpoint before any host command can finish.
    fn publish(&mut self, records: &Records, pending: bool) {
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.forwarder.publish(records);
        if pending {
            self.reuse_ready = false;
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// Reports end of work only for the accepted generation and relay scope.
    fn confirm(&mut self, records: Arc<Records>, wait: bool) -> io::Result<bool> {
        let expected = HostRoute {
            generation: self.generation,
            protected: crate::dns_integration::protected_dns_hosts(),
        };
        if let Some((_, task)) = &self.running {
            if !wait && !task.is_finished() {
                return Ok(false);
            }
            let (key, task) = self.running.take().ok_or(io::ErrorKind::NotConnected)?;
            let outcome = task
                .join()
                .map_err(|_| io::Error::other("host DNS worker stopped"))?;
            self.mode = self.mode();
            if key == expected {
                outcome?;
                self.confirmed = Some(key);
                return Ok(true);
            }
        }
        if self.confirmed.as_ref() == Some(&expected) {
            return Ok(true);
        }
        let backend = self.backend.clone();
        let snapshot = records.clone();
        let withdrawals = self.reuse.withdrawals.clone();
        let refresh_cache = self.reuse.refresh_cache;
        let task = std::thread::Builder::new()
            .name("mesh-host-dns".to_owned())
            .spawn(move || {
                #[cfg(feature = "test-support")]
                {
                    let update = BEFORE_HOST_DNS_UPDATE
                        .lock()
                        .ok()
                        .and_then(|mut hook| hook.take());
                    if let Some(update) = update {
                        return update();
                    }
                }
                backend
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .handoff(&snapshot, &withdrawals, refresh_cache)
            })?;
        self.running = Some((expected, task));
        if wait {
            self.confirm(records, true)
        } else {
            Ok(false)
        }
    }

    /// Drops the live DNS view before shutting down the data path.
    pub(super) fn withdraw(&self) {
        self.forwarder.withdraw();
    }

    /// Removes the host integration after its last worker stops using it.
    pub(super) fn remove(&mut self) -> io::Result<()> {
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if let Some((_, worker)) = self.running.take() {
            let _ = worker.join();
        }
        self.confirmed = None;
        self.mode = None;
        self.reuse = Reuse::default();
        self.backend
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove()
    }
}

impl Node {
    /// Opens a listener for a validated address once it is installed on the mesh link.
    ///
    /// First-time listeners may start empty. A replacement is staged with candidate names
    /// in the apply transaction while its previous listener stays open for rollback.
    pub(super) fn prepare_dns_resolver(
        &self,
        address: std::net::Ipv4Addr,
    ) -> io::Result<Option<crate::dns::Resolver>> {
        let bound = self
            .dns_resolver
            .as_ref()
            .map(crate::dns::Resolver::address);
        dns_resolver_needs_bind(bound, address)
            .then(|| crate::dns::Resolver::bind_empty_for_node(address))
            .transpose()
    }

    /// Restores a journaled DNS switch found at startup: the old alias to reopen, the
    /// pending confirmation, and the backend and reuse proof that owned the host route.
    pub(super) fn recover_dns_handoff(&mut self, pending: crate::node_state::DnsHandoff) {
        self.restoring_dns = pending.old;
        self.pending_dns_handoff = Some(PendingDnsHandoff);
        self.dns_host.recover(pending.resolver, pending.reuse);
    }

    /// Reopens a journaled old alias, then opens the listener an apply will publish on.
    ///
    /// When the local IPv4 address moves and the old one stays as an alias, the new
    /// listener starts with the candidate names minus the addresses losing their owner,
    /// so no queued reply can name them. Otherwise a listener is bound only for a new
    /// address, and starts empty.
    pub(super) fn stage_dns_listener(
        &mut self,
        records: &Records,
        config: &Config,
        alias: Option<crate::policy::model::Addresses>,
        retired: &std::collections::BTreeSet<std::net::IpAddr>,
    ) -> io::Result<Option<crate::dns::Resolver>> {
        self.restore_dns_alias(records)?;
        if alias.is_some()
            && self
                .config
                .as_ref()
                .is_none_or(|old| old.addresses.ipv4 != config.addresses.ipv4)
        {
            return crate::dns::Resolver::bind_snapshot_for_node(
                records.clone().without_addresses(retired),
            )
            .map(Some);
        }
        self.prepare_dns_resolver(config.addresses.ipv4)
    }

    /// Selects an unclaimed alias independently of whether the host resolver is reachable.
    pub(super) fn dns_alias_for_apply(
        &self,
        config: &Config,
    ) -> Option<crate::policy::model::Addresses> {
        self.retiring_dns_address()
            .or(self.restoring_dns)
            .or_else(|| {
                self.config
                    .as_ref()
                    .filter(|old| {
                        self.dns_resolver
                            .as_ref()
                            .is_some_and(|dns| dns.address() == old.addresses.ipv4)
                    })
                    .map(|old| old.addresses)
            })
            .filter(|alias| {
                config.addresses.ipv4 != alias.ipv4
                    && !config
                        .peers
                        .values()
                        .any(|peer| peer.peer.addresses.ipv4 == alias.ipv4)
            })
    }

    /// Keeps host acknowledgment pending even after the old address has a new owner.
    pub(crate) fn dns_ack_pending(&self) -> bool {
        self.pending_dns_handoff.is_some()
    }

    /// Withdraws a retiring alias before the packet path can hand it to a new owner.
    pub(super) fn release_reassigned_dns_alias(
        &mut self,
        ifindex: u32,
        retained: Option<crate::policy::model::Addresses>,
    ) -> io::Result<()> {
        if let Some(alias) = self.retiring_dns_address()
            && retained != Some(alias)
        {
            Device::remove_dns_alias(ifindex, alias.ipv4)?;
            self.retiring_dns = None;
        }
        Ok(())
    }

    /// Supplies the address guard for refreshes that run between policy apply and DNS cutover.
    pub(super) fn retiring_dns_address(&self) -> Option<crate::policy::model::Addresses> {
        self.retiring_dns.as_ref().map(|(_, alias)| *alias)
    }

    /// Opens the old listener before any replay can try to replace the host route.
    pub(super) fn restore_dns_alias(&mut self, records: &crate::dns::Records) -> io::Result<()> {
        if let Some(alias) = self.restoring_dns
            && self.retiring_dns.is_none()
        {
            let old = crate::dns::Resolver::bind_snapshot_for_node(
                records.clone().for_local_listener(alias.ipv4),
            )?;
            self.retiring_dns = Some((old, alias));
        }
        Ok(())
    }

    /// Withdraws the names and queued replies of peers whose old addresses lose ownership.
    pub(super) fn fence_dns_ownership(
        &self,
        next: &Config,
    ) -> std::collections::BTreeSet<std::net::IpAddr> {
        let Some(old) = &self.config else {
            return std::collections::BTreeSet::new();
        };
        let mut retired: std::collections::BTreeSet<_> = old
            .peers
            .iter()
            .filter(|(id, peer)| {
                next.peers
                    .get(id)
                    .is_none_or(|now| now.peer.addresses != peer.peer.addresses)
            })
            .flat_map(|(_, peer)| {
                [
                    peer.peer.addresses.ipv4.into(),
                    peer.peer.addresses.ipv6.into(),
                ]
            })
            .collect();
        for local in std::iter::once(old.addresses).chain(self.retiring_dns_address()) {
            if next
                .peers
                .values()
                .any(|peer| peer.peer.addresses.ipv4 == local.ipv4)
            {
                retired.extend([
                    std::net::IpAddr::V4(local.ipv4),
                    std::net::IpAddr::V6(local.ipv6),
                ]);
            }
        }
        if !retired.is_empty()
            && let Ok(current) = Records::from_config(old)
        {
            self.publish_fenced_records(&current.without_addresses(&retired));
        }
        retired
    }

    /// Replaces snapshots on every path, invalidating already queued replies by generation.
    fn publish_fenced_records(&self, records: &Records) {
        if let Some(active) = &self.dns_resolver {
            active.publish(records.clone());
        }
        if let Some((old, alias)) = &self.retiring_dns {
            old.publish(records.clone().for_local_listener(alias.ipv4));
        }
        self.dns_host.forwarder.publish(records);
    }

    /// Restores names and a free predecessor alias after the old packet owners are back.
    pub(super) fn restore_dns_rollback(
        &mut self,
        old: &Config,
        alias: Option<crate::policy::model::Addresses>,
    ) -> io::Result<()> {
        let records = Records::from_config(old)?;
        if let Some(alias) = alias
            && self.retiring_dns.is_none()
        {
            self.mesh_ipv6 = Some(Device::addresses_retaining_dns(
                old.addresses,
                Some(alias.ipv4),
            )?);
            let listener = crate::dns::Resolver::bind_snapshot_for_node(
                records.clone().for_local_listener(alias.ipv4),
            )?;
            self.retiring_dns = Some((listener, alias));
        }
        self.publish_fenced_records(&records);
        Ok(())
    }

    /// Reports a partial policy while the DNS worker fences only its conflicting addresses.
    pub(crate) fn reuse_pending(&self) -> bool {
        self.dns_host.reuse.deferred.is_some()
    }

    /// Persists the safe policy while DNS publication and cache confirmation run in the background.
    pub(super) fn apply_dns_projection(
        &mut self,
        next: Config,
        base: Option<&Config>,
        force: bool,
    ) -> io::Result<()> {
        let Some(old) = &self.config else {
            return self.apply_transaction(next, base, force);
        };
        let mut next = next;
        let mut reuse = self.dns_host.reuse.clone();
        reuse.retire(old, &next)?;
        reuse.restrict(old, &mut next);
        if let Some(deferred) = &reuse.deferred {
            self.validate_snapshot(deferred)?;
            Records::from_config(deferred)?;
        }
        let previous = std::mem::replace(&mut self.dns_host.reuse, reuse);
        let result = self.apply_transaction(next, base, force);
        if result.is_err() && !self.connection_cleanup_pending {
            self.dns_host.reuse = previous;
        }
        result
    }

    /// Saves evidence of the old authority's names before installing its peer-free fence.
    pub(super) fn retire_authority_dns(&mut self, old: &Config, next: &Config) -> io::Result<()> {
        self.dns_host.reuse.retire(old, next)
    }

    /// Keeps the local address during an authority reset if its replacement is quarantined.
    pub(super) fn fence_authority_local_address(&self, denied: &mut Config) {
        if let Some(old) = &self.config {
            self.dns_host.reuse.restrict_local(old, denied);
        }
    }

    /// Recognizes the exact coordinator replay of a quarantined snapshot.
    pub(super) fn is_deferred_dns_replay(&self, config: &Config) -> bool {
        self.dns_host.reuse.deferred.as_deref() == Some(config)
    }

    /// Promotes a deferred policy on replay only after the background proof completes.
    pub(super) fn promote_confirmed_dns(&mut self) -> io::Result<()> {
        if self.dns_host.reuse_ready {
            self.promote_dns_reuse()?;
        }
        Ok(())
    }

    /// Applies the exact full snapshot whose withheld addresses are now safe to use.
    fn promote_dns_reuse(&mut self) -> io::Result<()> {
        if let Some(next) = self.dns_host.reuse.deferred.as_deref().cloned() {
            let previous = self.config.clone().ok_or(io::ErrorKind::NotConnected)?;
            self.dns_host.promoting = true;
            let promoted = self.apply_transaction(next, Some(&previous), false);
            self.dns_host.promoting = false;
            promoted?;
            // The old answers have been withdrawn. The new names still need a
            // host update, especially when the backend publishes a hosts file.
            self.dns_host.reuse = Reuse::promoted();
            self.dns_host.reuse_ready = false;
        }
        Ok(())
    }

    /// Determines when a new config changes host DNS even without an address move.
    pub(super) fn needs_dns_handoff(&self, config: &Config) -> bool {
        self.dns_ack_pending()
            || !self.dns_host.reuse.withdrawals.is_empty()
            || self.config.as_ref().is_some_and(|old| {
                old.addresses != config.addresses
                    || old.dns_suffix != config.dns_suffix
                    || (matches!(self.dns_host.mode(), None | Some(LinuxMode::Hosts))
                        && (old.name != config.name
                            || old.peer_names != config.peer_names
                            || old.peers != config.peers))
            })
    }

    /// Journals DNS work across a policy commit, including switches with no usable alias.
    pub(super) fn record_dns_handoff(
        &self,
        config: &Config,
        alias: Option<crate::policy::model::Addresses>,
    ) -> io::Result<bool> {
        if self.dns_host.promoting {
            // The matching journal proves withdrawal and survives the promotion save.
            return Ok(true);
        }
        let pending = self.needs_dns_handoff(config);
        if pending && let Some(store) = &self.store {
            store.record_dns_handoff(
                self.config.as_ref(),
                config,
                alias,
                self.dns_host.mode(),
                &self.dns_host.reuse,
            )?;
        }
        Ok(pending)
    }

    /// Keeps the listener on the selected alias, if it is still free after policy commit.
    pub(super) fn commit_dns_handoff(
        &mut self,
        pending: bool,
        alias: Option<crate::policy::model::Addresses>,
    ) {
        self.pending_dns_handoff = pending.then_some(PendingDnsHandoff);
        self.restoring_dns = None;
        if self.retiring_dns.is_none()
            && let Some(alias) = alias
            && self
                .dns_resolver
                .as_ref()
                .is_some_and(|dns| dns.address() == alias.ipv4)
            && let Some(old) = self.dns_resolver.take()
        {
            self.retiring_dns = Some((old, alias));
        }
    }

    /// Publishes accepted names on both addresses before attempting the host switch.
    pub(super) fn publish_dns(
        &mut self,
        records: crate::dns::Records,
        next: Option<crate::dns::Resolver>,
    ) -> io::Result<()> {
        let records = if self.reuse_pending() && !self.dns_host.promoting {
            records.without_addresses(&self.dns_host.reuse.addresses())
        } else {
            records
        };
        let retired = next.and_then(|next| self.dns_resolver.replace(next));
        let resolver = self
            .dns_resolver
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?;
        if let Some((old, alias)) = &self.retiring_dns {
            old.publish(records.clone().for_local_listener(alias.ipv4));
        }
        self.dns_host.publish(
            &records,
            self.dns_ack_pending() || retired.is_some() || self.dns_host.promoting,
        );
        if self
            .dns_host
            .mode()
            .is_some_and(|mode| mode != LinuxMode::Hosts)
        {
            let _ = self.dns_host.forwarder.ensure();
        }
        resolver.publish(records);
        drop(retired);
        Ok(())
    }

    /// Reports host resolver state without taking a busy backend lock.
    pub fn dns_state(&self) -> serde_json::Value {
        self.dns_host.backend.try_lock().map_or_else(
            |_| serde_json::json!({"mode":"pending","detail":"mesh DNS is being updated"}),
            |backend| serde_json::json!(backend.state()),
        )
    }

    /// Prepares the host DNS update that protected relay names need before native lookup
    /// (#580, #705). The relay manager runs the returned job on its own worker, without the
    /// mesh owner lock, so listed UDP relays keep working while a resolver command waits.
    ///
    /// The job routes the current published snapshot and the current protected names through
    /// the host resolver, serialized with the node's own handoff worker by the backend lock.
    /// It returns `Ok(false)` when a newer publication or a teardown made its snapshot stale.
    /// It never confirms address withdrawal and never promotes a deferred policy: reusing a
    /// mesh address still waits for [`Self::poll_dns_handoff`] and its UDP and TCP proof
    /// (#761). Returns `None` while the node is inactive.
    #[cfg(feature = "relay")]
    pub(crate) fn relay_dns_refresh(
        &self,
    ) -> io::Result<Option<impl FnOnce() -> io::Result<bool> + Send + use<>>> {
        use std::sync::atomic::Ordering;
        #[cfg(test)]
        crate::dns_integration::note_dns_refresh();
        if self.config.is_none() || !self.active() {
            return Ok(None);
        }
        let records = self
            .dns_resolver
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .snapshot()?;
        let backend = self.dns_host.backend.clone();
        let epoch = self.dns_host.epoch.clone();
        let generation = epoch.load(Ordering::Acquire);
        Ok(Some(move || {
            let mut backend = backend
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if epoch.load(Ordering::Acquire) != generation {
                return Ok(false);
            }
            backend.handoff(&records, &[], false)?;
            Ok(epoch.load(Ordering::Acquire) == generation)
        }))
    }

    /// Advances host DNS after policy commits, retaining only aliases that still have no peer owner.
    pub(crate) fn poll_dns_handoff(&mut self, wait: bool) -> io::Result<bool> {
        let Some(resolver) = self.dns_resolver.as_ref() else {
            return Ok(!self.dns_ack_pending());
        };
        let pending = self.dns_ack_pending();
        match self.dns_host.confirm(resolver.snapshot()?, wait) {
            Ok(false) => return Ok(false),
            Ok(true) if !pending => return Ok(true),
            Ok(true) => {}
            Err(error) if !pending => {
                tracing::warn!("mesh DNS host resolver integration could not be updated: {error}");
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
        if self.reuse_pending() {
            if wait {
                self.promote_dns_reuse()?;
                return self.poll_dns_handoff(true);
            }
            self.dns_host.reuse_ready = true;
            return Ok(false);
        }
        self.settle_dns()?;
        Ok(true)
    }

    /// Retires only our still-free alias and the journal after a successful confirmation.
    fn settle_dns(&mut self) -> io::Result<()> {
        if self.retiring_dns.is_some() {
            let link = match self.engine_kind {
                EngineKind::Kernel => self.owned_kernel_link()?,
                EngineKind::GotaTun => self.owned_gotatun_link()?,
            };
            self.release_reassigned_dns_alias(link.ifindex, None)?;
        }
        if let Some(store) = &self.store {
            store.clear_dns_handoff()?;
        }
        // The installed guard can keep treating the now-unused alias as local until
        // the next policy install. Rewriting both firewall families here would
        // repeat the policy transaction after every successful DNS switch.
        self.pending_dns_handoff = None;
        self.dns_host.reuse = Reuse::default();
        self.dns_host.reuse_ready = false;
        Ok(())
    }
}

/// A resolver keeps its sockets across updates while their local IPv4 address stays the same.
fn dns_resolver_needs_bind(
    bound: Option<std::net::Ipv4Addr>,
    requested: std::net::Ipv4Addr,
) -> bool {
    bound != Some(requested)
}

/// Checks socket reuse before a listener needs to bind.
#[cfg(test)]
mod tests {
    use super::*;

    /// DNS opens sockets only for the initial address or an accepted address change.
    #[test]
    fn dns_resolver_reuses_only_the_same_ipv4_address() {
        let old = std::net::Ipv4Addr::new(10, 254, 0, 2);
        let new = std::net::Ipv4Addr::new(10, 254, 0, 3);
        assert!(dns_resolver_needs_bind(None, old));
        assert!(!dns_resolver_needs_bind(Some(old), old));
        assert!(dns_resolver_needs_bind(Some(old), new));
    }
}
