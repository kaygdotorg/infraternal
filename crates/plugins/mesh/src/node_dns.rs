//! Stages Linux DNS listeners and completes the host route handoff after mesh apply.
#[cfg(feature = "test-support")]
use super::BEFORE_HOST_DNS_UPDATE;
use super::{Device, EngineKind, Node};
use crate::{
    dataplane::Config,
    dns::Records,
    dns_integration::{DnsIntegration, LinuxForwarder, LinuxMode},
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
    pub(super) fn recover(&mut self, mode: Option<LinuxMode>) {
        self.mode = mode;
        self.backend
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recover_linux_mode(mode);
    }

    /// Publishes on the stable endpoint before any host command can finish.
    fn publish(&mut self, records: &Records, pending: bool) {
        self.forwarder.publish(records);
        if pending {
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
        let task = std::thread::Builder::new()
            .name("mesh-host-dns".to_owned())
            .spawn(move || {
                #[cfg(feature = "test-support")]
                if let Some(update) = BEFORE_HOST_DNS_UPDATE
                    .lock()
                    .ok()
                    .and_then(|mut hook| hook.take())
                {
                    return update();
                }
                backend
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .handoff(&snapshot)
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
        if let Some((_, worker)) = self.running.take() {
            let _ = worker.join();
        }
        self.confirmed = None;
        self.mode = None;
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
    ) -> io::Result<std::collections::BTreeSet<std::net::IpAddr>> {
        let Some(old) = &self.config else {
            return Ok(std::collections::BTreeSet::new());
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
            self.publish_fenced_records(&current.without_addresses(&retired))?;
        }
        Ok(retired)
    }

    /// Replaces snapshots on every path, invalidating already queued replies by generation.
    fn publish_fenced_records(&self, records: &Records) -> io::Result<()> {
        if let Some(active) = &self.dns_resolver {
            active.publish(records.clone());
        }
        if let Some((old, alias)) = &self.retiring_dns {
            old.publish(records.clone().for_local_listener(alias.ipv4));
        }
        self.dns_host.forwarder.publish(records);
        self.dns_host.forwarder.refresh_hosts(false)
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
        self.publish_fenced_records(&records)
    }

    /// Determines when a new config changes host DNS even without an address move.
    pub(super) fn needs_dns_handoff(&self, config: &Config) -> bool {
        self.dns_ack_pending()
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
        let pending = self.needs_dns_handoff(config);
        if pending && let Some(store) = &self.store {
            store.record_dns_handoff(self.config.as_ref(), config, alias, self.dns_host.mode())?;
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
        let retired = next.and_then(|next| self.dns_resolver.replace(next));
        let resolver = self
            .dns_resolver
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?;
        if let Some((old, alias)) = &self.retiring_dns {
            old.publish(records.clone().for_local_listener(alias.ipv4));
        }
        self.dns_host
            .publish(&records, self.dns_ack_pending() || retired.is_some());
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

    /// Checks split DNS before a protected relay name can reach native lookup (#580).
    #[cfg(feature = "relay")]
    pub(crate) fn refresh_dns(&mut self) -> io::Result<bool> {
        #[cfg(test)]
        crate::dns_integration::note_dns_refresh();
        if !self.active() {
            return Ok(false);
        }
        self.poll_dns_handoff(false)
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
        Ok(true)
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
