//! Stages Linux DNS listeners and completes the host route handoff after mesh apply.
#[cfg(feature = "test-support")]
use super::{BEFORE_HOST_DNS_UPDATE, run_transaction_seam};
use super::{Device, EngineKind, Node};
use crate::dataplane::Config;
use std::io;

/// A host resolver switch that still needs confirmation, even if its old address is gone.
#[derive(Clone, Copy)]
pub(super) struct PendingDnsHandoff;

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

    /// Journals DNS work across a policy commit, including switches with no usable alias.
    pub(super) fn record_dns_handoff(
        &self,
        config: &Config,
        alias: Option<crate::policy::model::Addresses>,
    ) -> io::Result<bool> {
        let pending = self.dns_ack_pending()
            || self
                .dns_resolver
                .as_ref()
                .is_some_and(|dns| dns.address() != config.addresses.ipv4);
        if pending && let Some(store) = &self.store {
            store.record_dns_handoff(
                self.config.as_ref(),
                config,
                alias,
                self.dns_integration.installed_linux_mode(),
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
        let retired = next.and_then(|next| self.dns_resolver.replace(next));
        let resolver = self
            .dns_resolver
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?;
        if self.dns_ack_pending() {
            if let Some((old, alias)) = &self.retiring_dns {
                old.publish(records.clone().for_local_listener(alias.ipv4));
            }
            if let Err(error) = self.dns_integration.publish_pending_forwarder(&records) {
                tracing::warn!(
                    "mesh DNS forwarding listener could not publish the committed names: {error}"
                );
            }
            resolver.publish(records);
            return Ok(());
        }
        resolver.publish(records);
        if let Err(error) = resolver.with_records(|records| {
            #[cfg(feature = "test-support")]
            run_transaction_seam(&BEFORE_HOST_DNS_UPDATE)?;
            self.dns_integration.configure(
                crate::wireguard::INTERFACE,
                records,
                nix::unistd::Uid::effective().as_raw(),
                false,
            )
        }) {
            tracing::warn!("mesh DNS host resolver integration could not be updated: {error}");
        }
        drop(retired);
        Ok(())
    }

    /// Checks split DNS before a protected relay name can reach native lookup (#580).
    #[cfg(feature = "relay")]
    pub(crate) fn refresh_dns(&mut self) -> io::Result<bool> {
        #[cfg(test)]
        crate::dns_integration::note_dns_refresh();
        let Some(config) = self.config.as_ref().filter(|_| self.active()) else {
            return Ok(false);
        };
        let resolver = self
            .dns_resolver
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?;
        let records = crate::dns::Records::from_config(config)?;
        self.dns_integration.configure(
            crate::wireguard::INTERFACE,
            &records,
            nix::unistd::Uid::effective().as_raw(),
            true,
        )?;
        if let Some((old, alias)) = &self.retiring_dns {
            old.publish(records.clone().for_local_listener(alias.ipv4));
        }
        resolver.publish(records);
        Ok(true)
    }

    /// Completes a committed DNS change, or leaves both listeners ready for the coordinator's retry.
    pub(crate) fn finish_dns_handoff(&mut self) -> io::Result<()> {
        if !self.dns_ack_pending() {
            return Ok(());
        }
        let resolver = self
            .dns_resolver
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?;
        resolver.with_records(|records| {
            #[cfg(feature = "test-support")]
            if let Some(update) = BEFORE_HOST_DNS_UPDATE
                .lock()
                .ok()
                .and_then(|mut hook| hook.take())
            {
                // The containment checker gives the fixture its own resolver
                // stand-in. It has no writable host files or resolver bus.
                return update();
            }
            self.dns_integration.handoff(records)
        })?;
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
