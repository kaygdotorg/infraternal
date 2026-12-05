//! Publishes accepted Linux DNS snapshots and prepares strict relay refreshes.

use super::Node;
use std::{io, sync::Arc};

impl Node {
    /// Binds the DNS sockets after the mesh address exists and before names are published.
    pub(super) fn ensure_dns_resolver(&mut self, address: std::net::Ipv4Addr) -> io::Result<()> {
        match &self.dns_resolver {
            Some(resolver) if resolver.address() == address => Ok(()),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mesh DNS address changes require resolver replacement",
            )),
            None => {
                let resolver = if let Some(config) = &self.config {
                    crate::dns::Resolver::bind_for_node(config)?
                } else {
                    crate::dns::Resolver::bind_empty_for_node(address)?
                };
                if resolver.address() != address {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "mesh DNS address changes require resolver replacement",
                    ));
                }
                self.dns_resolver = Some(Arc::new(resolver));
                Ok(())
            }
        }
    }

    /// Route the accepted suffixes through the host resolver, then publish their names.
    pub(super) fn publish_dns(&mut self, records: crate::dns::Records) -> io::Result<()> {
        let resolver = self
            .dns_resolver
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?;
        self.dns_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let mut dns = self
            .dns_integration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(error) = dns.configure(
            crate::wireguard::INTERFACE,
            &records,
            nix::unistd::Uid::effective().as_raw(),
            false,
        ) {
            tracing::warn!("mesh DNS host resolver integration could not be updated: {error}");
        }
        resolver.publish(records);
        Ok(())
    }

    /// Capture a refresh of the accepted Linux DNS snapshot for a blocking worker.
    /// The worker holds only the DNS lock, allowing listed UDP to run while the
    /// resolver command waits. A newer configuration or teardown invalidates it.
    #[cfg(feature = "relay")]
    pub(crate) fn relay_dns_refresh(
        &self,
    ) -> io::Result<Option<impl FnOnce() -> io::Result<bool> + Send + use<>>> {
        use std::sync::atomic::Ordering;
        #[cfg(test)]
        crate::dns_integration::note_dns_refresh();
        let Some(config) = self.config.as_ref().filter(|_| self.active()) else {
            return Ok(None);
        };
        let records = crate::dns::Records::from_config(config)?;
        let resolver = Arc::downgrade(
            self.dns_resolver
                .as_ref()
                .ok_or(io::ErrorKind::NotConnected)?,
        );
        let dns = self.dns_integration.clone();
        let epoch = self.dns_epoch.clone();
        let generation = epoch.load(Ordering::Acquire);
        Ok(Some(move || {
            let mut dns = dns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if epoch.load(Ordering::Acquire) != generation {
                return Ok(false);
            }
            let Some(resolver) = resolver.upgrade() else {
                return Ok(false);
            };
            dns.configure(
                crate::wireguard::INTERFACE,
                &records,
                nix::unistd::Uid::effective().as_raw(),
                true,
            )?;
            if epoch.load(Ordering::Acquire) != generation {
                return Ok(false);
            }
            resolver.publish(records);
            Ok(true)
        }))
    }
}
