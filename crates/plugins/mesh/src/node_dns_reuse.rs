//! Quarantines the new owners of addresses while the host resolver can still name their old owners.

use crate::{dataplane::Config, dns::Records, policy::model::Addresses};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io, net::IpAddr};

/// The exact names and addresses a host resolver must stop returning.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Withdrawal {
    /// Absolute name from the old publication.
    pub(crate) name: String,
    /// Address records from that publication.
    pub(crate) addresses: Vec<IpAddr>,
}

/// A durable DNS obligation, with a deferred full policy only when new owners were withheld.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct Reuse {
    /// Answers which may still live in a host resolver cache.
    pub(crate) withdrawals: Vec<Withdrawal>,
    /// Full validated snapshot to install after withdrawal.
    pub(crate) deferred: Option<Box<Config>>,
    /// Flushes negative answers from the withdrawal probe after publishing the new records.
    pub(crate) refresh_cache: bool,
}

impl Reuse {
    /// Carries forward the final cache update after the deferred snapshot is installed.
    pub(crate) fn promoted() -> Self {
        Self {
            refresh_cache: true,
            ..Self::default()
        }
    }

    /// Adds names whose previous address owner is leaving before the next policy is installed.
    pub(crate) fn retire(&mut self, old: &Config, next: &Config) -> io::Result<()> {
        let mut released = BTreeSet::new();
        released.extend(released_pair(old.addresses, Some(next.addresses)));
        for (id, old_peer) in &old.peers {
            released.extend(released_pair(
                old_peer.peer.addresses,
                next.peers
                    .get(id)
                    .filter(|peer| {
                        old.authority_epoch == next.authority_epoch
                            || peer.peer.key == old_peer.peer.key
                    })
                    .map(|peer| peer.peer.addresses),
            ));
        }
        if released.is_empty()
            && old.name == next.name
            && old.peer_names == next.peer_names
            && old.dns_suffix == next.dns_suffix
        {
            return Ok(());
        }
        let records = Records::from_config(old)?;
        let next_records = Records::from_config(next)?;
        let next_entries: BTreeSet<_> = next_records
            .host_entries()
            .into_iter()
            .flat_map(|(name, ipv4, ipv6)| {
                next_records.suffixes().iter().flat_map(move |suffix| {
                    let name = format!("{name}.{suffix}.");
                    std::iter::once((name.clone(), IpAddr::V4(ipv4)))
                        .chain(ipv6.map(|ip| (name, IpAddr::V6(ip))))
                })
            })
            .collect();
        for (name, ipv4, ipv6) in records.host_entries() {
            for suffix in records.suffixes() {
                let name = format!("{name}.{suffix}.");
                let addresses: Vec<IpAddr> = std::iter::once(ipv4.into())
                    .chain(ipv6.map(IpAddr::V6))
                    .filter(|address| {
                        released.contains(address)
                            || !next_entries.contains(&(name.clone(), *address))
                    })
                    .collect();
                if !addresses.is_empty() {
                    let answer = Withdrawal { name, addresses };
                    if !self.withdrawals.contains(&answer) {
                        self.withdrawals.push(answer);
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns the addresses unavailable to a new owner.
    pub(crate) fn addresses(&self) -> BTreeSet<IpAddr> {
        self.withdrawals
            .iter()
            .flat_map(|answer| answer.addresses.iter().copied())
            .collect()
    }

    /// Keeps the existing local address while any newly assigned family is quarantined.
    pub(crate) fn restrict_local(&self, old: &Config, next: &mut Config) {
        let held = self.addresses();
        if old.addresses != next.addresses
            && pair(next.addresses).iter().any(|ip| held.contains(ip))
        {
            next.addresses = old.addresses;
        }
    }

    /// Installs all safe changes and withholds only new owners of an unconfirmed address.
    pub(crate) fn restrict(&mut self, old: &Config, next: &mut Config) {
        let held = self.addresses();
        if held.is_empty() {
            self.deferred = None;
            return;
        }
        let mut projected = next.clone();
        self.restrict_local(old, &mut projected);
        projected.peers.retain(|id, peer| {
            let addresses = peer.peer.addresses;
            addresses.ipv4 != projected.addresses.ipv4
                && addresses.ipv6 != projected.addresses.ipv6
                && (old
                    .peers
                    .get(id)
                    .is_some_and(|previous| previous.peer.addresses == addresses)
                    || pair(addresses)
                        .iter()
                        .all(|address| !held.contains(address)))
        });
        projected
            .peer_names
            .retain(|id, _| projected.peers.contains_key(id));
        self.deferred = (projected != *next).then(|| Box::new(std::mem::replace(next, projected)));
    }
}

/// Yields both IPs so ownership and confirmation cover A and AAAA together.
fn pair(addresses: Addresses) -> [IpAddr; 2] {
    [addresses.ipv4.into(), addresses.ipv6.into()]
}

/// Keeps the old address in a family only when it changes or its owner leaves.
fn released_pair(old: Addresses, next: Option<Addresses>) -> impl Iterator<Item = IpAddr> {
    pair(old)
        .into_iter()
        .zip(next.map_or([None, None], |current| pair(current).map(Some)))
        .filter_map(|(address, current)| (Some(address) != current).then_some(address))
}

#[cfg(test)]
mod tests {
    //! Checks ownership and name history without touching the live resolver.
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::{dataplane::PeerPolicy, policy::model::NodeId};

    /// Builds a local resolver snapshot without opening sockets or writing host state.
    fn snapshot() -> Config {
        serde_json::from_value(serde_json::json!({
            "node": 1, "version": 2, "name": "old", "dns_suffix": "mesh.example",
            "addresses": {"ipv4": "10.254.0.2", "ipv6": "fd01::2"},
            "default_policy": "Deny", "peers": {}
        }))
        .expect("local DNS snapshot")
    }

    /// Carries a renamed record forward and holds its address until live withdrawal.
    #[test]
    fn previous_names_and_both_families_follow_the_address() {
        let old = snapshot();
        let mut renamed = old.clone();
        renamed.name = Some("renamed".into());
        let mut reuse = Reuse::default();
        reuse.retire(&old, &renamed).expect("retire old name");
        reuse.restrict(&old, &mut renamed);
        assert!(reuse.deferred.is_none());
        let mut next = renamed.clone();
        next.addresses.ipv4 = "10.254.0.3".parse().expect("IPv4 address");
        next.addresses.ipv6 = "fd01::3".parse().expect("IPv6 address");
        let owner = NodeId(9);
        let peer: PeerPolicy = serde_json::from_value(serde_json::json!({
            "peer": {"key": crate::policy::model::PublicKey([9; 32]), "addresses": old.addresses, "endpoint": null},
            "inbound": "All", "outbound": "All"
        }))
        .expect("replacement owner");
        next.peers.insert(owner, peer);
        reuse
            .retire(&renamed, &next)
            .expect("retire renamed record");
        reuse.restrict(&renamed, &mut next);
        assert!(!next.peers.contains_key(&owner));
        assert!(
            reuse
                .deferred
                .as_ref()
                .expect("deferred policy")
                .peers
                .contains_key(&owner)
        );
        for label in ["old", "renamed"] {
            assert!(reuse.withdrawals.iter().any(|record| {
                record.name == format!("{label}.mesh.example.")
                    && record.addresses.as_slice() == pair(old.addresses)
            }));
        }
    }
}
