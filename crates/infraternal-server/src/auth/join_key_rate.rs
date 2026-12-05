//! Admission budgets for unattended machine joins, separate from passkey and sign-in traffic.

use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use crate::runtime::{SourceBucket, TemporalRefusal, admit_temporal_request};

use super::devices::join_key_source_caps;
/// A full bucket holds ten requests. Each request adds six seconds of debt.
const KEY_REFILL: Duration = Duration::from_secs(6);
/// The maximum debt after a successful request.
const KEY_BURST: Duration = Duration::from_secs(60);
/// Live key buckets are bounded, and an unknown bearer cannot create one.
const KEY_BUCKETS: usize = 4096;

/// Runtime-local budgets. Drop idle buckets on demand, with no background timer.
#[derive(Default)]
pub(super) struct JoinKeyRate {
    /// A separate bucket set per prefix length, including unauthenticated calls.
    networks: HashMap<u8, HashMap<IpAddr, SourceBucket>>,
    /// The end of each stored key's rate debt. Keys are public digests from the indexed lookup.
    until: HashMap<String, Instant>,
}

impl JoinKeyRate {
    /// Charge an HTTP join call before parsing the bearer or body.
    pub(super) fn source(&mut self, address: IpAddr, now: i64) -> Result<(), TemporalRefusal> {
        for ((network, prefix), calls) in join_key_source_caps(address) {
            admit_temporal_request(
                self.networks.entry(prefix).or_default(),
                network,
                now,
                calls,
            )?;
        }
        Ok(())
    }

    /// Charge a known live key before asking the keeper to commit a new use.
    /// The required delay lets a client wait only until one token can be issued.
    pub(super) fn key(&mut self, key: &str, now: Instant) -> Result<(), Duration> {
        if let Some(until) = self.until.get_mut(key) {
            let next = (*until).max(now) + KEY_REFILL;
            let ceiling = now + KEY_BURST;
            if next > ceiling {
                return Err(next - ceiling);
            }
            *until = next;
            return Ok(());
        }
        if self.until.len() == KEY_BUCKETS {
            self.until.retain(|_, until| *until > now);
        }
        if self.until.len() == KEY_BUCKETS {
            return Err(KEY_REFILL);
        }
        self.until.insert(key.to_owned(), now + KEY_REFILL);
        Ok(())
    }
}

/// The source limits share canonical IP handling, while key limits refill continuously.
#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "the fixture source addresses are fixed")]
mod tests {
    use super::*;

    /// Ten claims use the burst, and time then gives one claim per six seconds.
    #[test]
    fn key_burst_refills_one_claim_at_a_time() {
        let mut rate = JoinKeyRate::default();
        let now = Instant::now();
        for _ in 0..10 {
            assert!(rate.key("one", now).is_ok());
        }
        assert_eq!(rate.key("one", now), Err(Duration::from_secs(6)));
        assert!(rate.key("two", now).is_ok());
        assert!(rate.key("one", now + KEY_REFILL).is_ok());
        assert_eq!(rate.key("one", now + KEY_REFILL), Err(KEY_REFILL));
    }

    /// IPv4-mapped sources and hosts inside a /64 draw from the same narrow limits.
    #[test]
    fn canonical_sources_cannot_bypass_the_limit() {
        let mut rate = JoinKeyRate::default();
        let single = "127.0.0.1".parse().unwrap();
        let mapped = "::ffff:127.0.0.1".parse().unwrap();
        for _ in 0..20 {
            assert!(rate.source(single, 10).is_ok());
        }
        assert!(rate.source(mapped, 10).is_err());
        for _ in 0..128 {
            assert!(rate.source(mapped, 10).is_err());
        }
        assert!(rate.source("127.0.0.2".parse().unwrap(), 10).is_ok());
        assert!(rate.source(mapped, 70).is_ok());
        for host in 1..=20 {
            let address =
                IpAddr::V6((0x2001_0db8_0000_0001_0000_0000_0000_0000_u128 | host).into());
            assert!(rate.source(address, 10).is_ok());
        }
        let address = IpAddr::V6(0x2001_0db8_0000_0001_0000_0000_0000_ffff_u128.into());
        assert!(rate.source(address, 10).is_err());
    }
}
