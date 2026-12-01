//! Says which machine a refused agent link came from, without flooding the log (#719).
//!
//! A host whose certificate expired or was revoked keeps dialling. The server used to print
//! one fixed line for each attempt, with no address, certificate or host, so nobody could
//! tell which machine it was. Each refusal now names the client address (the forwarded one
//! behind the trusted proxy), the presented certificate's serial and fingerprint, the host
//! record that certificate belongs to and the reason.
//!
//! The peer is not authenticated here. At most one line is written for each address and
//! certificate in a minute, with the number held back since the previous one; the table of
//! peers is bounded, and peers beyond it share one entry. The ledger is read only for a
//! line that is written.

use crate::enrollment::EnrollmentStore;
use infraternal_agent::remote_tls::{PresentedCertificate, RefusalReason};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::Mutex,
    time::Duration,
};
use tokio::time::Instant;

/// The shortest time between two lines for one peer.
const WINDOW: Duration = Duration::from_secs(60);
/// The most peers remembered at once.
const PEERS: usize = 256;
/// A bound on the one ledger read a line may cost.
const LOOKUP: Duration = Duration::from_secs(2);

/// One peer: where it dials from and the certificate it presents.
type Peer = (IpAddr, Option<[u8; 32]>);
/// The entry shared by peers that do not fit the table.
const OTHERS: Peer = (IpAddr::V4(Ipv4Addr::UNSPECIFIED), None);

/// Where the refusal was decided.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Refused {
    /// The TLS handshake rejected the peer.
    Handshake(RefusalReason),
    /// The handshake passed and the enrollment ledger rejected the certificate.
    Ledger,
}

/// The rate limit over refused peers.
#[derive(Default)]
pub(crate) struct LinkRefusals(
    /// When each peer's last line was written, and how many were held back since.
    Mutex<HashMap<Peer, (Instant, u64)>>,
);

impl LinkRefusals {
    /// Whether a line may be written for `peer` now: how many were held back since its
    /// previous line, or `None` to hold this one back too.
    fn admit(&self, peer: Peer, now: Instant) -> Option<(Peer, u64)> {
        let mut peers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut key = peer;
        if !peers.contains_key(&key) && peers.len() >= PEERS {
            peers.retain(|_, (written, _)| now.duration_since(*written) < WINDOW);
            if peers.len() >= PEERS {
                key = OTHERS;
            }
        }
        match peers.get_mut(&key) {
            Some((written, held)) if now.duration_since(*written) < WINDOW => {
                *held = held.saturating_add(1);
                None
            }
            entry => {
                let held = entry.map_or(0, |(_, held)| *held);
                peers.insert(key, (now, 0));
                Some((key, held))
            }
        }
    }

    /// The line to write for one refusal, or `None` while the peer's window is open.
    /// `wall` is the current Unix time, for judging the record's validity.
    pub(crate) async fn describe(
        &self,
        store: &EnrollmentStore,
        address: IpAddr,
        certificate: Option<&PresentedCertificate>,
        refused: Refused,
        wall: i64,
    ) -> Option<String> {
        let peer = (
            address,
            certificate.map(|certificate| certificate.fingerprint),
        );
        let (key, held) = self.admit(peer, Instant::now())?;
        let record = match certificate {
            Some(certificate) => {
                tokio::time::timeout(LOOKUP, store.certificate_record(&certificate.fingerprint))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .ok_or(())
            }
            None => Ok(None),
        };
        let reason = match refused {
            Refused::Handshake(RefusalReason::NoCertificate) => "no client certificate".to_owned(),
            Refused::Handshake(RefusalReason::Expired) => "expired certificate".to_owned(),
            Refused::Handshake(RefusalReason::NotYetValid) => {
                "certificate not yet valid".to_owned()
            }
            Refused::Handshake(RefusalReason::UnknownAuthority) => {
                "unknown certificate authority".to_owned()
            }
            Refused::Handshake(RefusalReason::Rejected(text)) => {
                format!("certificate rejected: {text}")
            }
            Refused::Handshake(RefusalReason::Incomplete) => {
                "handshake did not complete".to_owned()
            }
            Refused::Ledger => match &record {
                Ok(Some(record)) if record.host_revoked || record.revoked => "revoked".to_owned(),
                Ok(Some(record)) if record.not_after <= wall => "expired certificate".to_owned(),
                Ok(Some(_)) => "not admitted for this connection".to_owned(),
                Ok(None) => "certificate not on record".to_owned(),
                Err(()) => "the ledger could not be read".to_owned(),
            },
        };
        let phase = match refused {
            Refused::Handshake(_) => "mutual TLS",
            Refused::Ledger => "enrolled certificate lookup",
        };
        let from = if key == OTHERS && peer != OTHERS {
            format!("peer {address} (one of many)")
        } else {
            format!("peer {address}")
        };
        let presented = certificate.map_or_else(
            || "no certificate".to_owned(),
            |certificate| {
                let mut fingerprint = String::with_capacity(64);
                for byte in certificate.fingerprint {
                    use std::fmt::Write;
                    let _ = write!(fingerprint, "{byte:02x}");
                }
                format!(
                    "certificate serial {} sha256 {fingerprint}",
                    certificate.serial
                )
            },
        );
        let host = match &record {
            Ok(Some(record)) => format!(
                "host record {} ({}){}",
                record.name,
                record.host.simple(),
                if record.host_revoked { ", removed" } else { "" }
            ),
            _ => "no host record".to_owned(),
        };
        let held = if held == 0 {
            String::new()
        } else {
            format!("; {held} more refusals since the previous line")
        };
        Some(format!(
            "Infraternal agent HTTPS link refused during {phase} (PermissionDenied): {reason}; {from}; {presented}; {host}{held}"
        ))
    }
}

/// The line's contents and its limit over a real enrollment ledger.
#[cfg(test)]
mod tests {
    use super::*;

    /// One line a minute for each peer, with the held count; the table stays bounded.
    #[tokio::test(start_paused = true)]
    async fn a_peer_gets_one_line_a_minute_with_the_held_count() {
        let refusals = LinkRefusals::default();
        let peer: Peer = ("192.0.2.7".parse().unwrap(), Some([1; 32]));
        assert_eq!(refusals.admit(peer, Instant::now()), Some((peer, 0)));
        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(20)).await;
            assert_eq!(refusals.admit(peer, Instant::now()), None);
        }
        let other: Peer = (peer.0, Some([2; 32]));
        assert_eq!(refusals.admit(other, Instant::now()), Some((other, 0)));
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(refusals.admit(peer, Instant::now()), Some((peer, 2)));
        for index in 0..u32::try_from(PEERS * 2).unwrap() {
            let _ = refusals.admit((IpAddr::V4(index.into()), None), Instant::now());
        }
        assert!(refusals.0.lock().unwrap().len() <= PEERS + 1);
    }

    /// The line names the address, the certificate, the host record and the reason.
    #[tokio::test]
    async fn the_line_names_the_peer_certificate_host_and_reason() {
        let (store, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        sqlx::query("UPDATE remote_hosts SET hostname='web-01'")
            .execute(&pool)
            .await
            .unwrap();
        let known = PresentedCertificate {
            fingerprint: [1; 32],
            serial: "0A".to_owned(),
        };
        let stranger = PresentedCertificate {
            fingerprint: [8; 32],
            serial: "0B".to_owned(),
        };
        let refusals = LinkRefusals::default();
        let address: IpAddr = "198.51.100.4".parse().unwrap();
        let line = refusals
            .describe(&store, address, Some(&known), Refused::Ledger, 700_000)
            .await
            .unwrap();
        assert_eq!(
            line,
            format!(
                "Infraternal agent HTTPS link refused during enrolled certificate lookup (PermissionDenied): expired certificate; peer 198.51.100.4; certificate serial 0A sha256 {}; host record web-01 ({})",
                "01".repeat(32),
                host.simple()
            )
        );
        assert!(
            refusals
                .describe(&store, address, Some(&known), Refused::Ledger, 700_000)
                .await
                .is_none()
        );
        sqlx::query("UPDATE remote_hosts SET revoked_at=200")
            .execute(&pool)
            .await
            .unwrap();
        let removed = LinkRefusals::default()
            .describe(&store, address, Some(&known), Refused::Ledger, 150)
            .await
            .unwrap();
        assert!(
            removed.contains(": revoked;") && removed.ends_with(", removed"),
            "{removed}"
        );
        let unknown = refusals
            .describe(
                &store,
                address,
                Some(&stranger),
                Refused::Handshake(RefusalReason::UnknownAuthority),
                150,
            )
            .await
            .unwrap();
        assert!(
            unknown.contains("unknown certificate authority") && unknown.contains("no host record"),
            "{unknown}"
        );
    }
}
