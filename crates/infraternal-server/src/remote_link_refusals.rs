//! Says which machine a refused agent link came from, without flooding the log (#719).
//!
//! A host whose certificate expired or was revoked keeps dialling. The server used to print
//! one fixed line for each attempt, with no address, certificate or host, so nobody could
//! tell which machine it was. Each refusal now names the client address (the forwarded one
//! behind the trusted proxy), the presented certificate's serial and fingerprint, the host
//! record that certificate belongs to and the reason.
//!
//! The peer is not authenticated here. At most one line is written for each source and
//! certificate in a minute, with the number held back since the previous one. A source is
//! an IPv4 address or an IPv6 /64, as for the other unauthenticated budgets, and has room
//! for a few certificates of its own: more share one entry, so a source that changes its
//! address or certificate cannot hide the others. The table is bounded, and peers beyond
//! it share one entry. The ledger is read only for a line that is written.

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
/// The most certificates one source is told apart by in a window.
const PER_SOURCE: usize = 4;
/// A bound on the one ledger read a line may cost.
const LOOKUP: Duration = Duration::from_secs(2);

/// Which certificate an entry is about.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Seen {
    /// The peer presented none.
    None,
    /// The leaf with this SHA-256.
    Leaf([u8; 32]),
    /// Every further certificate of a source that has used its own entries.
    More,
}

/// One entry: the source it dials from and the certificate it presents.
type Peer = (IpAddr, Seen);
/// The entry shared by peers that do not fit the table.
const OTHERS: Peer = (IpAddr::V4(Ipv4Addr::UNSPECIFIED), Seen::More);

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
    /// Every line written, so a test can read what the admission logged.
    #[cfg(test)]
    pub(crate) Mutex<Vec<String>>,
);

impl LinkRefusals {
    /// Whether a line may be written now for a peer at `address` presenting the leaf with
    /// `fingerprint`: the entry it counts under and how many were held back since that
    /// entry's previous line, or `None` to hold this one back too.
    fn admit(
        &self,
        address: IpAddr,
        fingerprint: Option<[u8; 32]>,
        now: Instant,
    ) -> Option<(Peer, u64)> {
        let source = crate::runtime::device_source(address);
        let mut peers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let live = |written: &Instant| now.duration_since(*written) < WINDOW;
        let mut key = (source, fingerprint.map_or(Seen::None, Seen::Leaf));
        if !peers.contains_key(&key)
            && peers
                .iter()
                .filter(|((from, _), (written, _))| *from == source && live(written))
                .count()
                >= PER_SOURCE
        {
            key = (source, Seen::More);
        }
        if !peers.contains_key(&key) && peers.len() >= PEERS {
            peers.retain(|_, (written, _)| live(written));
            if peers.len() >= PEERS {
                key = OTHERS;
            }
        }
        match peers.get_mut(&key) {
            Some((written, held)) if live(written) => {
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

    /// Put `line` in the server's log.
    #[cfg_attr(
        not(test),
        allow(
            clippy::unused_self,
            clippy::needless_pass_by_value,
            reason = "a test build keeps the line"
        )
    )]
    pub(crate) fn write(&self, line: String) {
        eprintln!("{line}");
        #[cfg(test)]
        self.1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(line);
    }

    /// The line to write for one refusal, or `None` while the peer's window is open.
    /// `error` is the kind the admission failed with: a ledger that could not be read is
    /// not `PermissionDenied`. `wall` is the current Unix time, for judging the record's
    /// validity.
    pub(crate) async fn describe(
        &self,
        store: &EnrollmentStore,
        address: IpAddr,
        certificate: Option<&PresentedCertificate>,
        refused: Refused,
        error: std::io::ErrorKind,
        wall: i64,
    ) -> Option<String> {
        let fingerprint = certificate.map(|certificate| certificate.fingerprint);
        let (key, held) = self.admit(address, fingerprint, Instant::now())?;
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
            Refused::Ledger if error != std::io::ErrorKind::PermissionDenied => {
                "the ledger lookup failed".to_owned()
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
        // A shared entry's count covers other certificates or peers than this one.
        let from = if key.1 == Seen::More {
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
            "Infraternal agent HTTPS link refused during {phase} ({error:?}): {reason}; {from}; {presented}; {host}{held}"
        ))
    }
}

/// The line's contents and its limit over a real enrollment ledger.
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind::PermissionDenied as DENIED;

    /// One line a minute for each peer, with the held count; the table stays bounded.
    #[tokio::test(start_paused = true)]
    async fn a_peer_gets_one_line_a_minute_with_the_held_count() {
        let refusals = LinkRefusals::default();
        let address: IpAddr = "192.0.2.7".parse().unwrap();
        let admit = |certificate| refusals.admit(address, Some([certificate; 32]), Instant::now());
        let first: Peer = (address, Seen::Leaf([1; 32]));
        assert_eq!(admit(1), Some((first, 0)));
        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(20)).await;
            assert_eq!(admit(1), None);
        }
        assert_eq!(admit(2), Some(((address, Seen::Leaf([2; 32])), 0)));
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(admit(1), Some((first, 2)));
        for index in 0..u32::try_from(PEERS * 2).unwrap() {
            let _ = refusals.admit(IpAddr::V4(index.into()), None, Instant::now());
        }
        assert!(refusals.0.lock().unwrap().len() <= PEERS + 1);
    }

    /// #719: one IPv6 /64, or one address changing certificates, gets a few lines a window
    /// and never the room another peer needs.
    #[tokio::test(start_paused = true)]
    async fn one_source_cannot_hide_other_peers() {
        for rotating_certificates in [false, true] {
            let refusals = LinkRefusals::default();
            let mut lines = 0;
            for index in 0..u16::try_from(PEERS * 2).unwrap() {
                let (address, certificate) = if rotating_certificates {
                    let mut certificate = [0; 32];
                    certificate[..2].copy_from_slice(&index.to_be_bytes());
                    ("198.51.100.9".to_owned(), Some(certificate))
                } else {
                    (format!("2001:db8:0:1::{:x}", index + 1), None)
                };
                let admitted =
                    refusals.admit(address.parse().unwrap(), certificate, Instant::now());
                lines += usize::from(admitted.is_some());
            }
            assert!(lines <= PER_SOURCE + 1, "{lines} lines from one source");
            let other: IpAddr = "203.0.113.7".parse().unwrap();
            assert_eq!(
                refusals.admit(other, Some([1; 32]), Instant::now()),
                Some(((other, Seen::Leaf([1; 32])), 0))
            );
        }
    }

    /// #719: a ledger that could not be read is not reported as a refusal of the host.
    #[tokio::test]
    async fn a_failed_ledger_lookup_is_named_as_such() {
        let (store, _pool, _host) = crate::enrollment::authority::tests::enrolled().await;
        let known = PresentedCertificate {
            fingerprint: [1; 32],
            serial: "0A".to_owned(),
        };
        let line = LinkRefusals::default()
            .describe(
                &store,
                "198.51.100.4".parse().unwrap(),
                Some(&known),
                Refused::Ledger,
                std::io::ErrorKind::Other,
                150,
            )
            .await
            .unwrap();
        assert!(
            line.contains("(Other): the ledger lookup failed;"),
            "{line}"
        );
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
            .describe(
                &store,
                address,
                Some(&known),
                Refused::Ledger,
                DENIED,
                700_000,
            )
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
                .describe(
                    &store,
                    address,
                    Some(&known),
                    Refused::Ledger,
                    DENIED,
                    700_000
                )
                .await
                .is_none()
        );
        sqlx::query("UPDATE remote_hosts SET revoked_at=200")
            .execute(&pool)
            .await
            .unwrap();
        let removed = LinkRefusals::default()
            .describe(&store, address, Some(&known), Refused::Ledger, DENIED, 150)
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
                DENIED,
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
