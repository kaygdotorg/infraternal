//! Aggregate refusal counts from both carriers and write them through service stderr.
//! Admission only touches a counter and a wake signal. A blocked journal imposes
//! backpressure on the reporter alone.

use std::{
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Notify, task::JoinHandle};

/// The fixed reasons allowed in the report. These indices carry no peer identity.
#[derive(Clone, Copy)]
pub(crate) enum Reason {
    /// TLS did not agree on the relay ALPN.
    Alpn = 0,
    /// The presented certificate failed validation.
    Certificate = 1,
    /// The complete hello did not match the relay protocol.
    Hello = 2,
}

/// Refusal counts in the fixed log order.
pub(crate) type Totals = [u64; 3];

/// The two listeners share one count buffer and one wake signal.
#[derive(Default)]
pub(crate) struct Refusals {
    /// One counter per reason, drained by the reporter only.
    counts: [AtomicU64; 3],
    /// Park the reporter when no counts are pending.
    changed: Notify,
}

impl Refusals {
    /// Count a refusal without awaiting, allocating a queue entry or writing.
    pub(crate) fn record(&self, reason: Reason) {
        if self.counts[reason as usize].fetch_add(1, Ordering::Relaxed) == 0 {
            self.changed.notify_one();
        }
    }

    /// Run a single reporter for this relay. The first refusal starts a
    /// one-minute batch. Keep one write in flight even if stderr stalls.
    pub(crate) fn start(
        self: Arc<Self>,
        write: impl Fn(Totals) + Send + Sync + 'static,
    ) -> JoinHandle<()> {
        let write = Arc::new(write);
        tokio::spawn(async move {
            loop {
                self.changed.notified().await;
                if self
                    .counts
                    .iter()
                    .all(|count| count.load(Ordering::Relaxed) == 0)
                {
                    continue;
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
                let totals = self
                    .counts
                    .each_ref()
                    .map(|count| count.swap(0, Ordering::Relaxed));
                let write = Arc::clone(&write);
                let _ = tokio::task::spawn_blocking(move || write(totals)).await;
            }
        })
    }
}

/// The embedded process already sends stderr to the service journal.
pub(crate) fn write_summary([alpn, certificate, hello]: Totals) {
    let _ = writeln!(
        io::stderr().lock(),
        "relay connection refusals alpn_mismatch={alpn} certificate_rejected={certificate} malformed_hello={hello}"
    );
}
