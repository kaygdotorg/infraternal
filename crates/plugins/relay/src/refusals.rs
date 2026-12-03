//! Aggregate refusal totals across carriers and relay replacements. One process
//! worker owns stderr. Admission and role shutdown only update its batch.

use std::{
    io::{self, Write},
    sync::{Arc, Condvar, LazyLock, Mutex, PoisonError},
    time::{Duration, Instant},
};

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

/// One minute between reports, even when the relay is replaced.
const INTERVAL: Duration = Duration::from_secs(60);

/// The process keeps the same writer when a relay closes or changes runtime.
pub(crate) static PROCESS_REPORTER: LazyLock<Option<Arc<Refusals>>> =
    LazyLock::new(|| Refusals::start(INTERVAL, write_summary).ok().map(Arc::new));

/// The batch waiting for the worker.
#[derive(Default)]
struct Batch {
    /// One value per reason, with no per-connection data.
    counts: Totals,
    /// The normal deadline, brought forward by a relay close.
    due: Option<Instant>,
    /// The last owner has gone away.
    stopped: bool,
}

/// Shared state between the owners and their one stderr worker.
type Mailbox = (Mutex<Batch>, Condvar);

/// The two listeners and any replacement relay share one writer and batch.
pub(crate) struct Refusals {
    /// The worker holds the mailbox, so a role can stop while stderr blocks.
    mailbox: Arc<Mailbox>,
    /// The normal batching interval, also the minimum gap between writes.
    interval: Duration,
}

impl Refusals {
    /// Start one worker independent of the relay runtime.
    pub(crate) fn start(
        interval: Duration,
        write: impl Fn(Totals) + Send + 'static,
    ) -> io::Result<Self> {
        let mailbox: Arc<Mailbox> = Arc::default();
        let worker = Arc::clone(&mailbox);
        std::thread::Builder::new()
            .name("relay-refusals".into())
            .spawn(move || report(&worker, interval, write))?;
        Ok(Self { mailbox, interval })
    }

    /// Count a refusal without awaiting or writing.
    pub(crate) fn record(&self, reason: Reason) {
        let (batch, changed) = &*self.mailbox;
        let mut batch = batch.lock().unwrap_or_else(PoisonError::into_inner);
        let count = &mut batch.counts[reason as usize];
        *count = count.saturating_add(1);
        if batch.due.is_none() {
            batch.due = Some(Instant::now() + self.interval);
            changed.notify_one();
        }
    }

    /// Hand pending counts to the writer immediately. The worker preserves the
    /// rate cap and serializes the write with any report already in progress.
    pub(crate) fn flush(&self) {
        let (batch, changed) = &*self.mailbox;
        let mut batch = batch.lock().unwrap_or_else(PoisonError::into_inner);
        if batch.due.is_some() {
            batch.due = Some(Instant::now());
            changed.notify_one();
        }
    }
}

impl Drop for Refusals {
    fn drop(&mut self) {
        let (batch, changed) = &*self.mailbox;
        batch.lock().unwrap_or_else(PoisonError::into_inner).stopped = true;
        changed.notify_one();
    }
}

/// Write one batch at a time. Never hold the mailbox lock during I/O.
fn report(mailbox: &Mailbox, interval: Duration, write: impl Fn(Totals)) {
    let (pending, changed) = mailbox;
    let mut next_write: Option<Instant> = None;
    let mut batch = pending.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        if let Some(due) = batch.due {
            let due = next_write.map_or(due, |next| next.max(due));
            let now = Instant::now();
            if due > now {
                batch = changed
                    .wait_timeout(batch, due - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
                continue;
            }
            let totals = std::mem::take(&mut batch.counts);
            batch.due = None;
            drop(batch);
            write(totals);
            next_write = Some(Instant::now() + interval);
            batch = pending.lock().unwrap_or_else(PoisonError::into_inner);
        } else if batch.stopped {
            return;
        } else {
            batch = changed.wait(batch).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// The embedded process already sends stderr to the service journal.
pub(crate) fn write_summary([alpn, certificate, hello]: Totals) {
    let _ = writeln!(
        io::stderr().lock(),
        "relay connection refusals alpn_mismatch={alpn} certificate_rejected={certificate} malformed_hello={hello}"
    );
}
