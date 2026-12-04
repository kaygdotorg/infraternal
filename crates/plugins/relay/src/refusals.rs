//! Aggregate refusal totals across carriers and relay replacements. One process
//! worker retries undelivered summaries. Admission and shutdown only update its batch.

use std::{
    io,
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
    /// Start one worker independent of the relay runtime. The writer returns
    /// true only after it delivers the full summary.
    pub(crate) fn start(
        interval: Duration,
        write: impl Fn(Totals) -> bool + Send + 'static,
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

/// Write one batch at a time. Release the mailbox during I/O so new refusals
/// can accumulate while a write is in flight.
fn report(mailbox: &Mailbox, interval: Duration, write: impl Fn(Totals) -> bool) {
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
            let delivered = write(totals);
            let retry_at = Instant::now() + interval;
            next_write = Some(retry_at);
            batch = pending.lock().unwrap_or_else(PoisonError::into_inner);
            if !delivered && !batch.stopped {
                // Preserve refusals recorded during I/O. Retry even if no
                // other refusal arrives. Failed attempts obey the same cap.
                for (pending, count) in batch.counts.iter_mut().zip(totals) {
                    *pending = pending.saturating_add(count);
                }
                batch.due.get_or_insert(retry_at);
            }
        } else if batch.stopped {
            return;
        } else {
            batch = changed.wait(batch).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Use the inherited service stderr without taking Rust's stderr lock.
/// The embedded process needs that lock to print its own exit error. Return
/// false if the line could not be delivered and the batch needs another try.
pub(crate) fn write_summary(totals: Totals) -> bool {
    #[cfg(unix)]
    {
        try_write_summary(totals)
    }
    #[cfg(not(unix))]
    {
        let _ = totals;
        false
    }
}

/// Leave a congested stderr alone. In particular, Linux reports a pipe as
/// writable only when it has a free buffer, so a nearly full pipe can still
/// carry a short exit diagnostic without the summary taking its last bytes.
#[cfg(unix)]
fn try_write_summary([alpn, certificate, hello]: Totals) -> bool {
    use rustix::{
        event::{PollFd, PollFlags, Timespec, poll},
        io::Errno,
        net::{SendFlags, send},
    };

    let stderr = io::stderr();
    let mut fds = [PollFd::new(&stderr, PollFlags::OUT)];
    if poll(&mut fds, Some(&Timespec::default())) != Ok(1)
        || !fds[0].revents().contains(PollFlags::OUT)
    {
        return false;
    }
    let line = format!(
        "relay connection refusals alpn_mismatch={alpn} certificate_rejected={certificate} malformed_hello={hello}\n"
    );
    let line = line.as_bytes();

    // The journal owns a socket. Set non-blocking behavior on this send only.
    #[cfg(target_os = "linux")]
    let send_flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let send_flags = SendFlags::DONTWAIT;
    match send(&stderr, line, send_flags) {
        Ok(written) => return written == line.len(),
        Err(Errno::NOTSOCK) => {}
        Err(_) => return false,
    }

    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags, open};

        // Reopen the pipe or file with independent flags. A dup shares flags
        // with stderr and would change how the embedded CLI prints errors.
        let flags =
            OFlags::WRONLY | OFlags::NONBLOCK | OFlags::APPEND | OFlags::CLOEXEC | OFlags::NOCTTY;
        // One write keeps a short pipe line atomic. Defer any retry to the
        // reporter so the same rate limit applies to pipes and sockets.
        open("/proc/self/fd/2", flags, Mode::empty())
            .and_then(|fd| rustix::io::write(fd, line))
            .is_ok_and(|written| written == line.len())
    }
    // There is no equivalent to reopening a Linux proc fd on macOS. The
    // process worker is detached and this write takes no Rust stderr lock.
    #[cfg(not(target_os = "linux"))]
    rustix::io::write(stderr, line).is_ok_and(|written| written == line.len())
}
