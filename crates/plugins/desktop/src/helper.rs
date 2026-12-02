//! Independent control and capture workers prevent snapshot/encode latency from delaying input [D200,D203,D208].
//!
//! [`session`] serves one connected client of the desktop helper. It speaks the
//! framed protocol from [`crate::protocol`] on the client socket and relays
//! control commands (list, start, resize, input, status, stop) to the native
//! companion. While a stream is running, a separate capture thread (a `Worker`)
//! produces encoded video frames, so slow capture or encoding never delays
//! input handling.
//!
//! The two sides communicate through small bounded slots: one pending resize,
//! coalesced "need a keyframe" and "congested" flags, and the encoded frames
//! waiting for the socket (`Frames`, an age-bounded `Backlog`). A short
//! stall of the session thread (an input call to the companion, the 100 ms
//! position check) leaves a few delta frames waiting instead of forcing a
//! keyframe. Only a stall beyond the backlog's bound drops frames, and then the
//! next delivered frame is forced to be a keyframe, because a delta frame that
//! refers to a dropped one would corrupt decoding. A condition variable (`Wake`)
//! lets the session thread sleep until there is input, a frame or a deadline,
//! instead of polling.
#[cfg(any(target_os = "macos", test))]
use crate::capture::{Capture, CapturedFrame};
#[cfg(any(target_os = "macos", test))]
use crate::macos::MacCapture;
use crate::{
    backlog::{Admission, Backlog},
    capture::Rect,
    native::Native,
    protocol::{self, Kind, Size, Start},
};
#[cfg(any(target_os = "macos", test))]
use std::hash::Hasher;
/// The companion's reply to a status request: the time of the latest picture.
#[cfg(any(target_os = "macos", test))]
#[derive(serde::Deserialize)]
struct Clock {
    /// Capture time in the platform's clock ticks; passed along to the encoder.
    capture_ticks: u64,
    // Older clock replies omit this diagnostic field; capture still uses ticks.
    #[serde(default)]
    capture_ns: u64,
}
use std::{
    io::{self, Read},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// Reads from the client socket with a deadline that starts at the first byte of
/// a message: an idle client may stay silent forever, but a half-sent message
/// must be finished within 3 seconds. Reset `deadline` to `None` before each
/// message.
struct DeadlineReader {
    stream: UnixStream,
    deadline: Option<Instant>,
}
impl Read for DeadlineReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let timeout = self
            .deadline
            .map(|d| d.saturating_duration_since(Instant::now()));
        if timeout == Some(Duration::ZERO) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Desktop control deadline elapsed.",
            ));
        }
        self.stream.set_read_timeout(timeout)?;
        let count = self.stream.read(buffer)?;
        if count > 0 && self.deadline.is_none() {
            self.deadline = Some(Instant::now() + Duration::from_secs(3));
        }
        Ok(count)
    }
}
/// Extracts the real `capture_rect` from a companion geometry reply, which may
/// differ from what was requested. Rejects a rectangle that is not valid.
fn actual(payload: &[u8]) -> io::Result<Rect> {
    #[derive(serde::Deserialize)]
    struct Geometry {
        capture_rect: Rect,
    }
    let geometry: Geometry = serde_json::from_slice(payload)?;
    if !geometry.capture_rect.valid() {
        return Err(io::Error::other("Invalid desktop geometry."));
    }
    Ok(geometry.capture_rect)
}

/// The running stream: a capture thread plus the handles the session thread
/// uses to steer it. Dropping it stops and joins the thread.
struct Worker {
    /// Current output size, as last requested.
    size: Size,
    /// Current captured area, as last reported by the companion.
    rect: Rect,
    /// Latest resize not yet picked up by the capture thread; a newer one
    /// replaces an older one.
    pending: Arc<Mutex<Option<(Size, Rect)>>>,
    stop: Arc<AtomicBool>,
    /// The viewer needs a keyframe.
    force_keyframe: Arc<AtomicBool>,
    /// The viewer's connection is backed up, so the encoder should back off.
    congested: Arc<Congestion>,
    /// True when capturing a whole display. A window is followed by checking its
    /// position regularly; a display needs no such check.
    screen: bool,
    /// Encoded frames waiting for the socket, bounded by age (see [`Frames`]).
    frames: Arc<Frames>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Worker {
    /// Starts the capture thread for `start`, showing `rect` (as reported by the
    /// companion). Normally the companion captures and encodes itself; setting
    /// the `INFRATERNAL_DESKTOP_OWNED` environment variable (macOS only, for
    /// diagnostics) captures in this process and sends pixels to the encoder.
    /// `wake` is notified whenever a frame or error is ready.
    fn start(start: &Start, rect: Rect, native_path: PathBuf, wake: Arc<Wake>) -> io::Result<Self> {
        // Capture belongs to the stable companion that owns its permissions.
        // Retain owned pixels only for explicit diagnostics; normal capture
        // never takes the full-image copy/hash/pipe or polling path.
        let surface = std::env::var_os("INFRATERNAL_DESKTOP_OWNED").is_none();
        #[cfg(any(target_os = "macos", test))]
        let capture = if surface {
            None
        } else {
            Some(MacCapture::start(&start.target, start.size, rect)?)
        };
        #[cfg(not(any(target_os = "macos", test)))]
        let capture = {
            if !surface {
                return Err(io::Error::other(
                    "Owned-pixel desktop capture is available only on macOS.",
                ));
            }
            None::<()>
        };
        let pending = Arc::new(Mutex::new(None));
        let update = Arc::clone(&pending);
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::clone(&stop);
        let force_keyframe = Arc::new(AtomicBool::new(false));
        let force = Arc::clone(&force_keyframe);
        let congested = Arc::new(Congestion::default());
        let pressure = Arc::clone(&congested);
        let frames = Arc::new(Frames::default());
        let sender = Arc::clone(&frames);
        let size = start.size;
        let screen = matches!(start.target, protocol::Target::Screen { .. });
        let start = start.clone();
        let thread = thread::spawn(move || {
            #[cfg(any(target_os = "macos", test))]
            let result = if let Some(capture) = capture {
                produce(
                    capture,
                    size,
                    &native_path,
                    Production {
                        pending: &update,
                        stop: &cancelled,
                        force_keyframe: &force,
                        congested: &pressure,
                        frames: &sender,
                        wake: &wake,
                    },
                )
            } else {
                produce_surface(
                    start,
                    rect,
                    &native_path,
                    Production {
                        pending: &update,
                        stop: &cancelled,
                        force_keyframe: &force,
                        congested: &pressure,
                        frames: &sender,
                        wake: &wake,
                    },
                )
            };
            #[cfg(not(any(target_os = "macos", test)))]
            let result = {
                let _ = capture;
                produce_surface(
                    start,
                    rect,
                    &native_path,
                    Production {
                        pending: &update,
                        stop: &cancelled,
                        force_keyframe: &force,
                        congested: &pressure,
                        frames: &sender,
                        wake: &wake,
                    },
                )
            };
            sender.finish(result);
            wake.notify();
        });
        let worker = Self {
            size,
            rect,
            pending,
            stop,
            force_keyframe,
            congested,
            screen,
            frames,
            thread: Some(thread),
        };
        worker.frames.wait_for(ProducerPhase::Running(1))?;
        Ok(worker)
    }
    /// Records a new size and area and leaves them for the capture thread to apply.
    fn update(&mut self, size: Size, rect: Rect) {
        self.size = size;
        self.rect = rect;
        if let Ok(mut pending) = self.pending.lock() {
            *pending = Some((size, rect));
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.frames.retire();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// Both capture paths share coalesced control flags and one bounded frame slot.
// These borrows stay inside the owning worker thread; retirement joins it.
/// What a pending congestion signal knows about the viewer's link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkReport {
    /// The connection is backed up; no rate was measured.
    Unmeasured,
    /// The server measured the connection carrying this many kilobits per second (at least 1).
    Kbit(u32),
}

/// A pending "the viewer's connection is backed up" signal, from the session thread to the
/// capture thread.
///
/// Signals are coalesced: any number of [`Congestion::raise`] calls before the next
/// [`Congestion::take`] become one, and the lowest measured link rate among them wins (it is
/// the most recent view of a link that is getting worse).
#[derive(Default)]
struct Congestion(Mutex<Option<LinkReport>>);

impl Congestion {
    /// Marks the connection as backed up. `kbit_s` is the measured link rate, if the server
    /// had one.
    fn raise(&self, kbit_s: Option<u32>) {
        let new = kbit_s.map_or(LinkReport::Unmeasured, LinkReport::Kbit);
        if let Ok(mut pending) = self.0.lock() {
            *pending = Some(match (*pending, new) {
                (Some(LinkReport::Kbit(old)), LinkReport::Kbit(new)) => {
                    LinkReport::Kbit(old.min(new))
                }
                (Some(old @ LinkReport::Kbit(_)), LinkReport::Unmeasured) => old,
                (_, new) => new,
            });
        }
    }
    /// Takes the pending signal, if there is one.
    fn take(&self) -> Option<LinkReport> {
        self.0.lock().ok().and_then(|mut pending| pending.take())
    }
    /// The `Congested` command body for a taken signal.
    fn body(report: LinkReport) -> Vec<u8> {
        match report {
            LinkReport::Unmeasured => b"{}".to_vec(),
            LinkReport::Kbit(kbit_s) => format!(r#"{{"kbit_s":{kbit_s}}}"#).into_bytes(),
        }
    }
}

/// The capture thread's view of the signals shared with the session thread: see
/// the same-named fields of `Worker`. `frames` holds the encoded frames waiting
/// for the socket, and `wake` is notified after each frame.
#[derive(Clone, Copy)]
struct Production<'a> {
    pending: &'a Mutex<Option<(Size, Rect)>>,
    stop: &'a Arc<AtomicBool>,
    /// The producer parks without closing its capture while the viewer is away.
    force_keyframe: &'a AtomicBool,
    congested: &'a Congestion,
    frames: &'a Frames,
    wake: &'a Wake,
}

/// The encoded frames the capture thread hands to the session thread, and how
/// the capture thread ended.
///
/// The capture thread pushes; the session thread takes them in order and
/// writes them to the client socket. Frames wait in an age-bounded
/// [`Backlog`], so a session thread busy for a moment with a companion call
/// costs no keyframe. When the capture thread ends it records its result with
/// [`Frames::finish`]; the session thread sees that only after every waiting
/// frame has been taken.
#[derive(Default)]
struct Frames {
    /// The producer phase, queue and end result share the publication lock.
    state: Mutex<FramesState>,
    /// Wakes the producer for transitions and the owner for their receipts.
    changed: Condvar,
}

/// The producer begins each unit of work with one generation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum ProducerPhase {
    /// Waits for the native Start reply.
    #[default]
    Starting,
    /// Permits new work and publication for this generation.
    Running(u64),
    /// Stops admitting frames before waiting for the private pipe to drain.
    Parking(u64),
    /// No producer work remains and the previous queue has been sealed.
    Parked(u64),
    /// Waits for the native resume reply for a fresh generation.
    Resuming(u64),
    /// Ends admission permanently, including while cleanup is in progress.
    Retired,
}

/// The inside of [`Frames`].
#[derive(Default)]
struct FramesState {
    /// Links queue publication and private lifecycle receipts.
    phase: ProducerPhase,
    /// Encoded frame bodies waiting for the socket, oldest first.
    backlog: Backlog<Vec<u8>>,
    /// Set once by the capture thread as it ends: `Ok` for a normal stop,
    /// `Err` with the reason it failed.
    ended: Option<io::Result<()>>,
}
/// What the session thread got from [`Frames::take`].
enum Taken {
    /// The next frame body to write.
    Frame(Vec<u8>),
    /// Nothing is waiting and capture still runs.
    Empty,
    /// Capture ended with this error (or with "stopped" when it ended without one).
    Ended(io::Error),
}
impl Frames {
    /// A private ready reply makes the initial generation available.
    fn producer_ready(&self) -> io::Result<()> {
        self.ack(ProducerPhase::Starting, ProducerPhase::Running(1))
    }

    /// Waits for the specific startup or lifecycle receipt.
    fn wait_for(&self, expected: ProducerPhase) -> io::Result<()> {
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Desktop producer unavailable."))?;
        let (mut state, _) = self
            .changed
            .wait_timeout_while(state, Duration::from_secs(3), |state| {
                state.phase != expected && state.phase != ProducerPhase::Retired
            })
            .map_err(|_| io::Error::other("Desktop producer unavailable."))?;
        if state.phase == expected {
            return Ok(());
        }
        if let Some(Err(error)) = state.ended.take() {
            return Err(error);
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Desktop producer did not acknowledge the transition.",
        ))
    }

    /// Requests a serialized transition and waits for producer and pipe receipts.
    fn set_viewer(&self, active: bool) -> io::Result<()> {
        let expected = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("Desktop producer unavailable."))?;
            match (state.phase, active) {
                (ProducerPhase::Running(generation), false) => {
                    state.phase = ProducerPhase::Parking(generation);
                    ProducerPhase::Parked(generation)
                }
                (ProducerPhase::Parked(generation), true) => {
                    let next = generation
                        .checked_add(1)
                        .ok_or_else(|| io::Error::other("Desktop generation exhausted."))?;
                    state.phase = ProducerPhase::Resuming(next);
                    ProducerPhase::Running(next)
                }
                (ProducerPhase::Running(_), true) | (ProducerPhase::Parked(_), false) => {
                    return Ok(());
                }
                _ => return Err(io::Error::other("Desktop producer unavailable.")),
            }
        };
        self.changed.notify_all();
        self.wait_for(expected)
    }

    /// Services private transitions between units of producer work.
    /// The private call drains output preceding its reply before we seal the queue.
    fn producer_work(
        &self,
        mut private_viewer: impl FnMut(bool) -> io::Result<()>,
    ) -> io::Result<Option<u64>> {
        loop {
            let state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("Desktop producer unavailable."))?;
            let state = self
                .changed
                .wait_while(state, |state| {
                    matches!(state.phase, ProducerPhase::Parked(_))
                })
                .map_err(|_| io::Error::other("Desktop producer unavailable."))?;
            let phase = state.phase;
            drop(state);
            match phase {
                ProducerPhase::Running(generation) => return Ok(Some(generation)),
                ProducerPhase::Retired => return Ok(None),
                ProducerPhase::Parking(generation) => {
                    private_viewer(false)?;
                    self.ack(phase, ProducerPhase::Parked(generation))?;
                }
                ProducerPhase::Resuming(generation) => {
                    private_viewer(true)?;
                    self.ack(phase, ProducerPhase::Running(generation))?;
                }
                _ => return Err(io::Error::other("Desktop producer unavailable.")),
            }
        }
    }

    /// Checks the exact transition and seals output under the publication lock.
    fn ack(&self, pending: ProducerPhase, next: ProducerPhase) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("Desktop producer unavailable."))?;
        if state.phase != pending {
            return Err(io::Error::other(
                "Desktop producer transition no longer current.",
            ));
        }
        state.backlog = Backlog::default();
        state.phase = next;
        self.changed.notify_all();
        Ok(())
    }

    /// Reports whether geometry and video have an active consumer.
    fn active(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| matches!(state.phase, ProducerPhase::Running(_)))
    }

    /// Closes admission immediately and wakes any parked producer for cleanup.
    fn retire(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.phase = ProducerPhase::Retired;
            state.backlog = Backlog::default();
            self.changed.notify_all();
        }
    }

    /// Offers one encoded frame body, queued now. See [`Backlog::push`]: on
    /// anything but `Queued` the caller must ask for a keyframe.
    fn push(&self, generation: u64, body: Vec<u8>) -> Admission {
        self.state
            .lock()
            .map_or(Admission::Overflowed, |mut state| {
                if state.phase == ProducerPhase::Running(generation) {
                    state.backlog.push(body, Instant::now())
                } else {
                    Admission::Sealed
                }
            })
    }
    /// Records how the capture thread ended. Only the first result counts.
    fn finish(&self, result: io::Result<()>) {
        if let Ok(mut state) = self.state.lock() {
            state.phase = ProducerPhase::Retired;
            state.backlog = Backlog::default();
            state.ended.get_or_insert(result);
            self.changed.notify_all();
        }
    }
    /// Takes the oldest waiting frame; once none waits, reports the end of
    /// capture if it has ended.
    fn take(&self) -> Taken {
        let Ok(mut state) = self.state.lock() else {
            return Taken::Ended(io::Error::other("Desktop capture unavailable."));
        };
        if let Some(body) = state.backlog.pop(Instant::now()) {
            return Taken::Frame(body);
        }
        match state.ended.take() {
            None => Taken::Empty,
            Some(Err(error)) => Taken::Ended(error),
            Some(Ok(())) => {
                // Keep reporting the end on later calls.
                state.ended = Some(Ok(()));
                Taken::Ended(io::Error::other("Desktop capture stopped."))
            }
        }
    }
}

/// Coalesces repair signals and retries only while an IDR is still missing.
/// The 300 ms floor matches the browser repair throttle without idle requests.
struct SurfaceRecovery {
    /// Delta frames are discarded until a keyframe arrives.
    waiting_keyframe: bool,
    /// A keyframe request is wanted but not yet sent.
    repair_pending: bool,
    /// When the last keyframe request was sent.
    last_request: Option<Instant>,
}

impl SurfaceRecovery {
    /// Shortest gap between two keyframe requests.
    const REPAIR_INTERVAL: Duration = Duration::from_millis(300);

    /// Starts in the "waiting for the first keyframe" state, without requesting one.
    fn new() -> Self {
        Self {
            waiting_keyframe: true,
            repair_pending: false,
            last_request: None,
        }
    }

    /// Notes that a keyframe is needed. Repeated calls merge into one request.
    fn request(&mut self) {
        self.waiting_keyframe = true;
        self.repair_pending = true;
    }

    /// True when a keyframe request should be sent now: one is wanted and the
    /// minimum gap since the last has passed. Calling it records the request as sent.
    fn request_due(&mut self, now: Instant) -> bool {
        if !self.repair_pending
            || self
                .last_request
                .is_some_and(|last| now.saturating_duration_since(last) < Self::REPAIR_INTERVAL)
        {
            return false;
        }
        self.last_request = Some(now);
        true
    }

    /// Decides whether a frame may be delivered. A delta frame while a keyframe
    /// is missing is refused (and asks for a repair); a keyframe ends the recovery.
    fn admit(&mut self, keyframe: bool) -> bool {
        if self.waiting_keyframe && !keyframe {
            self.request();
            return false;
        }
        if keyframe {
            self.waiting_keyframe = false;
            self.repair_pending = false;
            self.last_request = None;
        }
        true
    }
}

/// Capture loop for the owned-pixel diagnostic path: takes the newest captured
/// picture, copies its pixels, and has the encoder compress them. Runs until
/// `stop` is set or the frame receiver goes away.
///
/// Unchanged pictures are not re-encoded: the pixels are hashed, and after
/// 250 ms without change one sharp (higher-quality) frame is sent, then the loop
/// idles. A frame that cannot be delivered because the slot is full makes the
/// next one a keyframe.
#[cfg(any(target_os = "macos", test))]
fn produce(
    mut capture: MacCapture,
    mut size: Size,
    native_path: &Path,
    signals: Production<'_>,
) -> io::Result<()> {
    let Production {
        pending,
        stop,
        force_keyframe,
        congested,
        frames,
        wake,
    } = signals;
    let mut encoder = Native::spawn_encoder(native_path)?;
    encoder.cancel_on(Arc::clone(stop));
    let mut last_change = Instant::now();
    let mut refreshed = false;
    let mut latest = None;
    let mut next_frame = Instant::now();
    let mut needs_keyframe = true;
    let mut fingerprint = None;
    frames.producer_ready()?;
    let mut previous_generation = 0;
    while let Some(generation) = frames.producer_work(|_| Ok(()))? {
        if generation != previous_generation {
            needs_keyframe = true;
            previous_generation = generation;
        }
        if let Some(rate) = congested.take() {
            let _ = encoder.call(Kind::Congested, &Congestion::body(rate))?;
        }
        // Repair is a coalesced producer flag, independent of GUI control and
        // native encoding latency. A dropped IDR retains needs_keyframe below.
        needs_keyframe |= force_keyframe.swap(false, Ordering::AcqRel);
        if let Some((new_size, new_rect)) = pending.lock().ok().and_then(|mut p| p.take()) {
            capture.resize(new_size, new_rect)?;
            size = new_size;
            latest = None;
            refreshed = false;
            fingerprint = None;
        }
        if Instant::now() < next_frame {
            thread::sleep(
                next_frame
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(5)),
            );
            continue;
        }
        if let Some(frame) = capture.take_latest() {
            latest = Some(frame);
        } else if (refreshed && !needs_keyframe)
            || last_change.elapsed() < Duration::from_millis(250)
        {
            thread::sleep(Duration::from_millis(20));
            continue;
        }
        let Some(frame) = &latest else {
            // Yield while the framework starts instead of polling an empty slot.
            thread::sleep(Duration::from_millis(5));
            continue;
        };
        let _ = frame.capture_ticks();
        let (_, clock) = encoder.call(Kind::Status, b"{}")?;
        let clock: Clock = serde_json::from_slice(&clock)?;
        let begin = Instant::now();
        crate::measurement::record("fallback_copy_begin", clock.capture_ns, 0, 0);
        let pixels = capture.copy_pixels()?;
        crate::measurement::record("fallback_copy_end", clock.capture_ns, 0, pixels.len());
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        hash.write(&pixels);
        let current = hash.finish();
        crate::measurement::record("fallback_hash_end", clock.capture_ns, 0, pixels.len());
        if fingerprint != Some(current) {
            fingerprint = Some(current);
            last_change = Instant::now();
            refreshed = false;
        }
        let sharp = !refreshed && last_change.elapsed() >= Duration::from_millis(250);
        if refreshed && !needs_keyframe {
            next_frame = Instant::now() + Duration::from_millis(100);
            continue;
        }
        let (kind, body) = encoder.encode(
            &pixels,
            size.width,
            size.height,
            clock.capture_ticks,
            sharp || needs_keyframe,
        )?;
        if std::env::var_os("INFRATERNAL_DESKTOP_MEASURE").is_some() {
            eprintln!(
                "METRIC capture_encode_ns={} sharp={sharp}",
                begin.elapsed().as_nanos()
            );
        }
        if kind != Kind::Video {
            return Err(io::Error::other("Desktop encoding unavailable."));
        }
        crate::measurement::helper_frame("helper_native_read", &body);
        // Compressed frames wait for the local writer only within the backlog's
        // age bound. Never wait on a slow reader here. After a drop the next
        // delivered frame must be an IDR: a P-frame that references an
        // undelivered frame would corrupt decoding.
        if frames.push(generation, body) == Admission::Queued {
            needs_keyframe = false;
            wake.notify();
        } else {
            needs_keyframe = true;
        }
        refreshed |= sharp;
        // The owned-pixel fallback is bounded by capture/copy cost, not an extra
        // 30 fps scheduler. The companion path takes the native source rate.
        next_frame = begin;
    }
    capture.stop()
}

#[cfg(test)]
mod producer_lifecycle_tests {
    //! A private pipe receipt gates queue seal and generation changes [D416].
    use super::*;

    /// A held producer fence must block park and reject frames from its old generation.
    #[test]
    fn park_waits_for_private_fence_and_resume_rejects_the_old_generation() {
        let frames = Arc::new(Frames::default());
        frames.producer_ready().unwrap();
        let picture = || vec![0, 0, 0, 0, 0, 0, 0, 0, 1, 0x65];
        assert_eq!(frames.push(1, picture()), Admission::Queued);
        let (entered, fence) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let parked = frames.clone();
        let owner = thread::spawn(move || parked.set_viewer(false));
        let producing = frames.clone();
        let producer = thread::spawn(move || {
            // Take the first work until the owner has requested park.
            let mut state = producing.state.lock().unwrap();
            state = producing
                .changed
                .wait_while(state, |state| state.phase == ProducerPhase::Running(1))
                .unwrap();
            drop(state);
            producing.producer_work(|active| {
                if !active {
                    entered.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(3)).unwrap();
                }
                Ok(())
            })
        });
        fence.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(!owner.is_finished());
        assert_eq!(frames.push(1, picture()), Admission::Sealed);
        release.send(()).unwrap();
        owner.join().unwrap().unwrap();
        assert!(matches!(frames.take(), Taken::Empty));

        frames.set_viewer(true).unwrap();
        assert_eq!(producer.join().unwrap().unwrap(), Some(2));
        assert_eq!(frames.push(1, picture()), Admission::Sealed);
        assert_eq!(frames.push(2, picture()), Admission::Queued);
    }
}

#[cfg(test)]
mod startup_recovery_tests {
    //! Exercises the real native-surface producer with a scripted companion that misses its startup keyframe.
    use super::*;
    use std::{fs, sync::atomic::AtomicU64};

    static NEXT: AtomicU64 = AtomicU64::new(1);

    /// An IDR queued before the park reply must not be the picture on resume.
    #[test]
    fn first_resumed_surface_picture_crosses_the_resume_boundary() {
        let root = std::env::temp_dir().join(format!(
            "surface-resume-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create private fixture directory");
        let path = root.join("native");
        std::os::unix::fs::symlink(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/surface-first-picture.py"),
            &path,
        )
        .expect("link companion");
        let mut native = Native::spawn_surface(&path).expect("start companion");
        native.call(Kind::Start, b"{}").expect("create capture");
        let receive = |native: &mut Native| {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if let Some(frame) = native.surface_video().expect("read surface picture") {
                    return frame;
                }
                assert!(
                    Instant::now() < deadline,
                    "surface picture was not delivered"
                );
            }
        };
        receive(&mut native);
        set_surface_viewer(&mut native, false).expect("park viewer");
        set_surface_viewer(&mut native, true).expect("resume viewer");
        let resumed = receive(&mut native);
        drop(native);
        fs::remove_dir_all(root).expect("remove private fixture directory");
        assert_eq!(
            resumed.get(..8),
            Some(3_u64.to_be_bytes().as_slice()),
            "the first resumed IDR was encoded before the park boundary",
        );
    }

    /// Repairs a missing startup keyframe before forwarding native video.
    #[test]
    fn delta_before_startup_keyframe_requests_repair_before_delivery() {
        let root = std::env::temp_dir().join(format!(
            "infraternal-desktop-first-picture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create private test directory");
        let native_path = root.join("surface-native");
        // Publish the checked-in executable fixture by symlink instead of
        // writing a copy. A freshly written executable can still be open for
        // writing in another thread's forked child until that child execs,
        // and exec then fails with ETXTBSY. In this test binary that other
        // thread is a sibling test spawning a child. That race ended the worker
        // before its first frame ("Disconnected") in loaded runs (#553). The
        // fixture is never opened for writing, so there is no writer to inherit.
        // The fixture appends its request log beside `argv[0]`, the link path.
        std::os::unix::fs::symlink(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/surface-first-picture.py"),
            &native_path,
        )
        .expect("link scripted companion");

        let start = Start {
            passive_geometry: false,
            target: protocol::Target::Screen { display_id: 1 },
            size: Size {
                width: 64,
                height: 48,
                canvas_width: 64.0,
                canvas_height: 48.0,
                backing_scale: 1.0,
            },
        };
        let rect = Rect {
            x: 0.0,
            y: 0.0,
            width: 64.0,
            height: 48.0,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let pending = Arc::new(Mutex::new(None));
        let force_keyframe = Arc::new(AtomicBool::new(false));
        let congested = Arc::new(Congestion::default());
        let frames = Arc::new(Frames::default());
        let received = Arc::clone(&frames);
        let wake = Arc::new(Wake::default());
        let worker_stop = Arc::clone(&stop);
        let worker_pending = Arc::clone(&pending);
        let worker_force = Arc::clone(&force_keyframe);
        let worker_congested = Arc::clone(&congested);
        let worker_wake = Arc::clone(&wake);
        let worker_path = native_path.clone();
        let worker = thread::spawn(move || {
            produce_surface(
                start,
                rect,
                &worker_path,
                Production {
                    pending: &worker_pending,
                    stop: &worker_stop,
                    force_keyframe: &worker_force,
                    congested: &worker_congested,
                    frames: &frames,
                    wake: &worker_wake,
                },
            )
        });
        // Event wait for the first delivered frame (the wake fires on every
        // push). Interpreter start-up is load-stretched wall time, so the
        // bound only separates a stuck worker from a slow one.
        let deadline = Instant::now() + Duration::from_secs(30);
        let first = loop {
            let generation = wake.generation().expect("wake");
            match received.take() {
                Taken::Frame(frame) => break Some(frame),
                Taken::Ended(_) => break None,
                Taken::Empty if Instant::now() >= deadline => break None,
                Taken::Empty => wake
                    .wait(
                        generation,
                        Some(deadline.saturating_duration_since(Instant::now())),
                    )
                    .expect("wait"),
            }
        };

        stop.store(true, Ordering::Release);
        received.retire();
        let _ = worker.join();
        let requests =
            fs::read_to_string(format!("{}.requests", native_path.display())).unwrap_or_default();
        let _ = fs::remove_dir_all(&root);

        let frame = first.expect("startup delta must trigger a repair keyframe");
        assert_eq!(
            frame.get(8),
            Some(&1),
            "only a keyframe can start this stream"
        );
        assert_eq!(
            requests.lines().count(),
            1,
            "one startup gap needs one repair request"
        );
    }

    #[test]
    fn surface_repair_is_coalesced_rate_limited_and_idle_when_recovered() {
        let start = Instant::now();
        let mut recovery = SurfaceRecovery::new();

        assert!(
            !recovery.request_due(start),
            "startup alone is not a repair"
        );
        assert!(!recovery.admit(false), "a delta cannot start the stream");
        recovery.request();
        assert!(
            recovery.request_due(start),
            "first observed gap repairs now"
        );
        assert!(
            !recovery.admit(false),
            "deltas remain unusable until an IDR"
        );
        assert!(!recovery.request_due(start + Duration::from_millis(299)));
        assert!(recovery.request_due(start + Duration::from_millis(300)));

        assert!(recovery.admit(true), "an IDR ends the recovery episode");
        assert!(!recovery.request_due(start + Duration::from_secs(1)));
        assert!(recovery.admit(false), "healthy deltas remain deliverable");
        assert!(!recovery.request_due(start + Duration::from_secs(1)));
    }
}

/// Capture loop for the normal path: a dedicated companion process captures and
/// encodes, and this loop forwards its video. Runs until `stop` is set.
///
/// On a resize the companion is stopped and a fresh one started with the new
/// geometry. Frames are forwarded only once a keyframe has been seen, and a
/// missed or dropped frame triggers a rate-limited keyframe request.
fn produce_surface(
    mut start: Start,
    mut rect: Rect,
    native_path: &Path,
    signals: Production<'_>,
) -> io::Result<()> {
    let Production {
        pending,
        stop,
        force_keyframe,
        congested,
        frames,
        wake,
    } = signals;
    let open = |start: &Start, rect: Rect| -> io::Result<Native> {
        let mut native = Native::spawn_surface(native_path)?;
        native.cancel_on(Arc::clone(stop));
        let mut request = serde_json::to_value(start)?;
        request["capture_rect"] = serde_json::to_value(rect)?;
        let (kind, body) = native.call(Kind::Start, &serde_json::to_vec(&request)?)?;
        if kind == Kind::Error {
            return Err(io::Error::other(crate::native::TypedRefusal(body)));
        }
        if kind != Kind::Geometry {
            return Err(io::Error::other("Desktop surface capture unavailable."));
        }
        Ok(native)
    };
    let mut native = open(&start, rect)?;
    let mut recovery = SurfaceRecovery::new();
    frames.producer_ready()?;
    let mut previous_generation = 0;
    while let Some(generation) =
        frames.producer_work(|active| set_surface_viewer(&mut native, active))?
    {
        if generation != previous_generation {
            recovery = SurfaceRecovery::new();
            previous_generation = generation;
        }
        if let Some(rate) = congested.take() {
            let _ = native.call(Kind::Congested, &Congestion::body(rate))?;
        }
        if let Some((size, changed)) = pending.lock().ok().and_then(|mut p| p.take()) {
            let _ = native.call(Kind::Stop, b"{}");
            // A fresh private process seals the old geometry/encoder before new
            // pictures. It owns no AX resize/restore work; the control child does.
            drop(native);
            start.size = size;
            rect = changed;
            native = open(&start, rect)?;
            recovery = SurfaceRecovery::new();
        }
        if force_keyframe.swap(false, Ordering::AcqRel) {
            recovery.request();
        }
        if native.take_surface_gap() {
            recovery.request();
        }
        if recovery.request_due(Instant::now()) {
            let (kind, _) = native.call(Kind::Keyframe, b"{}")?;
            if kind == Kind::Error {
                return Err(io::Error::other("Desktop surface repair unavailable."));
            }
        }
        let Some(body) = native.surface_video()? else {
            continue;
        };
        crate::measurement::helper_frame("helper_native_read", &body);
        let keyframe = body.get(8) == Some(&1);
        if !recovery.admit(keyframe) {
            continue;
        }
        // A backlog past its age bound has dropped what waited; only an IDR can
        // follow (the recovery refuses deltas until then).
        if frames.push(generation, body) == Admission::Queued {
            wake.notify();
        } else {
            recovery.request();
        }
    }
    Ok(())
}

/// Sends the viewer transition to the private capture companion.
fn set_surface_viewer(native: &mut Native, active: bool) -> io::Result<()> {
    let body = if active {
        br#"{"active":true}"#.as_slice()
    } else {
        br#"{"active":false}"#.as_slice()
    };
    let (kind, response) = native.call(Kind::Viewer, body)?;
    let response: serde_json::Value = serde_json::from_slice(&response)?;
    if kind != Kind::State || response["viewer"].as_bool() != Some(active) {
        return Err(io::Error::other("Desktop viewer change was refused."));
    }
    // Both replies follow all output from the previous producer generation.
    // Frames found while reading the reply belong to the previous viewer.
    native.discard_surface_video();
    Ok(())
}

/// Serves one client connection until it disconnects, `stopping` is set, or
/// something fails.
///
/// The client must pass `peer` admission first ([`crate::socket::Peer::admit`]:
/// the same user, or only root plus the token for a helper the root agent
/// started as the console user). A reader thread parses incoming
/// messages while the calling thread runs the control loop, so a slow write
/// never blocks reading (writes time out after 2 seconds). On exit the
/// companion is told to stop, the stream thread is joined, and the socket is
/// shut down.
///
/// # Errors
/// Ends on framing, admission, capture, companion or output deadline failure.
pub fn session(
    mut socket: UnixStream,
    native: &mut Native,
    native_path: &Path,
    stopping: &Arc<AtomicBool>,
    peer: &crate::socket::Peer,
) -> io::Result<()> {
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    peer.admit(&socket)?;
    let shutdown = socket.try_clone()?;
    let mut reader = DeadlineReader {
        stream: socket.try_clone()?,
        deadline: None,
    };
    let (sender, receiver) = mpsc::sync_channel(4);
    let wake = Arc::new(Wake::default());
    let reader_wake = Arc::clone(&wake);
    let reader_thread = thread::spawn(move || {
        loop {
            reader.deadline = None;
            let message = protocol::read(&mut reader);
            if let Ok((kind, _)) = &message {
                crate::measurement::control("helper_control_receive", *kind);
            }
            let failed = message.is_err();
            let sent = sender.send(message);
            reader_wake.notify();
            if sent.is_err() || failed {
                break;
            }
        }
    });
    let result = run(&mut socket, native, native_path, &receiver, stopping, &wake);
    let _ = shutdown.shutdown(Shutdown::Both);
    drop(receiver);
    let _ = reader_thread.join();
    result
}
/// The session's control loop. Each turn handles at most one client request
/// (relayed to the companion, with `Start` and `Resize` also steering the
/// stream), checks every 100 ms that a followed window has not moved (sending
/// a geometry update if it has), and forwards at most one video frame. When
/// there is nothing to do it sleeps on `wake`. A second `Start` while a stream
/// runs is answered with an error.
fn run(
    socket: &mut UnixStream,
    native: &mut Native,
    native_path: &Path,
    requests: &mpsc::Receiver<io::Result<(Kind, Vec<u8>)>>,
    stopping: &AtomicBool,
    wake: &Arc<Wake>,
) -> io::Result<()> {
    let mut stream: Option<Worker> = None;
    let mut reconcile = Instant::now();
    let result = (|| {
        loop {
            // Snapshot before inspecting either queue. A producer racing those
            // reads changes the generation, so waiting cannot lose its wakeup.
            let generation = wake.generation()?;
            if stopping.load(Ordering::Acquire) {
                break;
            }
            let request = requests.try_recv();
            let had_request = request.is_ok();
            match request {
                Ok(request) => {
                    let (kind, payload) = request?;
                    protocol::validate_command(kind, &payload)?;
                    if kind == Kind::Start && stream.is_some() {
                        protocol::write(
                            socket,
                            Kind::Error,
                            br#"{"error":"Stop the current desktop stream first."}"#,
                        )?;
                        continue;
                    }
                    // Restore/release control before waiting for a framework capture
                    // to retire: native capture callbacks can take their bounded timeout.
                    let (reply, body) = if matches!(kind, Kind::Keyframe | Kind::Congested) {
                        capture_request(stream.as_ref(), kind, &payload)
                    } else {
                        crate::measurement::control("helper_native_begin", kind);
                        let reply = native.call(kind, &payload)?;
                        crate::measurement::control("helper_native_end", kind);
                        reply
                    };
                    if kind == Kind::Stop {
                        stream.take();
                    }
                    if kind == Kind::Start && reply == Kind::Geometry {
                        let start: Start = serde_json::from_slice(&payload)?;
                        let worker = Worker::start(
                            &start,
                            actual(&body)?,
                            native_path.to_owned(),
                            Arc::clone(wake),
                        );
                        stream = Some(match worker {
                            Ok(worker) => worker,
                            Err(error) => return surface_failure(socket, native, error),
                        });
                    } else if kind == Kind::Resize
                        && reply == Kind::Geometry
                        && let Some(stream) = &mut stream
                    {
                        stream.update(serde_json::from_slice(&payload)?, actual(&body)?);
                    } else if kind == Kind::Viewer
                        && reply == Kind::State
                        && let Some(stream) = &stream
                    {
                        let active = serde_json::from_slice::<protocol::Activity>(&payload)?.active;
                        stream.frames.set_viewer(active)?;
                        if active {
                            reconcile = Instant::now();
                        }
                    }
                    protocol::write(socket, reply, &body)?;
                }
                Err(mpsc::TryRecvError::Disconnected) => break,
                Err(mpsc::TryRecvError::Empty) => {}
            }
            let Some(stream) = &mut stream else {
                if !had_request {
                    wake.wait(generation, None)?;
                }
                continue;
            };
            let viewing = stream.frames.active();
            if viewing && Instant::now() >= reconcile {
                crate::measurement::record("helper_reconcile_begin", 0, 0, 0);
                let (kind, geometry) = native.call(Kind::Status, b"{}")?;
                crate::measurement::record("helper_reconcile_end", 0, 0, 0);
                if kind == Kind::Error {
                    // Forward the companion's typed closure before ending the capture.
                    protocol::write(socket, kind, &geometry)?;
                    break;
                }
                let rect = actual(&geometry)?;
                if rect != stream.rect {
                    stream.update(stream.size, rect);
                    protocol::write(socket, Kind::Geometry, &geometry)?;
                }
                reconcile = Instant::now() + Duration::from_millis(100);
            }
            let had_frame = match stream.frames.take() {
                Taken::Frame(frame) => {
                    if viewing {
                        crate::measurement::helper_frame("helper_socket_begin", &frame);
                        protocol::write(socket, Kind::Video, &frame)?;
                        crate::measurement::helper_frame("helper_socket_end", &frame);
                    }
                    true
                }
                Taken::Empty => false,
                Taken::Ended(error) => return surface_failure(socket, native, error),
            };
            // Window following still reconciles at its existing deadline. An
            // idle whole-display capture sleeps until input, damage or EOF;
            // it performs no 5 ms socket/frame polling.
            if !had_request && !had_frame {
                wake.wait(
                    generation,
                    (viewing && !stream.screen)
                        .then(|| reconcile.saturating_duration_since(Instant::now())),
                )?;
            }
        }
        Ok(())
    })();
    let _ = native.call(Kind::Stop, b"{}");
    stream.take();
    result
}

/// Tells the client why a surface failed before tearing it down: the capture
/// companion's own named refusal when it sent one ([`forward_refusal`], #615),
/// otherwise a permanent window closure if the control companion reports one.
fn surface_failure(
    socket: &mut UnixStream,
    native: &mut Native,
    error: io::Error,
) -> io::Result<()> {
    if forward_refusal(socket, &error)? {
        return Err(error);
    }
    if let Ok((Kind::Error, body)) = native.call(Kind::Status, br#"{"check_window":true}"#) {
        protocol::write(socket, Kind::Error, &body)?;
    }
    Err(error)
}

/// Writes the capture companion's named refusal carried by `error`, if any, as
/// the client's Error reply, so the source learns "Screen Recording is missing"
/// rather than a dropped lane. Returns whether one was written.
fn forward_refusal(socket: &mut UnixStream, error: &io::Error) -> io::Result<bool> {
    let Some(refusal) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<crate::native::TypedRefusal>())
    else {
        return Ok(false);
    };
    protocol::write(socket, Kind::Error, &refusal.0)?;
    Ok(true)
}

/// Answers a keyframe or congestion request by setting the matching flag on the
/// running stream; the capture thread acts on it. Returns an error reply if no
/// stream is running.
// Repair and quality flags target capture, never the independent GUI child.
fn capture_request(stream: Option<&Worker>, kind: Kind, payload: &[u8]) -> (Kind, Vec<u8>) {
    let Some(stream) = stream else {
        return (
            Kind::Error,
            br#"{"error":"Desktop capture is unavailable."}"#.to_vec(),
        );
    };
    if kind == Kind::Keyframe {
        stream.force_keyframe.store(true, Ordering::Release);
        (
            Kind::State,
            br#"{"state":"on","keyframe_requested":true}"#.to_vec(),
        )
    } else {
        let rate = serde_json::from_slice::<protocol::Congested>(payload)
            .ok()
            .and_then(|congested| congested.kbit_s);
        stream.congested.raise(rate);
        (Kind::State, br#"{"state":"on"}"#.to_vec())
    }
}

/// A wake-up signal for the session thread, shared with the reader and capture
/// threads. A counter that changes on every notification means a wake-up that
/// happens just before a wait is never lost: read the counter first, check the
/// queues, then wait only while the counter is unchanged.
#[derive(Default)]
struct Wake {
    generation: Mutex<u64>,
    changed: Condvar,
}
impl Wake {
    /// Wakes the waiting thread, if any.
    fn notify(&self) {
        if let Ok(mut generation) = self.generation.lock() {
            *generation = generation.wrapping_add(1);
            self.changed.notify_one();
        }
    }
    /// The current counter value, to pass to [`Wake::wait`] later.
    fn generation(&self) -> io::Result<u64> {
        self.generation
            .lock()
            .map(|value| *value)
            .map_err(|_| io::Error::other("Desktop wake unavailable."))
    }
    /// Sleeps until the counter differs from `previous`, or until `timeout`
    /// passes (`None` waits indefinitely). Returns at once if it already differs.
    fn wait(&self, previous: u64, timeout: Option<Duration>) -> io::Result<()> {
        let generation = self
            .generation
            .lock()
            .map_err(|_| io::Error::other("Desktop wake unavailable."))?;
        if let Some(timeout) = timeout {
            drop(
                self.changed
                    .wait_timeout_while(generation, timeout, |value| *value == previous)
                    .map_err(|_| io::Error::other("Desktop wake unavailable."))?,
            );
        } else {
            drop(
                self.changed
                    .wait_while(generation, |value| *value == previous)
                    .map_err(|_| io::Error::other("Desktop wake unavailable."))?,
            );
        }
        Ok(())
    }
}

#[cfg(test)]
/// The client hears the capture companion's own refusal (#615, J1405).
mod refusal_forwarding_tests {
    use super::*;

    /// A carried Screen Recording refusal is written as the client's Error reply with its exact
    /// body; a generic failure writes nothing, leaving the existing closure check to run.
    #[test]
    fn a_named_surface_refusal_reaches_the_client_and_generic_loss_does_not() {
        let refusal = br#"{"state":"permission_missing","permission":"screen_recording"}"#.to_vec();
        let (mut helper, mut client) = UnixStream::pair().unwrap();
        let typed = io::Error::new(
            io::ErrorKind::PermissionDenied,
            crate::native::TypedRefusal(refusal.clone()),
        );
        assert!(forward_refusal(&mut helper, &typed).unwrap());
        let (kind, body) = protocol::read(&mut client).unwrap();
        assert_eq!((kind, body), (Kind::Error, refusal));
        let generic = io::Error::other("Desktop surface capture unavailable.");
        assert!(!forward_refusal(&mut helper, &generic).unwrap());
        drop(helper);
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut client, &mut rest).unwrap();
        assert!(rest.is_empty(), "a generic loss wrote a reply");
    }
}
