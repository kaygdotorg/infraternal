//! Starts the HTTPS server link beside a slow direct dial, so a network that drops the
//! direct path silently does not hold the link back for the dial's whole timeout (#580).
//!
//! The direct dial runs alone for [`HEAD_START`]. If it answers, HTTPS is never tried. If it
//! is still waiting, the HTTPS link starts beside it. The direct link still wins whenever it
//! answers: the HTTPS session is then dropped, which closes it. While HTTPS carries the link
//! after a failed direct dial, the direct dial is tried again later, and at once when the
//! server proposes other paths.

use super::is_retired;
use std::{future::Future, io, time::Duration};
use tokio::sync::watch;

/// How long the direct dial runs alone. A direct answer takes a few round trips.
pub(super) const HEAD_START: Duration = Duration::from_millis(200);
/// While HTTPS carries the link, the first wait before the direct dial is tried again.
const RETRY: Duration = Duration::from_secs(30);
/// The wait doubles up to this.
const RETRY_MAX: Duration = Duration::from_secs(300);

/// How one attempt at the server ended.
pub(super) enum Raced<L> {
    /// The direct dial decided: its link, or its error with no HTTPS session to wait for.
    Direct(io::Result<L>),
    /// HTTPS was tried to its end while the direct dial failed with this error, so the caller
    /// need not try HTTPS again before its next attempt.
    Https(io::Error),
}

/// Dial with `direct`, starting `https` after [`HEAD_START`] if the dial is still waiting.
///
/// `https` runs one whole HTTPS session and returns whether one ran; `None` when the server
/// has no HTTPS origin. `direct` is called again for each later attempt, at the latest
/// when `paths`, the paths the server proposes, change. `failed` hears of every direct
/// dial that fails, when it fails, so an HTTPS session does not hide it.
///
/// # Errors
/// Passes on the HTTPS link's own errors (unusable credentials, retirement).
pub(super) async fn race<L, F, P>(
    mut direct: impl FnMut() -> F,
    https: Option<impl Future<Output = io::Result<bool>>>,
    mut paths: watch::Receiver<P>,
    mut failed: impl FnMut(&io::Error),
) -> io::Result<Raced<L>>
where
    F: Future<Output = io::Result<L>>,
{
    paths.borrow_and_update();
    let first = direct();
    tokio::pin!(first);
    if let Ok(result) = tokio::time::timeout(HEAD_START, &mut first).await {
        return Ok(Raced::Direct(reported(result, &mut failed)));
    }
    let Some(https) = https else {
        return Ok(Raced::Direct(reported(first.await, &mut failed)));
    };
    tokio::pin!(https);
    // The first dial is still waiting; a later one replaces it once it has failed.
    let mut last = tokio::select! {
        result = &mut first => match reported(result, &mut failed) {
            Err(error) if !decides(&error) => error,
            result => return Ok(Raced::Direct(result)),
        },
        ran = &mut https => {
            ran?;
            // HTTPS was tried to its end, and the first dial still has the say.
            return Ok(match reported(first.await, &mut failed) {
                Err(error) if !decides(&error) => Raced::Https(error),
                result => Raced::Direct(result),
            });
        }
    };
    let mut wait = RETRY;
    let mut pause = wait;
    // The proposed paths changed since the last failure: the waits start over.
    let mut new_paths = false;
    loop {
        let again = async {
            let changed = tokio::select! {
                // sleep: the pause before the next direct dial.
                () = tokio::time::sleep(pause) => false,
                // New proposed paths end it; with nobody to propose, it runs out.
                Ok(()) = paths.changed(), if !pause.is_zero() => true,
            };
            paths.borrow_and_update();
            (changed, direct().await)
        };
        pause = tokio::select! {
            (changed, result) = again => {
                new_paths |= changed;
                match result {
                    // The paths changed during the dial: dial the new ones now, keeping
                    // HTTPS.
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                        new_paths = true;
                        Duration::ZERO
                    }
                    result => match reported(result, &mut failed) {
                        Err(error) if !decides(&error) => {
                            last = error;
                            wait = if std::mem::take(&mut new_paths) {
                                RETRY
                            } else {
                                (wait * 2).min(RETRY_MAX)
                            };
                            wait
                        }
                        result => return Ok(Raced::Direct(result)),
                    },
                }
            },
            ran = &mut https => {
                ran?;
                return Ok(Raced::Https(last));
            }
        };
    }
}

/// `result` as it is, after `failed` heard of it if it is a dial that failed.
fn reported<L>(result: io::Result<L>, failed: &mut impl FnMut(&io::Error)) -> io::Result<L> {
    if let Err(error) = &result
        && !decides(error)
    {
        failed(error);
    }
    result
}

/// Whether a dial error ends the race at once: this identity is retired, or the dial was
/// interrupted because the proposed paths changed.
fn decides(error: &io::Error) -> bool {
    is_retired(error) || error.kind() == io::ErrorKind::Interrupted
}

#[cfg(test)]
mod tests {
    //! The order of the two dials, on a paused clock.
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::Mutex;
    use tokio::time::Instant;

    /// A direct dial that answers (or fails) after `took`, noting when each call began.
    async fn dial(
        calls: &Mutex<Vec<Instant>>,
        took: Duration,
        answer: Result<u8, io::ErrorKind>,
    ) -> io::Result<u8> {
        calls.lock().unwrap().push(Instant::now());
        // sleep: paused clock; the dial's length.
        tokio::time::sleep(took).await;
        answer.map_err(io::Error::from)
    }

    /// An HTTPS session that connects at once and lasts `lasts`, noting when it started.
    async fn session(started: &Mutex<Option<Instant>>, lasts: Duration) -> io::Result<bool> {
        *started.lock().unwrap() = Some(Instant::now());
        // sleep: paused clock; the session's length.
        tokio::time::sleep(lasts).await;
        Ok(true)
    }

    /// Proposed paths that never change.
    fn unchanged() -> watch::Receiver<u8> {
        watch::channel(0).1
    }

    /// [`race`] with paths that never change, forgetting the failures.
    async fn quiet<F: Future<Output = io::Result<u8>>>(
        direct: impl FnMut() -> F,
        https: Option<impl Future<Output = io::Result<bool>>>,
    ) -> io::Result<Raced<u8>> {
        race(direct, https, unchanged(), |_| {}).await
    }

    /// A direct dial that answers inside its head start never touches HTTPS.
    #[tokio::test(start_paused = true)]
    async fn a_quick_direct_dial_runs_alone() {
        let (calls, started) = (Mutex::new(Vec::new()), Mutex::new(None));
        let raced = quiet(
            || dial(&calls, Duration::from_millis(80), Ok(1)),
            Some(session(&started, Duration::from_secs(60))),
        )
        .await
        .unwrap();
        assert!(matches!(raced, Raced::Direct(Ok(1))));
        assert_eq!(*started.lock().unwrap(), None);
    }

    /// A silent direct dial does not hold HTTPS back, and the session stays while later
    /// direct dials fail.
    #[tokio::test(start_paused = true)]
    async fn a_silent_direct_dial_does_not_hold_https_back() {
        let (calls, started) = (Mutex::new(Vec::new()), Mutex::new(None));
        let begin = Instant::now();
        let raced = quiet(
            || {
                dial(
                    &calls,
                    Duration::from_secs(10),
                    Err(io::ErrorKind::TimedOut),
                )
            },
            Some(session(&started, Duration::from_secs(100))),
        )
        .await
        .unwrap();
        assert!(matches!(raced, Raced::Https(error) if error.kind() == io::ErrorKind::TimedOut));
        assert_eq!(started.lock().unwrap().unwrap() - begin, HEAD_START);
        assert_eq!(begin.elapsed(), HEAD_START + Duration::from_secs(100));
        // The first dial, then one 30 s after it failed.
        let calls: Vec<_> = calls.lock().unwrap().iter().map(|at| *at - begin).collect();
        assert_eq!(calls[..2], [Duration::ZERO, Duration::from_secs(40)]);
    }

    /// A change of the proposed paths during a later dial starts another dial at once and
    /// keeps the HTTPS session.
    #[tokio::test(start_paused = true)]
    async fn a_path_change_during_a_retry_keeps_https() {
        let (calls, started) = (Mutex::new(Vec::new()), Mutex::new(None));
        let begin = Instant::now();
        let raced = quiet(
            || {
                let first = calls.lock().unwrap().len();
                let answer = match first {
                    0 => Err(io::ErrorKind::TimedOut),
                    1 => Err(io::ErrorKind::Interrupted),
                    _ => Ok(3),
                };
                dial(&calls, Duration::from_secs(1), answer)
            },
            Some(session(&started, Duration::from_secs(600))),
        )
        .await
        .unwrap();
        assert!(matches!(raced, Raced::Direct(Ok(3))));
        // First dial, a retry 30 s later that is interrupted, and the next at once.
        assert_eq!(begin.elapsed(), Duration::from_secs(1 + 30 + 1 + 1));
        assert_eq!(calls.lock().unwrap().len(), 3);
    }

    /// A direct dial that answers while HTTPS carries the link takes over at once.
    #[tokio::test(start_paused = true)]
    async fn a_late_direct_answer_wins() {
        let (calls, started) = (Mutex::new(Vec::new()), Mutex::new(None));
        let begin = Instant::now();
        let raced = quiet(
            || dial(&calls, Duration::from_millis(900), Ok(2)),
            Some(session(&started, Duration::from_secs(60))),
        )
        .await
        .unwrap();
        assert!(matches!(raced, Raced::Direct(Ok(2))));
        assert_eq!(begin.elapsed(), Duration::from_millis(900));
        assert!(started.lock().unwrap().is_some());
    }

    /// J1495-3: new proposed paths end the pause between two direct dials, and the waits
    /// start over.
    #[tokio::test(start_paused = true)]
    async fn new_paths_end_the_pause() {
        let (calls, started) = (Mutex::new(Vec::new()), Mutex::new(None));
        let (paths, seen) = watch::channel(0_u8);
        let begin = Instant::now();
        tokio::spawn(async move {
            // sleep: paused clock; the server proposes a new path during the first pause.
            tokio::time::sleep(Duration::from_secs(5)).await;
            paths.send_replace(1);
            // sleep: the proposer stays.
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let direct = || {
            let answer = if calls.lock().unwrap().len() < 2 {
                Err(io::ErrorKind::TimedOut)
            } else {
                Ok(3)
            };
            dial(&calls, Duration::from_secs(1), answer)
        };
        let https = Some(session(&started, Duration::from_secs(600)));
        let raced = race(direct, https, seen, |_| {}).await.unwrap();
        assert!(matches!(raced, Raced::Direct(Ok(3))));
        let at: Vec<_> = calls.lock().unwrap().iter().map(|at| *at - begin).collect();
        // At once on the change, and 30 s after that dial failed.
        assert_eq!(at, [0, 5, 36].map(Duration::from_secs));
    }

    /// J1495-4: a failed direct dial is reported when it fails, while the HTTPS session
    /// still carries the link.
    #[tokio::test(start_paused = true)]
    async fn a_failed_direct_dial_is_reported_during_the_session() {
        let (calls, started) = (Mutex::new(Vec::new()), Mutex::new(None));
        let begin = Instant::now();
        let mut reported = Vec::new();
        let direct = || {
            dial(
                &calls,
                Duration::from_secs(10),
                Err(io::ErrorKind::TimedOut),
            )
        };
        let https = Some(session(&started, Duration::from_secs(100)));
        race(direct, https, unchanged(), |_| {
            reported.push(begin.elapsed());
        })
        .await
        .unwrap();
        assert_eq!(reported, [10, 50].map(Duration::from_secs));
    }

    /// An HTTPS attempt that ends while the first direct dial still waits counts: the
    /// caller does not run HTTPS again before its next attempt.
    #[tokio::test(start_paused = true)]
    async fn an_https_attempt_that_ends_first_is_not_repeated() {
        let (calls, started) = (Mutex::new(Vec::new()), Mutex::new(None));
        let raced = quiet(
            || dial(&calls, Duration::from_secs(5), Err(io::ErrorKind::TimedOut)),
            Some(session(&started, Duration::from_secs(1))),
        )
        .await
        .unwrap();
        assert!(matches!(raced, Raced::Https(_)));
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    /// J1495-7: while HTTPS carries the link, the pause between direct dials doubles up
    /// to five minutes.
    #[tokio::test(start_paused = true)]
    async fn the_pause_between_direct_dials_doubles_to_its_limit() {
        let (calls, started) = (Mutex::new(Vec::new()), Mutex::new(None));
        let begin = Instant::now();
        quiet(
            || dial(&calls, Duration::from_secs(1), Err(io::ErrorKind::TimedOut)),
            Some(session(&started, Duration::from_secs(1_100))),
        )
        .await
        .unwrap();
        let at: Vec<_> = calls.lock().unwrap().iter().map(|at| *at - begin).collect();
        assert_eq!(
            at,
            [0, 31, 92, 213, 454, 755, 1056].map(Duration::from_secs)
        );
    }
}
