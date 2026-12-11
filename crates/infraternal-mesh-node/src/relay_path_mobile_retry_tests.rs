//! Keep relay work bounded while a phone changes networks or cannot get online.
#![allow(clippy::unwrap_used)]

use super::*;
use infraternal_plugin_relay::testing::{Authority, Purpose};
use std::sync::atomic::AtomicUsize;
use tokio::sync::watch;

/// Count real stream open calls. Each attempt fails immediately.
fn failing_carrier(attempts: Arc<AtomicUsize>) -> TcpFallback {
    let authority = Mutex::new(Authority::new());
    TcpFallback::leaf(
        Arc::new(move || {
            attempts.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) })
        }),
        Arc::new(move || {
            authority
                .lock()
                .unwrap()
                .issue(Purpose::Host(HostId([3; 16])))
                .try_into()
        }),
    )
}

/// An offline phone opens no carrier, and recovery starts a dial without waiting for backoff.
#[tokio::test(start_paused = true)]
async fn mobile_relay_waits_for_the_underlay() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let (available, network) = watch::channel(false);
    let (events, _) = mpsc::channel(1);
    let paths = RelayPaths::start_stream(
        PairSecret::from_private(&[1; 32]).unwrap(),
        9,
        "localhost".into(),
        failing_carrier(attempts.clone()),
        events,
        network,
    );
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(300)).await;
    tokio::task::yield_now().await;
    assert_eq!(attempts.load(Ordering::Relaxed), 0);
    available.send_replace(true);
    tokio::task::yield_now().await;
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    paths.shutdown(false).await;
}

/// A reachable network with an unreachable relay ramps out to at least one minute.
#[tokio::test(start_paused = true)]
async fn mobile_relay_stops_retrying_every_five_seconds() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let (_available, network) = watch::channel(true);
    let (events, _) = mpsc::channel(1);
    let paths = RelayPaths::start_stream(
        PairSecret::from_private(&[1; 32]).unwrap(),
        9,
        "localhost".into(),
        failing_carrier(attempts.clone()),
        events,
        network,
    );
    tokio::task::yield_now().await;
    for _ in 0..60 {
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
    }
    let total = attempts.load(Ordering::Relaxed);
    assert!(
        (5..=16).contains(&total),
        "{total} attempts in five minutes"
    );
    paths.shutdown(false).await;
}
