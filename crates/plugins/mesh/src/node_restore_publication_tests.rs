//! A node that restores from its own state publishes the restored view once, and
//! holds the plugin while it does, so a change that arrives meanwhile is published
//! after it and is never overwritten by the older view (D416).
#![allow(clippy::expect_used, clippy::unwrap_used)]
use super::*;
use infraternal_plugin_api::AgentPlugin;
use std::{sync::Mutex as Log, time::Duration};

/// The restored view is published once, and a second caller waits for that.
#[test]
fn the_restored_view_is_published_once_before_another_caller_proceeds() {
    let directory = std::env::temp_dir().join(format!("j1527-restore-{}", std::process::id()));
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&directory)
        .unwrap();
    let events = Arc::new(Log::new(Vec::<&'static str>::new()));
    let observed = Arc::clone(&events);
    // The observer tells the test it was entered, then waits until the second
    // caller has started and, for a bounded time, for that caller to finish. A
    // plugin that does not hold the second caller back lets it finish inside this
    // window and the order below shows it; the wait can only miss a failure,
    // never invent one.
    let (entered, entered_signal) = std::sync::mpsc::channel::<()>();
    let (second_started, second_started_signal) = std::sync::mpsc::channel::<()>();
    let (second_done, second_done_signal) = std::sync::mpsc::channel::<()>();
    let second_started_signal = Log::new(second_started_signal);
    let second_done_signal = Log::new(second_done_signal);
    let plugin =
        MeshNodePlugin::new(&directory).with_configuration_observer(Arc::new(move |_, _| {
            entered.send(()).unwrap();
            second_started_signal
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            let _ = second_done_signal
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_millis(200));
            observed.lock().unwrap().push("published");
            Ok(())
        }));
    std::thread::scope(|scope| {
        scope.spawn(|| plugin.preferred_server());
        // The first caller is inside the publication before the second starts.
        entered_signal
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
        second_started.send(()).unwrap();
        plugin.preferred_server();
        events.lock().unwrap().push("second returned");
        second_done.send(()).unwrap();
    });
    assert_eq!(
        *events.lock().unwrap(),
        ["published", "second returned"],
        "the second caller must not pass the restore while it is being published"
    );
    std::fs::remove_dir_all(&directory).unwrap();
}
