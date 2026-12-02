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
    let plugin =
        MeshNodePlugin::new(&directory).with_configuration_observer(Arc::new(move |_, _| {
            // sleep: hold the publication open long enough for the second caller to arrive.
            std::thread::sleep(Duration::from_millis(300));
            observed.lock().unwrap().push("published");
            Ok(())
        }));
    std::thread::scope(|scope| {
        scope.spawn(|| plugin.preferred_server());
        // sleep: let the first caller start restoring before the second arrives.
        std::thread::sleep(Duration::from_millis(100));
        plugin.preferred_server();
        events.lock().unwrap().push("second returned");
    });
    assert_eq!(
        *events.lock().unwrap(),
        ["published", "second returned"],
        "the second caller must not pass the restore while it is being published"
    );
    std::fs::remove_dir_all(&directory).unwrap();
}
