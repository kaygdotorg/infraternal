//! Reviews silent same-user helper control deadlines and joined retirement [D203,D232], #146.
#![cfg(all(feature = "source", target_os = "linux"))]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
use infraternal_plugin_api::{AgentPlugin, ComponentPlugin};
use infraternal_plugin_desktop::source::SourceBridge;
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf, time::Duration};

/// Hang guard for the fixture recording the request and for the call ending. Both waits check
/// that something happens, not how fast: the fixture never answers, so only the control deadline
/// can end the call. On a loaded build host a 3 s wait for the fixture's marker ran out before
/// the interpreter got there (#963), as the sibling test's did in #798.
const FIXTURE_HANG: Duration = Duration::from_secs(300);

/// The silent inventory helper must release control admission at its deadline.
#[tokio::test]
async fn silent_inventory_helper_releases_control_admission_after_deadline() {
    let target = PathBuf::from("target");
    let remove_target_afterward = !target.exists();
    fs::create_dir_all(&target).unwrap();
    let runtime = target.join(format!("sd-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&runtime).unwrap();
    let executable = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/silent-inventory.py"
    ));
    let mut bridge = SourceBridge::new(runtime.clone(), executable, 1);
    bridge.set_enabled(true).await.unwrap();
    let operation = bridge.call_async("desktop.source.windows", b"{}").unwrap();
    let mut worker = tokio::spawn(operation);
    tokio::time::timeout(FIXTURE_HANG, async {
        while !runtime.join("received").exists() {
            // sleep: poll for the fixture's marker; FIXTURE_HANG bounds the loop.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the inventory helper never recorded the request"));
    assert_eq!(fs::read_to_string(runtime.join("received")).unwrap(), "1");
    // The fixture never answers, so ending at all proves the control deadline; how fast is not
    // this test's question, and the bound only has to catch a call that never ends.
    let completed = tokio::time::timeout(FIXTURE_HANG, &mut worker).await;
    let bounded = matches!(completed, Ok(Ok(Err(_))));
    let active = bridge.status().active_work;
    bridge.set_enabled(false).await.unwrap();
    if !worker.is_finished() {
        let _ = worker.await;
    }
    fs::remove_dir_all(runtime).unwrap();
    if remove_target_afterward {
        let _ = fs::remove_dir(target);
    }
    assert!(
        bounded && active == 0,
        "silent inventory retained its control operation and helper until explicit disable (active_work={active})"
    );
}
