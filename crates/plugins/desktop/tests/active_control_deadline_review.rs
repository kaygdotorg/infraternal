//! Reviews solicited control retirement on an already active helper, separately from idle video [D203,D232,#146].
#![cfg(all(feature = "source", target_os = "linux"))]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use bytes::Bytes;
use infraternal_plugin_api::{
    AgentPlugin, ComponentPlugin, Operation,
    streams::{WireLane, WireProvider},
};
use infraternal_plugin_desktop::{
    protocol::{Size, Start, Target},
    source::SourceBridge,
    wire::WIRE,
};
use infraternal_protocol::{
    Frame,
    desktop::{Delivery, Message},
    encode_frame_into,
};
use std::{fs, io::Write, os::unix::fs::DirBuilderExt, path::PathBuf, sync::Arc, time::Duration};

/// Hang guard for fixture progress: the helper answering its opening and the python fixture
/// writing its marker. These waits check order, not speed, so the bound only has to catch a
/// fixture that never gets there. On a loaded CI host a test in this file that normally takes
/// milliseconds ran for over 60 s, and the old 3 s marker wait failed (#798). The same
/// bound catches a status call that the control deadline never ends.
const FIXTURE_HANG: Duration = Duration::from_secs(300);

struct Lane(tokio::sync::Notify);
impl WireLane for Lane {
    fn stream_id(&self) -> u32 {
        2
    }
    fn receive(&self) -> Operation<'_, Result<Bytes, ()>> {
        Box::pin(std::future::pending())
    }
    fn send<'a>(&'a self, _: &'a [u8]) -> Operation<'a, Result<(), ()>> {
        Box::pin(async {
            self.0.notify_one();
            Ok(())
        })
    }
    fn retire(&self) {}
}

/// Wait for a fixture marker to contain complete JSON, retrying while its writer is publishing.
/// `on_incomplete` runs after each missing or partial read so tests can coordinate a paused writer.
async fn wait_for_marker_json(
    path: &std::path::Path,
    timeout: Duration,
    mut on_incomplete: impl FnMut(),
) -> Result<serde_json::Value, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_parse_error = None;
    loop {
        match fs::read(path) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(value) => return Ok(value),
                Err(error) => last_parse_error = Some(error.to_string()),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("cannot read marker {}: {error}", path.display()));
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let detail = last_parse_error
                .map_or_default(|error| format!(": last JSON read was incomplete ({error})"));
            return Err(format!(
                "marker {} was not ready within {} ms{detail}",
                path.display(),
                timeout.as_millis()
            ));
        }
        on_incomplete();
        // sleep: retry marker reads until the writer publishes complete JSON.
        tokio::time::sleep(Duration::from_millis(10).min(remaining)).await;
    }
}

/// The active helper must retire after a silent solicited status reaches its control deadline.
#[tokio::test]
async fn active_helper_silent_status_retires_after_control_deadline() {
    // A relative private runtime keeps the owned helper socket within sun_path.
    let target = PathBuf::from("target");
    let remove_target_afterward = !target.exists();
    fs::create_dir_all(&target).unwrap();
    let runtime = target.join(format!("ac-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&runtime).unwrap();
    let executable = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/silent-surface-status.py"
    ));
    let mut bridge = SourceBridge::new(runtime.clone(), executable, 1);
    bridge.set_enabled(true).await.unwrap();
    let id = uuid::Uuid::from_u128(146);
    bridge
        .prepare(
            id,
            Start {
                passive_geometry: false,
                target: Target::Screen { display_id: 1 },
                size: Size {
                    width: 960,
                    height: 600,
                    canvas_width: 960.0,
                    canvas_height: 600.0,
                    backing_scale: 1.0,
                },
            },
        )
        .unwrap();
    let mut opening = Vec::new();
    encode_frame_into(
        &Frame::Desktop(Message::NativeAttach {
            attachment_id: &[8; 16],
            session_id: id.as_bytes(),
            delivery: Delivery::Reliable,
        }),
        &mut opening,
    )
    .unwrap();
    let lane = Arc::new(Lane(tokio::sync::Notify::new()));
    let started = tokio::time::Instant::now();
    let mut serving = tokio::spawn(bridge.serve(&WIRE, opening.into(), lane.clone()));
    // Wait for the helper's opening on the lane, but give up at once if serving ends first:
    // a helper start that misses its own deadline ends the worker and so `serve`, and nothing
    // else would notice until the hang guard ran out (#1034). The elapsed time only names
    // which deadline it was; nothing here asserts a speed.
    tokio::time::timeout(FIXTURE_HANG, async {
        tokio::select! { biased;
            () = lane.0.notified() => {}
            ended = &mut serving => panic!(
                "serve ended before the helper's opening, {} ms after it started: {ended:?}",
                started.elapsed().as_millis()
            ),
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no opening and serve still running after {FIXTURE_HANG:?}"));
    let input = serde_json::to_vec(&serde_json::json!({"session_id":id})).unwrap();
    let mut status = tokio::spawn(bridge.call_async("desktop.source.clock", &input).unwrap());
    let marker_path = runtime.join("received");
    // The control deadline retires the helper about 3 s after Status is sent,
    // however far the fixture got, so the marker is a race unless the fixture
    // outlives SIGTERM. It does (see the fixture), and the status call only ends
    // after the retired helper has exited. Once the status call ends, the marker
    // is either already published or never will be, so stop waiting then
    // instead of sitting out the whole hang guard (#798).
    let mut ended = None;
    let marker = tokio::select! { biased;
        marker = wait_for_marker_json(&marker_path, FIXTURE_HANG, || {}) => marker,
        result = &mut status => {
            ended = Some(result);
            wait_for_marker_json(&marker_path, Duration::ZERO, || {})
                .await
                .map_err(|error| format!("status ended before the helper recorded it: {error}"))
        }
    }
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(marker["kind"], 6);
    // The fixture never answers, so only the control deadline can end this call.
    // Ending at all proves the deadline; how fast is not this test's question,
    // and the bound only has to catch a call that never ends.
    let completed = match ended {
        Some(result) => Ok(result),
        None => tokio::time::timeout(FIXTURE_HANG, &mut status).await,
    };
    let bounded = matches!(completed, Ok(Ok(Err(_))));
    let active = bridge.status().active_work;
    bridge.set_enabled(false).await.unwrap();
    if !status.is_finished() {
        let _ = status.await;
    }
    let _ = serving.await.unwrap();
    let pid = marker["pid"].as_u64().unwrap();
    let retired = !PathBuf::from(format!("/proc/{pid}")).exists();
    fs::remove_dir_all(runtime).unwrap();
    // Keep parallel tests safe: remove only an empty parent that this test created.
    if remove_target_afterward {
        let _ = fs::remove_dir(target);
    }
    assert!(retired, "explicit disable did not join the owned helper");
    assert!(
        bounded && active == 0,
        "silent active status remains pending beyond the control deadline (active_work={active})"
    );
}

/// A reader must wait while a writer holds an empty or partial JSON marker open.
#[tokio::test(start_paused = true)]
async fn marker_reader_retries_while_writer_is_paused_with_empty_and_partial_json() {
    let directory = std::env::temp_dir().join(format!(
        "infraternal-marker-race-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("received");
    let mut writer = fs::File::create(&path).unwrap();

    let reader_path = path.clone();
    let observations = Arc::new(tokio::sync::Notify::new());
    let observed = Arc::clone(&observations);
    let reader = tokio::spawn(async move {
        wait_for_marker_json(&reader_path, Duration::from_secs(2), move || {
            observed.notify_one();
        })
        .await
    });
    // The writer stays paused until the reader confirms it observed the empty file.
    assert!(
        tokio::time::timeout(Duration::from_secs(3), observations.notified())
            .await
            .is_ok(),
        "reader did not observe the empty marker before its deadline"
    );

    writer.write_all(b"{\"kind\":").unwrap();
    writer.flush().unwrap();
    // The writer stays paused until the reader confirms it observed partial JSON.
    tokio::time::advance(Duration::from_millis(10)).await;
    assert!(
        tokio::time::timeout(Duration::from_secs(3), observations.notified())
            .await
            .is_ok(),
        "reader did not retry the partial marker before its deadline"
    );

    writer.write_all(b"6,\"pid\":123}").unwrap();
    writer.sync_all().unwrap();
    tokio::time::advance(Duration::from_millis(10)).await;
    let marker = reader.await.unwrap().unwrap();
    assert_eq!(marker["kind"], 6);
    assert_eq!(marker["pid"], 123);
    fs::remove_dir_all(directory).unwrap();
}

/// A marker that never becomes valid must stop retrying at its monotonic deadline.
#[tokio::test(start_paused = true)]
async fn marker_reader_stops_after_its_bounded_wait() {
    let directory = std::env::temp_dir().join(format!(
        "infraternal-marker-deadline-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("received");
    let _writer = fs::File::create(&path).unwrap();
    let reader_path = path.clone();
    let observations = Arc::new(tokio::sync::Notify::new());
    let observed = Arc::clone(&observations);
    let reader = tokio::spawn(async move {
        wait_for_marker_json(&reader_path, Duration::from_secs(1), move || {
            observed.notify_one();
        })
        .await
    });
    observations.notified().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let result = reader.await.unwrap();
    fs::remove_dir_all(directory).unwrap();
    assert!(
        result.unwrap_err().contains("was not ready within 1000 ms"),
        "an unfinished marker must report its bounded wait deadline"
    );
}
