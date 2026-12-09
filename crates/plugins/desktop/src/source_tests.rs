//! Exercises source admission and cleanup without starting a native helper [D198,D232], #146.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::protocol::{Size, Target};
use std::{future::Future, task::Poll};

/// A valid window capture request for tests that exercise bridge lifecycle.
fn start() -> Start {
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
    }
}

/// An unused lane lets the test detect admission before any helper can start.
struct UnusedLane;

impl WireLane for UnusedLane {
    /// Uses a fixed stream ID because this lane never sends a packet.
    fn stream_id(&self) -> u32 {
        1
    }

    /// Stays pending if the bridge incorrectly starts reading this lane.
    fn receive(&self) -> Operation<'_, Result<Bytes, ()>> {
        Box::pin(std::future::pending())
    }

    /// Stays pending if the bridge incorrectly starts writing this lane.
    fn send<'a>(&'a self, _: &'a [u8]) -> Operation<'a, Result<(), ()>> {
        Box::pin(std::future::pending())
    }

    /// Has no external resource to retire.
    fn retire(&self) {}
}

/// A concurrent join can publish failed cleanup after the attach precheck.
#[tokio::test]
async fn attach_rechecks_cleanup_after_concurrent_join() {
    let bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    bridge.set_enabled(true).await.unwrap();
    let id = Uuid::from_u128(1);
    bridge.prepare(id, start()).unwrap();
    let worker = Worker::new(
        watch::channel(false).0,
        None,
        None,
        tokio::spawn(async { Outcome::failed(Err(PluginError::Rejected)) }),
    );
    bridge
        .0
        .state
        .lock()
        .unwrap()
        .prepared
        .get_mut(&id)
        .unwrap()
        .worker = Some(worker.clone());
    let concurrent_join = worker.join.lock().await;
    bridge.retire_previous(id).await.unwrap();
    drop(concurrent_join);
    assert!(worker.retire().await.is_err());

    assert!(
        bridge
            .attach_capture(id, Arc::new(UnusedLane), Delivery::Reliable, [8; 16])
            .is_err(),
        "a later attach replaced a worker whose cleanup failed"
    );
    let state = bridge.0.state.lock().unwrap();
    assert!(Arc::ptr_eq(
        state.prepared[&id].worker.as_ref().unwrap(),
        &worker
    ));
}

/// A known session only accepts a lane while both the bridge and the record allow it.
#[tokio::test]
async fn attach_refuses_each_closed_admission_gate() {
    type CloseGate = fn(&mut State, Uuid);
    let cases: [(&str, CloseGate); 5] = [
        ("disabled", |state, _| {
            state.enabled = false;
        }),
        ("no desktop capability", |state, _| {
            state.native_caps = Some(0);
        }),
        ("stopping", |state, id| {
            state.prepared.get_mut(&id).unwrap().stopping = true;
        }),
        ("window gone", |state, id| {
            state.prepared[&id]
                .metadata
                .latch_gone(EndReason::WindowClosed);
        }),
        ("console changed", |state, id| {
            state.prepared[&id].metadata.console_changed();
        }),
    ];
    for (name, close_gate) in cases {
        let bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
        bridge.set_enabled(true).await.unwrap();
        let id = Uuid::from_u128(1);
        bridge.prepare(id, start()).unwrap();
        close_gate(&mut bridge.0.state.lock().unwrap(), id);
        let mut opening = Vec::new();
        infraternal_protocol::encode_frame_into(
            &Frame::Desktop(Message::NativeAttach {
                attachment_id: &[8; 16],
                session_id: id.as_bytes(),
                delivery: Delivery::Reliable,
            }),
            &mut opening,
        )
        .unwrap();
        let mut serving = bridge.serve(&WIRE, opening.into(), Arc::new(UnusedLane));
        let result = std::future::poll_fn(|cx| Poll::Ready(serving.as_mut().poll(cx))).await;
        assert_eq!(result, Poll::Ready(Err(())), "{name} admitted a lane");
        assert!(
            bridge.0.state.lock().unwrap().prepared[&id]
                .worker
                .is_none()
        );
    }
}

#[tokio::test]
async fn duplicate_stop_cannot_remove_a_new_uuid_generation() {
    let bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    bridge.set_enabled(true).await.unwrap();
    let id = Uuid::from_u128(1);
    bridge.prepare(id, start()).unwrap();
    let (released, cleanup) = oneshot::channel();
    let worker = Worker::new(
        watch::channel(false).0,
        None,
        None,
        tokio::spawn(async move {
            cleanup.await.unwrap();
            Outcome {
                output: Ok(Value::Null),
                cleanup: Ok(()),
            }
        }),
    );
    bridge
        .0
        .state
        .lock()
        .unwrap()
        .prepared
        .get_mut(&id)
        .unwrap()
        .worker = Some(worker);
    let mut first = Box::pin(bridge.stop(id));
    let mut duplicate = Box::pin(bridge.stop(id));
    // Poll both callers into the same cleanup before completing it. Keeping the
    // duplicate unpolled after the first completes makes UUID reuse deterministic.
    std::future::poll_fn(|context| {
        assert!(first.as_mut().poll(context).is_pending());
        assert!(duplicate.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    released.send(()).unwrap();
    first.await.unwrap();
    let mut replacement = start();
    replacement.target = Target::Screen { display_id: 2 };
    bridge.prepare(id, replacement.clone()).unwrap();
    duplicate.await.unwrap();
    assert!(bridge.status_value(Some(id)).is_ok());
    assert!(bridge.prepare(id, replacement).is_ok());
    assert_eq!(bridge.status_value(None).unwrap()["prepared_count"], 1);
}

#[tokio::test]
async fn replacement_leg_requires_successful_joined_previous_cleanup() {
    let bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    bridge.set_enabled(true).await.unwrap();
    let id = Uuid::from_u128(1);
    bridge.prepare(id, start()).unwrap();
    let worker = Worker::new(
        watch::channel(false).0,
        None,
        None,
        tokio::spawn(async {
            Outcome {
                output: Err(PluginError::Rejected),
                cleanup: Err(PluginError::Rejected),
            }
        }),
    );
    assert!(worker.retire().await.is_err());
    assert!(worker.finished());
    bridge
        .0
        .state
        .lock()
        .unwrap()
        .prepared
        .get_mut(&id)
        .unwrap()
        .worker = Some(worker);
    assert!(bridge.retire_previous(id).await.is_err());
}

/// A link that offers desktop lanes switches the source on by itself; one that
/// does not (an HTTPS link, or a server without app windows) leaves it off, and
/// a dropped link never switches it off again (#146, D349).
#[tokio::test]
async fn desktop_lanes_on_the_link_switch_the_source_on() {
    let mut bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    let id = Uuid::from_u128(7);
    AgentPlugin::transport_capabilities(&mut bridge, 0);
    assert!(bridge.prepare(id, start()).is_err(), "no lanes: still off");
    AgentPlugin::transport_capabilities(&mut bridge, WIRE.capability);
    assert!(bridge.prepare(id, start()).is_ok(), "lanes offered: on");
    AgentPlugin::transport_capabilities(&mut bridge, 0);
    assert!(bridge.0.state.lock().unwrap().enabled, "a drop keeps it on");
}

/// An explicit `desktop.down` in progress wins over a link coming up: the
/// switch is skipped while the lifecycle lock is held.
#[tokio::test]
async fn a_held_lifecycle_lock_blocks_the_automatic_switch() {
    let mut bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    // A clone shares the same state, as the explicit switch's caller would.
    let explicit = bridge.clone();
    let held = explicit.0.lifecycle.try_lock().unwrap();
    AgentPlugin::transport_capabilities(&mut bridge, WIRE.capability);
    assert!(!bridge.0.state.lock().unwrap().enabled);
    drop(held);
}

/// Registry capability refresh cannot override Off or recover its old session.
#[tokio::test]
async fn capability_refresh_and_explicit_on_cannot_revive_a_withdrawn_session() {
    let mut bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    let id = Uuid::from_u128(7);
    AgentPlugin::transport_capabilities(&mut bridge, WIRE.capability);
    bridge.prepare(id, start()).unwrap();

    bridge.set_enabled(false).await.unwrap();
    AgentPlugin::transport_capabilities(&mut bridge, WIRE.capability);
    assert!(!bridge.0.state.lock().unwrap().enabled);
    let stopped = bridge.prepare_capture(id, start(), 0, true).unwrap();
    assert_eq!(stopped["state"], "withdrawn");

    bridge.set_enabled(true).await.unwrap();
    let restarted = bridge.prepare_capture(id, start(), 0, true).unwrap();
    assert_eq!(restarted["state"], "gone");
    assert_eq!(restarted["reason"], "session_lost");
    assert!(bridge.0.state.lock().unwrap().prepared.is_empty());
    bridge.prepare(Uuid::from_u128(8), start()).unwrap();
}

/// A whole-screen session first shown for one console user is never shown
/// for another: a leg for someone else ends it for good, and the server's
/// next prepare reads `gone` (owner decision 2026-11-20, #146, D203 C2).
#[tokio::test]
async fn a_whole_screen_session_ends_when_the_person_at_the_screen_changes() {
    let bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    bridge.set_enabled(true).await.unwrap();
    let id = Uuid::from_u128(7);
    bridge.prepare(id, start()).unwrap();
    let metadata = bridge.0.state.lock().unwrap().prepared[&id]
        .metadata
        .clone();
    assert!(
        metadata.bind_console(None),
        "a same-user helper never changes person"
    );
    assert!(
        metadata.bind_console(Some(501)),
        "the first person binds the session"
    );
    assert!(
        metadata.bind_console(Some(501)),
        "the same person may reattach"
    );
    assert_eq!(bridge.prepare(id, start()).unwrap()["state"], Value::Null);
    assert!(
        !metadata.bind_console(Some(502)),
        "another person must not see it"
    );
    assert_eq!(bridge.prepare(id, start()).unwrap()["state"], "gone");
}

/// A running leg that sees the console change ends its session the same way.
#[test]
fn a_console_change_during_a_leg_latches_gone() {
    let metadata = Metadata::new(start(), 0);
    assert!(metadata.bind_console(Some(501)));
    metadata.console_changed();
    assert!(metadata.gone.load(Ordering::Acquire));
    assert_eq!(metadata.gone_reason(), EndReason::ConsoleUserChanged);
}

/// A missing permission stops capture retries and remains available to the browser's status request.
#[tokio::test]
async fn a_missing_permission_stops_capture_retries_with_a_named_state() {
    let bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    bridge.set_enabled(true).await.unwrap();
    let id = Uuid::from_u128(10);
    bridge.prepare(id, start()).unwrap();
    let metadata = bridge.0.state.lock().unwrap().prepared[&id]
        .metadata
        .clone();

    metadata.latch_missing_permission("screen_recording");

    let reply = bridge.prepare(id, start()).unwrap();
    assert_eq!(reply["state"], "permission_missing");
    assert_eq!(reply["permission"], "screen_recording");
    let status = bridge.clock(Some(id)).await.unwrap();
    assert_eq!(status["state"], "permission_missing");
    assert_eq!(status["permission"], "screen_recording");
    metadata.latch_missing_permission("unknown");
    assert_eq!(metadata.missing_permission(), Some("screen_recording"));
}

/// An input refused for want of Accessibility never ends the picture (#615, J1405): with the
/// helper gone, re-preparing the session (what the server does to reconnect) still answers
/// ready, the status explains the refusal, and an input accepted after the grant clears it.
#[tokio::test]
async fn an_accessibility_refusal_survives_helper_loss_and_clears_after_the_grant() {
    let bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    bridge.set_enabled(true).await.unwrap();
    let id = Uuid::from_u128(12);
    bridge.prepare(id, start()).unwrap();
    let metadata = bridge.0.state.lock().unwrap().prepared[&id]
        .metadata
        .clone();
    // The companion refused an input; then its helper ended (no worker remains).
    crate::source_worker::note_input_result_for_test(
        &metadata,
        br#"{"accepted":false,"reason":"permission_missing","permission":"accessibility"}"#,
    );
    let reconnect = bridge.prepare(id, start()).unwrap();
    assert_ne!(
        reconnect["state"], "permission_missing",
        "an input refusal ended the capture on reconnect: {reconnect}"
    );
    let status = bridge.clock(Some(id)).await.unwrap();
    assert_eq!(status["permission"], "accessibility");
    // Accessibility allowed; the next input reaches the Mac and the refusal is gone.
    crate::source_worker::note_input_result_for_test(&metadata, br#"{"accepted":true}"#);
    assert!(
        bridge.clock(Some(id)).await.is_err(),
        "with no live helper and no refusal, the clock has nothing to report"
    );
    // Screen Recording still ends the stream for good.
    metadata.latch_missing_permission("screen_recording");
    assert_eq!(
        bridge.prepare(id, start()).unwrap()["state"],
        "permission_missing"
    );
}

/// A console change tells the server why through the `gone` reply, so the viewer
/// hears "the person changed" (Close 4411), while a closed window keeps its
/// default reason, and the first reason a session latched stays (#146).
#[tokio::test]
async fn the_gone_reply_names_a_console_change_and_the_first_reason_stays() {
    let bridge = SourceBridge::new("missing-runtime".into(), "missing-helper".into(), 2);
    bridge.set_enabled(true).await.unwrap();
    let (changed, closed) = (Uuid::from_u128(8), Uuid::from_u128(9));
    for id in [changed, closed] {
        bridge.prepare(id, start()).unwrap();
    }
    let metadata = |id| {
        bridge.0.state.lock().unwrap().prepared[&id]
            .metadata
            .clone()
    };
    metadata(changed).console_changed();
    metadata(closed).latch_gone(EndReason::WindowClosed);
    metadata(closed).console_changed();
    assert_eq!(
        bridge.prepare(changed, start()).unwrap()["reason"],
        "console_user_changed"
    );
    assert_eq!(
        bridge.prepare(closed, start()).unwrap()["reason"],
        "window_closed"
    );
}

/// Every window list after the first carries the icons the agent holds, and
/// `Helper::send` refuses a body the validator refuses, which left the picker
/// unanswered until the agent restarted (J992, #146). This drives the real
/// path: icons absorbed from a helper's inventory, then the next List body,
/// then the validator. It covers the full key count and the longest bundle
/// identifier the store keeps, so the store and the validator cannot drift.
#[test]
fn every_later_window_list_passes_the_helpers_validator() {
    use base64::Engine;
    let png =
        base64::engine::general_purpose::STANDARD.encode(crate::app_icons::tests::png(64, 64, 0));
    let mut icons = crate::app_icons::IconStore::default();
    let first = list_request(&icons).unwrap();
    crate::protocol::validate_command(Kind::List, &first).unwrap();
    let longest = "a".repeat(256);
    let mut entries: Vec<Value> = (0..crate::protocol::MAX_KNOWN_ICONS + 4)
        .map(|n| json!({"bundle_id": format!("org.example.app{n}"), "app_version": "1.0+1", "png_64": png}))
        .collect();
    entries.push(json!({"bundle_id": longest, "app_version": "v".repeat(128), "png_64": png}));
    let mut inventory = json!({"windows": [], "app_icons": entries});
    icons.absorb(&mut inventory);
    let later = list_request(&icons).unwrap();
    let request: Value = serde_json::from_slice(&later).unwrap();
    assert_eq!(
        request["known_icons"].as_array().map(Vec::len),
        Some(crate::protocol::MAX_KNOWN_ICONS)
    );
    crate::protocol::validate_command(Kind::List, &later).unwrap();
}

/// While a session's input is refused, a fresh helper is asked at once, then, while each question
/// is answered, after 2, 4, 8, 16 and at most 30 s; clearing the refusal (an accepted input or the
/// live helper's yes) starts the pace over (#580). Time is passed in, so nothing here waits.
#[test]
fn the_fresh_accessibility_check_is_paced_and_resets_with_the_refusal() {
    let metadata = Metadata::new(start(), 0);
    let t0 = tokio::time::Instant::now();
    let at = |seconds: u64| t0 + std::time::Duration::from_secs(seconds);
    let mut asked = Vec::new();
    for second in 0..=90 {
        if metadata.fresh_check_due(at(second)) {
            metadata.fresh_check_answered(at(second));
            asked.push(second);
        }
    }
    assert_eq!(asked, [0, 2, 6, 14, 30, 60, 90]);
    // A cleared refusal resets the pace only when there was one to clear.
    metadata.clear_input_refusal();
    assert!(
        !metadata.fresh_check_due(at(91)),
        "nothing was refused, so the pace stays"
    );
    metadata.latch_missing_permission("accessibility");
    metadata.clear_input_refusal();
    assert!(
        metadata.fresh_check_due(at(91)),
        "a cleared refusal starts the pace over"
    );
    assert!(!metadata.fresh_check_due(at(92)));
    assert!(metadata.fresh_check_due(at(93)));
}

/// Only a live no beside a fresh yes means the live helper cannot see the grant (#580): a fresh
/// no (nothing granted yet) or an unreadable reply never retires the live helper.
#[test]
fn only_a_fresh_yes_against_a_live_no_marks_the_helper_stale() {
    let status = |allowed: Value| json!({"state": "on", "input": {"accessibility": allowed}});
    assert!(stale_helper(&status(json!(false)), &status(json!(true))));
    assert!(!stale_helper(&status(json!(false)), &status(json!(false))));
    assert!(!stale_helper(&status(json!(true)), &status(json!(true))));
    assert!(!stale_helper(
        &status(json!(false)),
        &json!({"state": "off"})
    ));
    assert!(!stale_helper(&status(json!(false)), &status(json!("yes"))));
}

/// A session whose input was refused for want of Accessibility, with its metadata.
fn refused_metadata() -> Metadata {
    let metadata = Metadata::new(start(), 0);
    metadata.latch_missing_permission("accessibility");
    assert!(metadata.input_refused());
    metadata
}

/// A helper status that reports Accessibility as `allowed`.
fn accessibility(allowed: bool) -> Value {
    json!({"state": "on", "input": {"accessibility": allowed}})
}

/// The clock's recheck while input is refused (#580): a live yes clears the refusal without
/// asking a fresh helper; a live no asks a fresh helper when one is due, and only its yes retires
/// the live helper; the next question waits for the pace.
#[tokio::test]
async fn a_live_no_asks_a_fresh_helper_and_its_yes_retires_the_live_one() {
    let t0 = tokio::time::Instant::now();
    let asked = std::cell::Cell::new(0);
    let fresh = |allowed: bool| {
        asked.set(asked.get() + 1);
        std::future::ready(Ok(accessibility(allowed)))
    };

    let metadata = refused_metadata();
    let decision = recheck_refused(&metadata, accessibility(true), t0, || fresh(true)).await;
    assert_eq!(decision, Recheck::Allowed(accessibility(true)));
    assert_eq!(asked.get(), 0, "a live yes needs no fresh helper");
    assert!(!metadata.input_refused(), "a live yes clears the refusal");

    let metadata = refused_metadata();
    let decision = recheck_refused(&metadata, accessibility(false), t0, || fresh(false)).await;
    assert_eq!(
        decision,
        Recheck::Refused,
        "a fresh no keeps the live helper"
    );
    assert_eq!(asked.get(), 1);

    let metadata = refused_metadata();
    let decision = recheck_refused(&metadata, accessibility(false), t0, || fresh(true)).await;
    assert_eq!(decision, Recheck::RetireHelper);
    assert_eq!(asked.get(), 2);
    let decision = recheck_refused(&metadata, accessibility(false), t0, || fresh(true)).await;
    assert_eq!(
        decision,
        Recheck::Refused,
        "the next question waits for the pace"
    );
    assert_eq!(asked.get(), 2);
    assert!(
        metadata.input_refused(),
        "only an accepted input or a live yes clears it"
    );
}

/// A fresh helper that could not answer does not grow the pace (#580): the question is due again
/// two seconds later, and the pace grows only from the first answered question.
#[tokio::test]
async fn a_failed_fresh_question_retries_without_growing_the_pace() {
    let t0 = tokio::time::Instant::now();
    let at = |seconds: u64| t0 + std::time::Duration::from_secs(seconds);
    let metadata = refused_metadata();
    let failed = || std::future::ready(Err(PluginError::Rejected));
    let decision = recheck_refused(&metadata, accessibility(false), at(0), failed).await;
    assert_eq!(decision, Recheck::Refused);
    assert!(
        !metadata.fresh_check_due(at(1)),
        "a failed question still waits"
    );
    let answered = || std::future::ready(Ok(accessibility(false)));
    assert_eq!(
        recheck_refused(&metadata, accessibility(false), at(2), answered).await,
        Recheck::Refused
    );
    assert!(!metadata.fresh_check_due(at(3)));
    assert!(
        metadata.fresh_check_due(at(4)),
        "the first answered question waits two seconds: the failure did not grow the gap"
    );
}
