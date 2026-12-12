//! A device's `terminal.session.ended` report is decoded only in its exact
//! shape, and the actor passes on only a report whose session its latest
//! census no longer lists (#893, #770, contracts/wire.md).
use super::*;

/// The exact report decodes; any other shape is not a report.
#[test]
fn only_the_exact_report_decodes() {
    let id = uuid::Uuid::from_bytes([9; 16]);
    for retired in [false, true] {
        let event = serde_json::to_vec(&serde_json::json!({
            "type": "terminal.session.ended", "session_id": id, "retired": retired,
        }))
        .unwrap();
        assert_eq!(
            decode_session_ended(&event),
            Some(SessionEnd {
                id: [9; 16],
                retired
            })
        );
    }
    let padded = format!(
        r#"{{"type":"terminal.session.ended","session_id":"{id}","retired":false}}{}"#,
        " ".repeat(1024)
    );
    for refused in [
        // An exit status never crosses (D475).
        serde_json::json!({"type":"terminal.session.ended","session_id":id,"retired":false,"status":0}).to_string(),
        serde_json::json!({"type":"terminal.session.ended","session_id":id}).to_string(),
        serde_json::json!({"type":"terminal.session.ended","session_id":"x","retired":false}).to_string(),
        serde_json::json!({"type":"terminal.exited","session_id":id,"retired":false}).to_string(),
        serde_json::json!({"type":"terminal.session.ended","session_id":id,"retired":0}).to_string(),
        // The array form a derived struct decoder would otherwise accept.
        serde_json::json!(["terminal.session.ended", id, false]).to_string(),
        padded,
    ] {
        assert_eq!(decode_session_ended(refused.as_bytes()), None, "{refused}");
    }
}

/// Write one control-stream Event to the actor.
async fn send_event(peer: &mut UnixStream, event: &serde_json::Value) {
    let json = serde_json::to_vec(event).unwrap();
    let mut frame = Vec::new();
    encode_muxed_frame_into(
        CONTROL_STREAM,
        &Frame::Event {
            sub_id: 0,
            event_json: &json,
        },
        &mut frame,
    )
    .unwrap();
    peer.write_all(&frame).await.unwrap();
}

/// A report for a session the census still lists is dropped; one for a session
/// the census dropped reaches the receivers.
#[tokio::test]
async fn the_actor_passes_on_only_reports_the_census_agrees_with() {
    let (server, mut peer) = UnixStream::pair().unwrap();
    let agent = EmbeddedAgent::from_test_socket(server);
    let mut inventory = agent.session_inventory();
    let mut ends = agent.session_ends();
    // Wait for the actor's Hello, then greet it.
    let mut receive = BytesMut::with_capacity(4096);
    let mut scratch = [0; 4096];
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let read = peer.read(&mut scratch).await.unwrap();
            assert_ne!(read, 0, "actor closed before greeting");
            receive.extend_from_slice(&scratch[..read]);
            if let Ok(decoded) = decode_muxed_frame(&receive)
                && matches!(decoded.frame, Frame::Hello { version: 1, .. })
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    let mut greeting = Vec::new();
    encode_muxed_frame_into(
        CONTROL_STREAM,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "session end fixture",
        },
        &mut greeting,
    )
    .unwrap();
    peer.write_all(&greeting).await.unwrap();

    let (live, gone) = (
        uuid::Uuid::from_bytes([1; 16]),
        uuid::Uuid::from_bytes([2; 16]),
    );
    send_event(
        &mut peer,
        &serde_json::json!({"type":"terminal.sessions.snapshot","session_ids":[live]}),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(1), inventory.changed())
        .await
        .unwrap()
        .unwrap();
    // The live one is listed: its report is a device bug and goes nowhere.
    send_event(
        &mut peer,
        &serde_json::json!({"type":"terminal.session.ended","session_id":live,"retired":false}),
    )
    .await;
    send_event(
        &mut peer,
        &serde_json::json!({"type":"terminal.session.ended","session_id":gone,"retired":false}),
    )
    .await;
    let first = tokio::time::timeout(Duration::from_secs(1), ends.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first,
        SessionEnd {
            id: [2; 16],
            retired: false
        }
    );
    assert!(matches!(
        ends.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
}
