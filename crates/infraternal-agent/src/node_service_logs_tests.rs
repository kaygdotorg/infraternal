//! Refuse invalid admissions and deliveries on a live TLS connection.

use super::*;
use crate::node_logs::DELIVER_ACTION;
use serde_json::json;

/// Accept the same live producer only with its current peer, write scope and empty request.
#[tokio::test]
async fn logs_admission_refuses_invalid_authority_or_request() {
    let fixture = Fixture::new().await;
    let source = Uuid::new_v4();
    let deliver = |peer| Grant::LogsDeliver {
        assignment: fixture.assignment,
        peer,
    };
    for (reason, subject, grant, scope, request) in [
        (
            "nonempty request",
            Subject::Node(source),
            deliver(2),
            Scope::Write,
            json!({"extra": true}),
        ),
        (
            "other mesh identity",
            Subject::Node(source),
            deliver(3),
            Scope::Write,
            json!({}),
        ),
        (
            "read-only scope",
            Subject::Node(source),
            deliver(2),
            Scope::Read,
            json!({}),
        ),
        (
            "read grant",
            Subject::Person(fixture.person),
            Grant::LogsRead { machine: source },
            Scope::Read,
            json!({}),
        ),
        (
            "person with a delivery grant",
            Subject::Person(fixture.person),
            deliver(2),
            Scope::Write,
            json!({}),
        ),
    ] {
        let permission = fixture.permit_as(subject, grant, &[scope]);
        assert!(
            fixture.logs_request(&permission, request).await.is_err(),
            "{reason}"
        );
    }
    assert!(
        fixture
            .admit_logs(&fixture.logs_permit(source))
            .await
            .is_ok()
    );
}

/// Send one frame and require the collector to close before acknowledging it.
async fn expect_delivery_refused(producer: &mut Client, action: &str, input: &[u8], reason: &str) {
    producer
        .send(&Frame::Call {
            call_id: 2,
            action_id: action,
            input_json: input,
        })
        .await
        .unwrap();
    let reply = tokio::time::timeout(BOUND, producer.receive())
        .await
        .expect("node kept the rejected delivery open");
    assert!(
        reply.is_err(),
        "{reason} left the stream open or received a reply"
    );
}

/// An oversized, misrouted or invalid snapshot cannot get a write acknowledgement.
#[tokio::test]
async fn logs_delivery_refuses_oversize_unknown_action_and_invalid_snapshots() {
    let fixture = Fixture::new().await;
    let source = Uuid::new_v4();
    let permission = fixture.logs_permit(source);
    let group = json!({"event": "service_failed", "repeat": 1});
    let snapshot = |captured, groups| {
        serde_json::to_vec(&json!({"captured": captured, "groups": groups})).unwrap()
    };
    let captured = now();
    let fresh = snapshot(captured, vec![group.clone()]);
    let mut oversized = fresh.clone();
    oversized.resize(64 * 1024 + 1, b' ');
    for (reason, action, input) in [
        ("oversize", DELIVER_ACTION, oversized),
        ("unknown action", "logs.summary.unknown", fresh.clone()),
        (
            "stale snapshot",
            DELIVER_ACTION,
            snapshot(captured - 960, vec![group.clone()]),
        ),
        (
            "future snapshot",
            DELIVER_ACTION,
            snapshot(captured + 3_600, vec![group.clone()]),
        ),
        (
            "duplicate events",
            DELIVER_ACTION,
            snapshot(captured, vec![group.clone(), group]),
        ),
        (
            "zero repeats",
            DELIVER_ACTION,
            snapshot(
                captured,
                vec![json!({"event": "service_failed", "repeat": 0})],
            ),
        ),
    ] {
        let mut producer = fixture.admit_logs(&permission).await.unwrap();
        expect_delivery_refused(&mut producer, action, &input, reason).await;
    }
    let store = fixture.logs.store().await.unwrap();
    let stored = store
        .search(source, "failed", i64::try_from(captured).unwrap())
        .await
        .unwrap();
    assert_eq!(stored, [] as [infraternal_plugin_logs::Group; 0]);
    let mut producer = fixture.admit_logs(&permission).await.unwrap();
    producer
        .send(&Frame::Call {
            call_id: 2,
            action_id: DELIVER_ACTION,
            input_json: &fresh,
        })
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(BOUND, producer.receive())
            .await
            .unwrap()
            .unwrap(),
        Frame::Result {
            call_id: 2,
            ok: true,
            ..
        }
    ));
}

/// Native frames have no stream prefix. Model a connection bound to a non-control
/// ID at the adapter, so the real frame reader and collector see that ID.
struct NonControlLogs(Arc<dyn Handler>);

impl Handler for NonControlLogs {
    /// Keep the collector's real grant routing.
    fn serves(&self, grant: &Grant) -> bool {
        self.0.serves(grant)
    }

    /// Bind the server side before the real collector reads the delivery.
    fn serve(self: Arc<Self>, mut admitted: Admitted) -> Served {
        admitted.connection.bind(7);
        Arc::clone(&self.0).serve(admitted)
    }
}

/// A valid delivery is refused when it arrives on a channel bound to another stream.
#[tokio::test]
async fn logs_delivery_refuses_a_non_control_stream() {
    let fixture = Fixture::with_handlers(IpAddr::from([127, 0, 0, 1]), |mut handlers| {
        let logs = handlers.pop().unwrap();
        handlers.push(Arc::new(NonControlLogs(logs)));
        handlers
    })
    .await;
    let mut producer = fixture
        .admit_logs(&fixture.logs_permit(Uuid::new_v4()))
        .await
        .unwrap();
    let input = serde_json::to_vec(
        &json!({"captured": now(), "groups": [{"event":"service_failed","repeat":1}]}),
    )
    .unwrap();
    expect_delivery_refused(&mut producer, DELIVER_ACTION, &input, "non-control stream").await;
}
