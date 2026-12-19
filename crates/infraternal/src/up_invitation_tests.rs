//! `up`'s approval redeem after the retire-previous step left (#1140, #1141).
//!
//! The Linux join (`run`) and a Mac's join (`macos_user::enroll_and_start`, both of its
//! modes) share [`wait_for_approval`], so one test covers both. A stand-in server
//! ([`super::TEST_EXCHANGE`]) answers `up`'s own requests: the test reads what `up` sent and
//! what it made of the answer, without TLS or a real server.

use super::{
    DeviceApproval, Failure, JoinInvitation, JoinMode, JoinRefusalReason, StatusCode,
    TEST_EXCHANGE, TestExchange, URL_SAFE_NO_PAD, Url, Zeroizing, encode_handoff, read_handoff,
    wait_for_approval,
};
use base64::Engine as _;
use std::{cell::RefCell, rc::Rc, time::Duration};

/// The server address the stand-in plays.
const ORIGIN: &str = "https://infra.example.org";

/// One request `up` sent: its path, its body and its `Prefer` value.
type Sent = (&'static str, Vec<u8>, Option<String>);

/// The invitation the server sends back once the owner approved `host_id` joining in `join`
/// mode.
fn invitation(host_id: uuid::Uuid, join: JoinMode) -> JoinInvitation {
    let (mode, execution_uid) = join.invitation();
    JoinInvitation {
        host_id,
        mode,
        execution_uid,
        public_origin: ORIGIN.to_owned(),
        token: URL_SAFE_NO_PAD.encode([7_u8; 32]),
        ca_der: "public-ca".to_owned(),
        https_der: None,
        https_system_roots: true,
        endpoint: None,
        server_name: "infra.example.org".to_owned(),
    }
}

/// A redeem answer with `status` and `body`, and no refusal reason or retry delay.
fn answer(status: StatusCode, body: Vec<u8>) -> crate::remote::ClientResponse {
    crate::remote::ClientResponse {
        status,
        retry_after: None,
        join_reason: None,
        body: Zeroizing::new(body),
    }
}

/// Answer `up`'s requests on this thread with `answers`, in order, and record each request.
/// Past the last answer the stand-in says `410 Gone`, which ends the wait.
fn serve(answers: Vec<crate::remote::ClientResponse>) -> Rc<RefCell<Vec<Sent>>> {
    let sent = Rc::new(RefCell::new(Vec::new()));
    let record = Rc::clone(&sent);
    let mut answers = answers.into_iter();
    let exchange: TestExchange = Box::new(
        move |path: &'static str, body: &[u8], preference: Option<&str>| {
            record
                .borrow_mut()
                .push((path, body.to_vec(), preference.map(str::to_owned)));
            answers
                .next()
                .unwrap_or_else(|| answer(StatusCode::GONE, Vec::new()))
        },
    );
    TEST_EXCHANGE.set(Some(exchange));
    sent
}

/// `up` redeems its approval with exactly `Prefer: wait=10` and the poll token, on Linux
/// (system mode) and on a Mac (system and user mode). The deleted retire-previous step put an
/// retirement value in that header (#1140, #1141); the exact match pins that it is gone.
/// The approved invitation is the server's, unchanged, and it is what the ordinary join hands
/// on: the root helper's payload carries it byte for byte (Linux), and the Mac joins with its
/// JSON, which is the same bytes.
///
/// Controls on the same path: a first answer that is still pending makes `up` ask again, so
/// the recorded list shows every poll, not only the last; and an invitation for another device
/// is refused, so the approved result is really checked before the join.
#[tokio::test(start_paused = true)]
async fn up_invitation_without_retirement() {
    let server = Url::parse(ORIGIN).unwrap();
    let host_id = uuid::Uuid::from_u128(0x1140);
    let approval = DeviceApproval {
        poll_token: Zeroizing::new("poll-token".to_owned()),
        user_code: "ABCD-EFGH".to_owned(),
        lifetime: Duration::from_secs(600),
    };
    let redeem: Sent = (
        "/auth/device-redeem",
        br#"{"token":"poll-token"}"#.to_vec(),
        Some("wait=10".to_owned()),
    );
    for join in [JoinMode::System, JoinMode::User(501)] {
        let issued = invitation(host_id, join);
        let issued_bytes = serde_json::to_vec(&issued).unwrap();
        let sent = serve(vec![
            answer(StatusCode::UNAUTHORIZED, Vec::new()),
            answer(StatusCode::OK, issued_bytes.clone()),
        ]);
        let approved = wait_for_approval(&server, &approval, host_id, ORIGIN, join).await;
        TEST_EXCHANGE.set(None);
        let mut approved = approved.unwrap();
        assert_eq!(*sent.borrow(), [redeem.clone(), redeem.clone()], "{join:?}");
        assert_eq!(
            serde_json::to_vec(&approved.0).unwrap(),
            issued_bytes,
            "{join:?}"
        );
        let payload = encode_handoff(&approved.0, b"pkcs8 test key", &[9; 32], &[]).unwrap();
        // Once handed on, the join token is wiped from `up`'s copy, as both joins do before
        // they install; the handoff still carries it.
        approved.wipe();
        assert_eq!(approved.0.token, String::new());
        let handoff = read_handoff(&mut &payload[..]).unwrap();
        assert_eq!(handoff.invitation.as_slice(), issued_bytes.as_slice());

        let elsewhere = invitation(uuid::Uuid::from_u128(0x1141), join);
        let sent = serve(vec![answer(
            StatusCode::OK,
            serde_json::to_vec(&elsewhere).unwrap(),
        )]);
        let refused = wait_for_approval(&server, &approval, host_id, ORIGIN, join).await;
        TEST_EXCHANGE.set(None);
        assert_eq!(
            refused.err(),
            Some(Failure::Refused(JoinRefusalReason::InvitationMismatch)),
            "{join:?}"
        );
        assert_eq!(*sent.borrow(), std::slice::from_ref(&redeem), "{join:?}");
    }
}
