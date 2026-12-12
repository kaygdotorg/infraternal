//! Setup's readiness step and the login checks around it, against a scripted infraternal agent.
//!
//! Readiness (#893, D422 as amended 2026-12-11, D491): the server asks the device's own
//! `terminal.readiness` check with the enrolled uid only, never opens or attaches a terminal,
//! refuses a device that does not offer the check without asking it anything, and turns
//! every answer into the readiness failure with fixed server text.
use super::*;
use bytes::{Buf, BytesMut};
use infraternal_protocol::{DecodeError, Frame, decode_muxed_frame, encode_muxed_frame_into};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::mpsc,
};

/// The scripted answers of one fake device.
#[derive(Clone, Copy)]
struct Replies {
    /// The `terminal.login.restore` reply; a restore without one fails the test.
    restoration: Option<&'static [u8]>,
    /// Whether `terminal.login.prepare` succeeds; a preparation without one fails the test.
    preparation: Option<bool>,
    /// The `terminal.readiness` reply; a readiness call without one fails the test.
    readiness: Option<&'static [u8]>,
}

/// What the fake device received: an action and its input, or a terminal attachment.
#[derive(Debug, PartialEq, Eq)]
enum Received {
    /// A control call: the action and its input JSON.
    Call(String, Vec<u8>),
    /// An `AttachTerm` on some stream.
    Attach,
}

/// The fake device's answer to one call, checking the trusted payloads it carries.
fn call_response(
    call_id: u32,
    action_id: &str,
    input_json: &[u8],
    replies: Replies,
) -> Frame<'static> {
    assert_ne!(
        action_id, "terminal.open",
        "the server opens no terminal on a device"
    );
    match action_id {
        "terminal.login.restore" => {
            let input: serde_json::Value = serde_json::from_slice(input_json).unwrap();
            assert_eq!(input["person"], Uuid::from_u128(0x88).to_string());
            Frame::Result {
                call_id,
                ok: true,
                json: replies.restoration.expect("unexpected restoration request"),
            }
        }
        "terminal.login.prepare" => {
            let input: serde_json::Value = serde_json::from_slice(input_json).unwrap();
            assert_eq!(input["person"], Uuid::from_u128(0x88).to_string());
            assert_eq!(input["account"], "deploy");
            Frame::Result {
                call_id,
                ok: replies.preparation.expect("unexpected login preparation"),
                json: br#"{"prepared":true}"#,
            }
        }
        "terminal.readiness" => Frame::Result {
            call_id,
            ok: true,
            json: replies.readiness.expect("unexpected readiness check"),
        },
        _ => Frame::Result {
            call_id,
            ok: true,
            json: b"{}",
        },
    }
}

/// Play one device on `socket` until the server hangs up, reporting what it received.
async fn device_peer(
    mut socket: UnixStream,
    replies: Replies,
    received: Option<mpsc::UnboundedSender<Received>>,
) {
    // Owned for the task's life: the spawned peer outlives its caller's borrows.
    let reporter = received;
    let mut pending = BytesMut::new();
    let mut reply = Vec::new();
    loop {
        let frame = loop {
            match decode_muxed_frame(&pending) {
                Ok(frame) => break frame,
                Err(DecodeError::Incomplete) => {
                    if socket.read_buf(&mut pending).await.unwrap() == 0 {
                        return;
                    }
                }
                Err(error) => panic!("invalid fixture frame: {error:?}"),
            }
        };
        let length = frame.wire_len;
        let response = match frame.frame {
            Frame::Hello { .. } => Some(Frame::Hello {
                version: 1,
                caps: 0,
                client_info: "readiness-peer",
            }),
            Frame::Call {
                call_id,
                action_id,
                input_json,
            } => {
                if let Some(reporter) = &reporter {
                    let _ =
                        reporter.send(Received::Call(action_id.to_owned(), input_json.to_vec()));
                }
                Some(call_response(call_id, action_id, input_json, replies))
            }
            Frame::AttachTerm { .. } => {
                if let Some(reporter) = &reporter {
                    let _ = reporter.send(Received::Attach);
                }
                Some(Frame::Close {
                    code: infraternal_protocol::CLOSE_NO_PRIVATE_PATH,
                    reason: infraternal_protocol::NO_PRIVATE_PATH_REASON,
                })
            }
            _ => None,
        };
        if let Some(response) = response {
            encode_muxed_frame_into(frame.stream_id, &response, &mut reply).unwrap();
            socket.write_all(&reply).await.unwrap();
        }
        pending.advance(length);
    }
}

/// A fake device that offers the readiness check (or not) and answers it with `readiness`,
/// with the channel its received calls arrive on.
fn readiness_device(
    offers: bool,
    readiness: Option<&'static [u8]>,
) -> (
    EmbeddedAgent,
    tokio::task::JoinHandle<()>,
    mpsc::UnboundedReceiver<Received>,
) {
    let (socket, peer) = UnixStream::pair().unwrap();
    let (sender, received) = mpsc::unbounded_channel();
    let task = tokio::spawn(device_peer(
        peer,
        Replies {
            restoration: None,
            preparation: None,
            readiness,
        },
        Some(sender),
    ));
    let caps = if offers {
        DEVICE_READINESS_CAPABILITY
    } else {
        0
    };
    let actor = EmbeddedAgent::from_test_socket(socket).with_peer_capabilities(caps);
    (actor, task, received)
}

/// The words the infraternal agent sends, in `ReadinessReason::ALL` order. A word added on
/// one side only fails here or in the agent's own word test.
const AGENT_WORDS: [&str; 9] = [
    "invalid",
    "permission",
    "no_login",
    "no_systemd",
    "host_memory_low",
    "unavailable",
    "spawn_failed",
    "timeout",
    "marker_mismatch",
];

/// Everything the device received so far. The fence call is answered only after every
/// earlier frame on the same ordered socket, so nothing sent before it can still be missing.
async fn received_after_fence(
    actor: &EmbeddedAgent,
    received: &mut mpsc::UnboundedReceiver<Received>,
) -> Vec<Received> {
    actor
        .call("host.facts.read".into(), b"{}".to_vec())
        .await
        .unwrap();
    let mut all = Vec::new();
    while let Ok(item) = received.try_recv() {
        all.push(item);
    }
    all
}

/// How many readiness checks the device was asked for, and whether any terminal was
/// opened or attached.
fn readiness_calls_and_terminals(received: &[Received]) -> (usize, bool) {
    let checks = received
        .iter()
        .filter(
            |item| matches!(item, Received::Call(action, _) if action == DEVICE_READINESS_ACTION),
        )
        .count();
    let terminals = received.iter().any(|item| {
        matches!(item, Received::Attach)
            || matches!(item, Received::Call(action, _) if action == "terminal.open")
    });
    (checks, terminals)
}

/// The public failure as the API serializes it.
fn public(failure: &Failure) -> serde_json::Value {
    serde_json::to_value(failure).unwrap()
}

/// A device that offers the check is asked once, with the enrolled uid and nothing else, and
/// `{"ok":true}` passes. No terminal is opened or attached.
#[tokio::test]
async fn readiness_asks_the_device_once_with_the_enrolled_uid() {
    let (actor, task, mut received) = readiness_device(true, Some(br#"{"ok":true}"#));
    tokio::time::timeout(Duration::from_secs(5), device_readiness(&actor, 1000))
        .await
        .unwrap()
        .unwrap();
    let all = received_after_fence(&actor, &mut received).await;
    assert_eq!(readiness_calls_and_terminals(&all), (1, false));
    let input = all
        .iter()
        .find_map(|item| match item {
            Received::Call(action, input) if action == DEVICE_READINESS_ACTION => Some(input),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(input).unwrap(),
        serde_json::json!({ "uid": 1000 })
    );
    task.abort();
}

/// A device whose Hello does not offer the check is never asked anything: the step fails at
/// readiness with the update hint, and there is no fallback to a terminal.
#[tokio::test]
async fn readiness_refuses_a_device_without_the_capability_and_asks_nothing() {
    let (actor, task, mut received) = readiness_device(false, None);
    let failure = device_readiness(&actor, 1000).await.unwrap_err();
    let wire = public(&failure);
    assert_eq!(wire["failed_step"], "readiness");
    assert_eq!(wire["log_tail"], serde_json::json!([READINESS_NOT_OFFERED]));
    let all = received_after_fence(&actor, &mut received).await;
    assert_eq!(readiness_calls_and_terminals(&all), (0, false));
    task.abort();
}

/// Each word the device can send becomes the readiness failure with its own fixed sentence,
/// in plain device words.
#[tokio::test]
async fn every_device_reason_maps_to_the_readiness_failure() {
    let mut details = std::collections::BTreeSet::new();
    for (reason, word) in ReadinessReason::ALL.into_iter().zip(AGENT_WORDS) {
        assert_eq!(serde_json::to_value(reason).unwrap(), word);
        let json: &'static [u8] = format!(r#"{{"ok":false,"reason":"{word}"}}"#)
            .into_bytes()
            .leak();
        let (actor, task, _received) = readiness_device(true, Some(json));
        let failure = device_readiness(&actor, 1000).await.unwrap_err();
        let wire = public(&failure);
        assert_eq!(wire["failed_step"], "readiness", "{word}");
        assert_eq!(
            wire["log_tail"],
            serde_json::json!([reason.detail()]),
            "{word}"
        );
        let detail = reason.detail();
        assert!(detail.contains("device"), "{word}: {detail}");
        assert!(
            !detail.contains("host") && !detail.contains("machine"),
            "{word}: {detail}"
        );
        details.insert(detail);
        task.abort();
    }
    // `invalid` and `permission` share one sentence; every other word has its own.
    assert_eq!(details.len(), AGENT_WORDS.len() - 1);
}

/// Anything but the two exact reply shapes fails closed with no detail, and nothing the device
/// added reaches the failure.
#[tokio::test]
async fn malformed_readiness_replies_fail_closed() {
    for json in [
        br#"{"ok":true,"reason":"timeout"}"#.as_slice(),
        br#"{"ok":false}"#.as_slice(),
        br#"{"ok":false,"reason":"device-text"}"#.as_slice(),
        br#"{"ok":false,"reason":"timeout","output":"uid=0(root)"}"#.as_slice(),
        br#"{"ok":true,"output":"uid=0(root)"}"#.as_slice(),
        br"[true]".as_slice(),
        b"".as_slice(),
    ] {
        let (actor, task, _received) = readiness_device(true, Some(json));
        let failure = device_readiness(&actor, 1000).await.unwrap_err();
        let wire = public(&failure);
        assert_eq!(wire["failed_step"], "readiness");
        assert_eq!(wire["log_tail"], serde_json::json!([]));
        let text = wire.to_string();
        assert!(
            !text.contains("uid=0") && !text.contains("device-text"),
            "{text}"
        );
        task.abort();
    }
}

/// The reply reader alone accepts exactly the two shapes.
#[test]
fn readiness_outcome_accepts_only_the_two_shapes() {
    assert!(readiness_outcome(br#"{"ok":true}"#).is_ok());
    assert!(readiness_outcome(br#" {"ok":true} "#).is_ok());
    assert!(readiness_outcome(br#"{"ok":false,"reason":"timeout"}"#).is_err());
    assert!(readiness_outcome(br#"{"ok":true,"reason":null}"#).is_ok());
    assert!(readiness_outcome(br"[true,null]").is_err());
}

/// Re-enrollment passes only on the exact `{"restored":true}` reply; any other shape fails closed.
#[tokio::test]
async fn reenrollment_requires_exact_restoration_acknowledgement() {
    for (json, success) in [
        (br#"{"restored":true}"#.as_slice(), true),
        (br#"{"restored":false}"#.as_slice(), false),
        (br"[true]".as_slice(), false),
        (br#"{"restored":true,"extra":1}"#.as_slice(), false),
        (br#"{"revoked":true}"#.as_slice(), false),
    ] {
        let (socket, peer) = UnixStream::pair().unwrap();
        let task = tokio::spawn(device_peer(
            peer,
            Replies {
                restoration: Some(json),
                preparation: None,
                readiness: None,
            },
            None,
        ));
        let actor = EmbeddedAgent::from_test_socket(socket);
        let outcome = restore_login_access(&actor, Uuid::from_u128(0x88)).await;
        assert_eq!(outcome.is_ok(), success);
        drop(actor);
        task.abort();
        let _ = task.await;
    }
}

/// Only the approved owner can spend a new enrollment's restore, and a second
/// open after its acknowledgement must not ask the host to restore again.
#[tokio::test]
async fn system_enrollment_restores_its_owner_once() {
    let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let owner = Uuid::from_u128(0x88);
    let host = Uuid::from_u128(0x89);
    sqlx::query("INSERT INTO users(id,name,owner,username,recovery_hash) VALUES (?,'Owner',1,'owner','test')")
        .bind(owner.to_string())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved,login_restore_pending) VALUES (?,?,'rootful',0,100,1,1)")
        .bind(host.as_bytes().as_slice())
        .bind(owner.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let hosts = RemoteHosts::default();
    let open = hosts.admit_terminal_open(host).unwrap();
    let (socket, peer) = UnixStream::pair().unwrap();
    let task = tokio::spawn(device_peer(
        peer,
        Replies {
            restoration: Some(br#"{"restored":true}"#),
            preparation: None,
            readiness: None,
        },
        None,
    ));
    let actor = EmbeddedAgent::from_test_socket(socket);
    assert!(
        open.restore_approved_login(&pool, host, owner, &actor)
            .await
            .is_err(),
        "an unconsumed invitation does not restore host access"
    );
    sqlx::query("INSERT INTO remote_join_tokens(host_id,mode,digest,issued_at,expires_at,consumed_at) VALUES (?,'rootful',zeroblob(32),100,1000,101)")
        .bind(host.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        open.restore_approved_login(&pool, host, Uuid::from_u128(0x90), &actor)
            .await
            .is_err(),
        "the approved restore belongs to one owner"
    );
    let (lost, peer) = UnixStream::pair().unwrap();
    drop(peer);
    let lost = EmbeddedAgent::from_test_socket(lost);
    assert!(
        open.restore_approved_login(&pool, host, owner, &lost)
            .await
            .is_err(),
        "a lost host must not spend the approved restore"
    );
    open.restore_approved_login(&pool, host, owner, &actor)
        .await
        .unwrap();
    drop(actor);
    task.abort();
    let _ = task.await;

    let (socket, peer) = UnixStream::pair().unwrap();
    drop(peer);
    let actor = EmbeddedAgent::from_test_socket(socket);
    open.restore_approved_login(&pool, host, owner, &actor)
        .await
        .expect("a later open has no restore command to send");
}

/// J1709 security test gap: `restore_approved_login` must refuse when unconfirmed
/// `remote_login_cleanup` or a `remote_host_removals` row exists for the host.
#[tokio::test]
async fn system_enrollment_restore_refuses_removing_or_unconfirmed_cleanup_host() {
    let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let owner = Uuid::from_u128(0x98);
    let host_cleanup = Uuid::from_u128(0x99);
    let host_removal = Uuid::from_u128(0x9a);
    sqlx::query(
        "INSERT INTO users(id,name,owner,username,recovery_hash) VALUES (?,'Owner',1,'owner','test')",
    )
    .bind(owner.to_string())
    .execute(&pool)
    .await
    .unwrap();
    for (idx, host) in [host_cleanup, host_removal].into_iter().enumerate() {
        sqlx::query(
            "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved,login_restore_pending) \
             VALUES (?,?,'rootful',0,100,1,1)",
        )
        .bind(host.as_bytes().as_slice())
        .bind(owner.to_string())
        .execute(&pool)
        .await
        .unwrap();
        let digest = [u8::try_from(idx + 1).unwrap(); 32];
        sqlx::query(
            "INSERT INTO remote_join_tokens(host_id,mode,digest,issued_at,expires_at,consumed_at) \
             VALUES (?,'rootful',?,100,1000,101)",
        )
        .bind(host.as_bytes().as_slice())
        .bind(digest.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id,confirmed) VALUES (?,?,0)")
        .bind(host_cleanup.as_bytes().as_slice())
        .bind(owner.to_string())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO remote_host_removals(host_id,owner_id,requested_at,uninstall,host_cleanup) \
         VALUES (?,?,102,1,'pending')",
    )
    .bind(host_removal.as_bytes().as_slice())
    .bind(owner.to_string())
    .execute(&pool)
    .await
    .unwrap();

    let hosts = RemoteHosts::default();
    let (socket, _peer) = UnixStream::pair().unwrap();
    let actor = EmbeddedAgent::from_test_socket(socket);
    let open_cleanup = hosts.admit_terminal_open(host_cleanup).unwrap();
    assert!(
        open_cleanup
            .restore_approved_login(&pool, host_cleanup, owner, &actor)
            .await
            .is_err(),
        "unconfirmed login cleanup must refuse restore"
    );
    let open_removal = hosts.admit_terminal_open(host_removal).unwrap();
    assert!(
        open_removal
            .restore_approved_login(&pool, host_removal, owner, &actor)
            .await
            .is_err(),
        "pending host removal must refuse restore"
    );
}

/// Fail readiness if the selected login refuses preparation.
#[tokio::test]
async fn readiness_refuses_a_host_whose_preferred_login_path_fails() {
    let (socket, peer) = UnixStream::pair().unwrap();
    let task = tokio::spawn(device_peer(
        peer,
        Replies {
            restoration: None,
            preparation: Some(false),
            readiness: None,
        },
        None,
    ));
    let actor = EmbeddedAgent::from_test_socket(socket);
    assert!(
        confirm_preferred_login(
            &actor,
            Uuid::from_u128(0x88),
            Some("deploy".into()),
            crate::embedded::LoginGrant::default(),
        )
        .await
        .is_err()
    );
    drop(actor);
    task.abort();
    let _ = task.await;
}

/// Prepare readiness with the same person, named account and grant as a terminal.
#[tokio::test]
async fn readiness_prepares_the_same_person_and_preferred_account_as_terminals() {
    let (socket, peer) = UnixStream::pair().unwrap();
    let task = tokio::spawn(device_peer(
        peer,
        Replies {
            restoration: None,
            preparation: Some(true),
            readiness: None,
        },
        None,
    ));
    let actor = EmbeddedAgent::from_test_socket(socket);
    confirm_preferred_login(
        &actor,
        Uuid::from_u128(0x88),
        Some("deploy".into()),
        crate::embedded::LoginGrant {
            accounts: ["deploy".to_owned()].into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    drop(actor);
    task.abort();
    let _ = task.await;
}
