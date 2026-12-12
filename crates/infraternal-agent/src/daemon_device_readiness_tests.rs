//! The device-side readiness check (#893): it passes only on the marker and a clean exit,
//! answers every failure with one fixed word, never puts the command's output in its reply,
//! and refuses an account the link may not use.
//!
//! The command is played by a stand-in shim at the session's rendezvous, driven through the
//! real relay, as `readiness_exit_tests` does.

use super::*;
use crate::sessions::Reader;
use infraternal_shim::frame::{MULTI_WRITER, SEQUENCED_INPUT, SESSION_OWNER};
use infraternal_test_support::SocketTempDir;

/// Output that looks like a real command's, to prove it never reaches a reply.
const PRIVATE_OUTPUT: &[u8] = b"uid=1000(alice) secret-path\n";

/// A stand-in readiness command: its fixture, state directory, session id and the task
/// playing the shim.
struct FakeCommand {
    /// Owns the private directory the rendezvous lives in.
    _fixture: SocketTempDir,
    /// The state directory.
    state: PathBuf,
    /// The session id.
    id: [u8; 16],
    /// The shim's task.
    shim: tokio::task::JoinHandle<()>,
}

impl FakeCommand {
    /// Bind a stand-in shim that prints `output` once the relay has attached, then exits with
    /// `status`.
    fn start(output: &'static [u8], status: i32) -> Self {
        let id = *uuid::Uuid::new_v4().as_bytes();
        let fixture = crate::socket_test_dir(format!(
            "state/sessions/{}.sock",
            uuid::Uuid::from_bytes(id).simple()
        ));
        let state = sessions::state(Some(fixture.path().join("state"))).unwrap();
        let listener = tokio::net::UnixListener::bind(sessions::rendezvous(&state, id)).unwrap();
        let shim = tokio::spawn(async move {
            let hello = Shim::Hello {
                version: 1,
                caps: SEQUENCED_INPUT | MULTI_WRITER | SESSION_OWNER,
                session: id,
                pid: std::process::id(),
                cols: COLS,
                rows: ROWS,
                created: 0,
                head: 0,
                start: 0,
            };
            let (mut data, _) = listener.accept().await.unwrap();
            sessions::send(&mut data, &hello).await.unwrap();
            let mut reader = Reader::default();
            // The data link attaches and selects its writer.
            loop {
                match reader.read(&mut data).await.unwrap() {
                    Shim::SelectWriter(_) => break,
                    Shim::Attach(_) => {}
                    other => panic!("unexpected data frame before the writer: {other:?}"),
                }
            }
            // The ownership link asks for the input state once.
            let (mut owner, _) = listener.accept().await.unwrap();
            sessions::send(&mut owner, &hello).await.unwrap();
            let mut control = Reader::default();
            assert_eq!(
                control.read(&mut owner).await.unwrap(),
                Shim::Attach(SESSION_OWNER)
            );
            assert_eq!(
                control.read(&mut owner).await.unwrap(),
                Shim::InputStateRequest
            );
            sessions::send(&mut owner, &Shim::InputState(0, 0))
                .await
                .unwrap();
            // The data link reads from the start; the command then prints and exits.
            loop {
                match reader.read(&mut data).await.unwrap() {
                    Shim::InputStateRequest => {
                        sessions::send(&mut data, &Shim::InputState(0, 0))
                            .await
                            .unwrap();
                    }
                    Shim::ReadFrom(_) => break,
                    _ => {}
                }
            }
            sessions::send(&mut data, &Shim::Output(0, output.to_vec()))
                .await
                .unwrap();
            let end = u64::try_from(output.len()).unwrap();
            sessions::send(&mut data, &Shim::Exited(status, end))
                .await
                .unwrap();
            // A private shim closes both sockets without writing an ended record.
            drop((data, owner));
        });
        Self {
            _fixture: fixture,
            state,
            id,
            shim,
        }
    }

    /// Run the check's output half against this command.
    async fn check(self) -> Result<(), Reason> {
        let path = sessions::rendezvous(&self.state, self.id);
        let outcome = tokio::time::timeout(BOUND, read_marker(path, self.id))
            .await
            .expect("the check finishes");
        // A shim still waiting for a link the check never made must not hang the test; one
        // that finished re-raises its own assertion failures.
        if let Ok(joined) = tokio::time::timeout(Duration::from_secs(5), self.shim).await {
            joined.unwrap();
        }
        let _ = std::fs::remove_dir_all(&self.state);
        outcome
    }
}

/// The fixed command's marker and a clean exit pass, and the reply is exactly `{"ok":true}`.
#[tokio::test]
async fn the_marker_and_a_clean_exit_pass() {
    let outcome = FakeCommand::start(b"infraternal-ready\r\n", 0)
        .check()
        .await;
    assert_eq!(outcome, Ok(()));
    assert_eq!(reply(outcome), br#"{"ok":true}"#);
}

/// Output without the marker fails as `marker_mismatch`, and the reply carries none of it.
#[tokio::test]
async fn output_without_the_marker_fails_and_never_reaches_the_reply() {
    let outcome = FakeCommand::start(PRIVATE_OUTPUT, 0).check().await;
    assert_eq!(outcome, Err(Reason::MarkerMismatch));
    let json = reply(outcome);
    assert_eq!(json, br#"{"ok":false,"reason":"marker_mismatch"}"#);
    assert!(
        !json
            .windows(b"secret".len())
            .any(|window| window == b"secret")
    );
}

/// The marker followed by a failed exit is not ready.
#[tokio::test]
async fn the_marker_with_a_failed_exit_fails() {
    let outcome = FakeCommand::start(b"infraternal-ready\r\n", 1)
        .check()
        .await;
    assert_eq!(outcome, Err(Reason::MarkerMismatch));
}

/// An exit notice for another session, or one without the marker, never passes; a notice
/// that is not an exit is not an outcome at all.
#[test]
fn only_this_sessions_clean_exit_after_the_marker_passes() {
    let id = [7; 16];
    let exited = |session: [u8; 16], status: i32| {
        serde_json::to_vec(&serde_json::json!({
            "type": "terminal.exited",
            "session_id": uuid::Uuid::from_bytes(session).to_string(),
            "status": status,
            "final_seq": "19",
        }))
        .unwrap()
    };
    let marked = b"$ infraternal-ready\r\n";
    assert_eq!(exit_outcome(&exited(id, 0), id, marked), Some(Ok(())));
    assert_eq!(
        exit_outcome(&exited([8; 16], 0), id, marked),
        Some(Err(Reason::MarkerMismatch))
    );
    assert_eq!(
        exit_outcome(&exited(id, 0), id, b"infraternal-rea"),
        Some(Err(Reason::MarkerMismatch))
    );
    assert_eq!(
        exit_outcome(&exited(id, 2), id, marked),
        Some(Err(Reason::MarkerMismatch))
    );
    assert_eq!(
        exit_outcome(br#"{"type":"terminal.replay_complete"}"#, id, marked),
        None
    );
}

/// A check that does not finish within its bound answers `timeout`.
#[tokio::test]
async fn a_check_past_its_bound_times_out() {
    let outcome = bounded(Duration::from_millis(10), std::future::pending()).await;
    assert_eq!(outcome, Err(Reason::Timeout));
    assert_eq!(
        reply(outcome),
        br#"{"ok":false,"reason":"timeout"}"#.to_vec()
    );
}

/// The request names one account and nothing else, and only one the link may use.
#[test]
fn the_request_names_only_an_allowed_account() {
    let me = nix::unistd::Uid::effective().as_raw();
    let mine = format!(r#"{{"uid":{me}}}"#);
    assert_eq!(request(mine.as_bytes(), Some(me)), Ok(me));
    assert_eq!(request(mine.as_bytes(), None), Ok(me));
    // Another account than the enrolled one, on an enrolled link.
    let other = format!(r#"{{"uid":{}}}"#, me.wrapping_add(1));
    assert_eq!(request(other.as_bytes(), Some(me)), Err(Reason::Permission));
    // A rootless agent can only name itself, even with no enrolled account.
    if !nix::unistd::Uid::effective().is_root() {
        assert_eq!(request(other.as_bytes(), None), Err(Reason::Permission));
    }
    // The server cannot add a command, a size or anything else.
    for input in [
        format!(r#"{{"uid":{me},"command":"id"}}"#),
        format!(r#"{{"uid":{me},"cols":200}}"#),
        String::from("{}"),
        String::from("[0]"),
        // A positional array naming the right account is still not the declared object.
        format!("[{me}]"),
        format!(" [{me}]"),
        format!(r#"{{"uid":"{me}"}}"#),
    ] {
        assert_eq!(
            request(input.as_bytes(), Some(me)),
            Err(Reason::Invalid),
            "{input}"
        );
    }
    let oversized = vec![b' '; infraternal_plugin_api::channel::MAX_CONTROL_JSON + 1];
    assert_eq!(request(&oversized, Some(me)), Err(Reason::Invalid));
}

/// Every failure is `{"ok":false,"reason":<word>}` with a distinct fixed word and no other key.
#[test]
fn every_reason_is_one_fixed_word() {
    let mut words = std::collections::BTreeSet::new();
    for reason in Reason::ALL {
        let json: serde_json::Value = serde_json::from_slice(&reply(Err(reason))).unwrap();
        let object = json.as_object().unwrap();
        assert_eq!(object.len(), 2, "{reason:?}");
        assert_eq!(json["ok"], serde_json::Value::Bool(false));
        assert_eq!(json["reason"], reason.word());
        assert!(
            reason
                .word()
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        );
        assert!(words.insert(reason.word()), "{reason:?} repeats a word");
    }
}

/// Terminal refusals keep their own words where the check has the same case, and the rest
/// fall back to the caller's word.
#[test]
fn terminal_refusals_map_to_fixed_words() {
    for (refusal, reason) in [
        (
            OpenRefusal::HostMemoryLow {
                available_mib: 1,
                session_count: 2,
            },
            Reason::HostMemoryLow,
        ),
        (
            OpenRefusal::NoLogin {
                execution_uid: Some(1000),
            },
            Reason::NoLogin,
        ),
        (OpenRefusal::NoSystemd, Reason::NoSystemd),
        (OpenRefusal::ProbeTimeout, Reason::Timeout),
        (OpenRefusal::Permission, Reason::Permission),
        (OpenRefusal::ResourceUnavailable, Reason::SpawnFailed),
        (OpenRefusal::HostUpgrading, Reason::SpawnFailed),
        (OpenRefusal::Invalid, Reason::SpawnFailed),
    ] {
        assert_eq!(
            Reason::from_refusal(refusal, Reason::SpawnFailed),
            reason,
            "{refusal:?}"
        );
    }
    let no_systemd = io::Error::new(io::ErrorKind::Unsupported, crate::logins::NoSystemd);
    assert_eq!(launch_reason(&no_systemd), Reason::NoSystemd);
    assert_eq!(
        launch_reason(&io::Error::other("spawn failed")),
        Reason::SpawnFailed
    );
}
