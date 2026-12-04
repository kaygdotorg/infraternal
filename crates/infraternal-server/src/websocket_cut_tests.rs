//! The rule cut at the socket boundary: what a stream gets when the rules no
//! longer allow its shell's account, and what it gets when the database cannot
//! be read or the shell is already gone (#580, J1785 round 6).
use super::*;
use crate::embedded::AttachmentHandle;
use std::sync::{Arc, Mutex};

/// Everything the cut wrote to the browser socket.
type Sent = Arc<Mutex<Vec<Message>>>;

/// A socket sink that only records what is written to it.
fn recording_sink(sent: Sent) -> impl futures_util::Sink<Message, Error = axum::Error> + Unpin {
    Box::pin(futures_util::sink::unfold(
        sent,
        |sent, message: Message| async move {
            sent.lock().unwrap().push(message);
            Ok::<_, axum::Error>(sent)
        },
    ))
}

/// One socket's view: a person whose only rule was withdrawn, one open terminal
/// of theirs on a node, and one stream of this socket attached to it.
struct Cut {
    state: WebSocketState,
    user: String,
    attachments: HashMap<u32, ClientAttachment>,
    ended: EndedStreams,
    sent: Sent,
}

impl Cut {
    /// The fixture: a person with no rule, a shell that runs as account `a`, and one
    /// attached stream.
    async fn new() -> Self {
        let (pool, user, session) = database().await;
        let auth = Auth::new(
            pool.clone(),
            "auth.example.test",
            "https://auth.example.test",
        )
        .await
        .unwrap();
        let (socket, _peer) = tokio::net::UnixStream::pair().unwrap();
        let state =
            WebSocketState::new(auth, pool.clone(), EmbeddedAgent::from_test_socket(socket))
                .await
                .unwrap()
                .without_rule_engine();
        let host = uuid::Uuid::new_v4();
        // The shell runs as account "a"; the person has no rule at all now, so the
        // rules do not allow it: the verdict is withdrawn.
        sqlx::query(
            "INSERT INTO node_shells(session,host,person,account,created_at) VALUES (?,?,?,'a',0)",
        )
        .bind(session.as_slice())
        .bind(host.as_bytes().as_slice())
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
        let (output, _events) = mpsc::channel(8);
        let handle = AttachmentHandle::detached_for_test(2);
        let mut attachments = HashMap::new();
        attachments.insert(
            1,
            ClientAttachment {
                input: crate::websocket_input::InputQueue::new(handle.clone(), 1, output),
                handle,
                session_id: session,
                host_id: Some(host),
                owner: CloseOwner::of(&user),
                last_out_seq: 0,
                last_in_acked: 0,
                input_sent_end: 0,
                credit: 0,
                awaiting_ack: false,
                needs_snapshot: false,
            },
        );
        Self {
            state,
            user,
            attachments,
            ended: EndedStreams::default(),
            sent: Arc::default(),
        }
    }

    /// Apply the rule cut once; whether a stream is still owed a look.
    async fn cut(&mut self) -> Result<bool, ()> {
        let mut sink = recording_sink(self.sent.clone());
        let mut encode = Vec::new();
        cut_streams_the_rules_no_longer_allow(
            &self.state,
            &self.user,
            &mut self.attachments,
            &mut self.ended,
            &mut sink,
            &mut encode,
        )
        .await
    }

    /// The close codes written to the socket so far.
    fn closes(&self) -> Vec<u16> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter_map(|message| match message {
                Message::Binary(bytes) => match decode_muxed_frame(bytes).ok()?.frame {
                    Frame::Close { code, .. } => Some(code),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    /// Run `sql` on the pool's only connection.
    async fn sql(&self, sql: &'static str) {
        sqlx::query(sql).execute(&self.state.pool).await.unwrap();
    }
}

/// The closed-row lookup after a withdrawn verdict can fail while the verdict
/// itself was readable. That must neither end the shared socket nor cut a stream
/// on a guess: the stream stays, the decision is owed again, and once the row can
/// be read the stream gets the final access-ended close.
#[tokio::test]
async fn a_failed_closed_row_read_keeps_the_stream_and_is_decided_again() {
    let mut socket = Cut::new().await;
    socket.sql("PRAGMA foreign_keys=OFF").await;
    socket
        .sql("ALTER TABLE terminal_sessions RENAME TO hidden_terminal_sessions")
        .await;
    assert_eq!(socket.cut().await, Ok(true), "the whole decision is owed");
    assert!(socket.attachments.contains_key(&1), "the stream stays");
    assert!(socket.closes().is_empty(), "nothing was told to the viewer");
    socket
        .sql("ALTER TABLE hidden_terminal_sessions RENAME TO terminal_sessions")
        .await;
    assert_eq!(socket.cut().await, Ok(false));
    assert!(!socket.attachments.contains_key(&1));
    assert_eq!(socket.closes(), vec![CLOSE_ACCESS_ENDED]);
}

/// A withdrawn rule meets a shell that is already gone: the stream is left to its
/// own session-gone path (4404), never told "access ended".
#[tokio::test]
async fn a_rule_cut_leaves_an_already_closed_shell_to_its_own_gone_close() {
    let mut socket = Cut::new().await;
    socket
        .sql("UPDATE terminal_sessions SET closed_at=1, exit_status=0")
        .await;
    assert_eq!(socket.cut().await, Ok(false));
    assert!(
        socket.attachments.contains_key(&1),
        "left for the gone path"
    );
    assert!(
        socket.closes().is_empty(),
        "no access-ended close for a gone shell"
    );
}
