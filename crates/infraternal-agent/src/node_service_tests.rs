//! The node listener end to end over real TLS, with a shim stand-in that speaks
//! the shim protocol on the session's rendezvous socket (contracts/node-service.md).
//! No server runs in any of these: admission is local (D416).

use super::*;
use crate::{node_terminals::Terminals, sessions};
use infraternal_plugin_api::{
    login_access::LoginGrant,
    mesh_view::{MeshPeer, MeshView},
};
use infraternal_plugin_remote::{
    node_fixtures,
    node_permission::{self, Scope},
    node_transport::Client,
};
use infraternal_shim::frame::{
    APPROXIMATE_SNAPSHOT, Frame as Shim, MULTI_WRITER, QUERY_REPLIES, SEQUENCED_INPUT,
    SHARED_WRITER,
};
use openssl::pkey::{PKey, Private};
use std::collections::BTreeMap;
use tokio::sync::mpsc;

/// How long any single step may take before the test fails.
const BOUND: Duration = Duration::from_secs(10);
/// What the stand-in shell prints when a viewer starts reading.
const PROMPT: &[u8] = b"ready$ \x1b[6n";

/// What the stand-in shim was asked to do.
#[derive(Debug, PartialEq, Eq)]
enum Asked {
    Writer(u32),
    Input(u64, Vec<u8>),
    Reply(Vec<u8>),
}

/// Answer one data link of the stand-in shim, echoing input.
async fn shim_link(
    mut link: tokio::net::UnixStream,
    session: [u8; 16],
    written: Arc<Mutex<HashMap<u32, u64>>>,
    asked: mpsc::UnboundedSender<Asked>,
) -> io::Result<()> {
    let caps =
        SEQUENCED_INPUT | MULTI_WRITER | APPROXIMATE_SNAPSHOT | SHARED_WRITER | QUERY_REPLIES;
    sessions::send(
        &mut link,
        &Shim::Hello {
            version: 1,
            caps,
            session,
            pid: std::process::id(),
            cols: 80,
            rows: 24,
            created: 0,
            head: 0,
            start: 0,
        },
    )
    .await?;
    let mut reader = sessions::Reader::default();
    let mut writer = 0;
    let mut head = 0;
    loop {
        match reader.read(&mut link).await? {
            Shim::SelectWriter(selected) => {
                writer = selected;
                let _ = asked.send(Asked::Writer(selected));
            }
            Shim::InputStateRequest => {
                let at = written
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&writer)
                    .copied()
                    .unwrap_or(0);
                sessions::send(&mut link, &Shim::InputState(at, at)).await?;
            }
            Shim::ReadFrom(_) => {
                sessions::send(&mut link, &Shim::Output(0, PROMPT.to_vec())).await?;
                head = PROMPT.len() as u64;
            }
            Shim::SequencedInput(seq, bytes) => {
                let end = seq + bytes.len() as u64;
                written
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(writer, end);
                let _ = asked.send(Asked::Input(seq, bytes.clone()));
                sessions::send(&mut link, &Shim::InputAck(end)).await?;
                let length = bytes.len() as u64;
                sessions::send(&mut link, &Shim::Output(head, bytes)).await?;
                head += length;
            }
            Shim::QueryReply(bytes) => {
                let _ = asked.send(Asked::Reply(bytes));
            }
            _ => {}
        }
    }
}

/// A node listener on loopback with one running stand-in shell.
struct Fixture {
    ca: Identity,
    grant: Identity,
    host: Uuid,
    person: Uuid,
    session: Uuid,
    client: PKey<Private>,
    address: SocketAddr,
    state: PathBuf,
    asked: mpsc::UnboundedReceiver<Asked>,
    service: Arc<NodeService>,
    terminals: Arc<Terminals>,
    /// Keeps the view live and lets tests apply a peer change.
    #[cfg_attr(
        not(feature = "logs"),
        expect(dead_code, reason = "keeps the fixture view live")
    )]
    mesh: watch::Sender<Option<MeshView>>,
    /// The test collector reached over the shared listener.
    #[cfg(feature = "logs")]
    logs: Arc<crate::node_logs::Logs>,
    /// The collector's assigned generation in a fresh fixture.
    #[cfg(feature = "logs")]
    assignment: Uuid,
    _tasks: Vec<Owned>,
    _directory: infraternal_test_support::SocketTempDir,
}

/// A mesh view whose only peer owns `peer`.
fn view(peer: IpAddr) -> MeshView {
    MeshView {
        node: 1,
        addresses: vec![IpAddr::from([127, 0, 0, 1])],
        interface: "lo".into(),
        userspace_filter: false,
        peers: BTreeMap::from([(
            2,
            MeshPeer {
                addresses: vec![peer],
                ssh_allowed: false,
            },
        )]),
    }
}

impl Fixture {
    /// A listener on loopback that admits a mesh peer at 127.0.0.1, with one running stand-in shell.
    async fn new() -> Self {
        Self::with_peer(IpAddr::from([127, 0, 0, 1])).await
    }

    /// The same listener, admitting only sources that `peer` owns.
    async fn with_peer(peer: IpAddr) -> Self {
        Self::with_handlers(peer, |handlers| handlers).await
    }

    /// Allow a test to supply a connection adapter around the same service handlers.
    async fn with_handlers(
        peer: IpAddr,
        adapt: impl FnOnce(Vec<Arc<dyn Handler>>) -> Vec<Arc<dyn Handler>>,
    ) -> Self {
        let session = Uuid::new_v4();
        let directory = crate::socket_test_dir(format!("state/sessions/{}.sock", session.simple()));
        let state = sessions::state(Some(directory.path().join("state"))).unwrap();
        let shim =
            tokio::net::UnixListener::bind(sessions::rendezvous(&state, session.into_bytes()))
                .unwrap();
        let (asked_tx, asked) = mpsc::unbounded_channel();
        let written = Arc::new(Mutex::new(HashMap::new()));
        let shim = Owned(tokio::spawn(async move {
            while let Ok((link, _)) = shim.accept().await {
                tokio::spawn(shim_link(
                    link,
                    session.into_bytes(),
                    Arc::clone(&written),
                    asked_tx.clone(),
                ));
            }
        }));
        let ca = node_fixtures::root();
        let host = Uuid::new_v4();
        let leaf = node_fixtures::host(&ca, host);
        let terminals = Arc::new(Terminals::new(state.clone(), PathBuf::from("/nonexistent")));
        #[cfg(feature = "logs")]
        let logs = crate::node_logs::Logs::shared(state.join("logs-summary.sqlite"));
        #[cfg(feature = "logs")]
        let assignment = Uuid::new_v4();
        #[cfg(feature = "logs")]
        logs.set_collector(Some(assignment));
        let service = NodeService::new(
            Node {
                host,
                roots: vec![ca.certificate.clone()],
                identity: Box::new(move || {
                    Ok(Identity {
                        certificate: leaf.certificate.clone(),
                        key: leaf.key.clone(),
                    })
                }),
                state: state.clone(),
            },
            adapt(vec![
                Arc::clone(&terminals) as Arc<dyn Handler>,
                #[cfg(feature = "logs")]
                logs.clone(),
            ]),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (mesh, views) = watch::channel(Some(view(peer)));
        let accept = Owned(tokio::spawn(
            Arc::clone(&service).accept_on(listener, views),
        ));
        Self {
            grant: node_fixtures::grant_key(&ca),
            ca,
            host,
            person: Uuid::new_v4(),
            session,
            client: PKey::generate_ed25519().unwrap(),
            address,
            state,
            asked,
            service,
            terminals,
            mesh,
            #[cfg(feature = "logs")]
            logs,
            #[cfg(feature = "logs")]
            assignment,
            _tasks: vec![shim, accept],
            _directory: directory,
        }
    }

    /// The public half of the fixture's client key.
    fn client_key(&self) -> [u8; 32] {
        self.client.raw_public_key().unwrap().try_into().unwrap()
    }

    /// A signed permission for `grant` with `scopes`.
    fn permit(&self, grant: Grant, scopes: &[Scope]) -> Vec<u8> {
        self.permit_as(Subject::Person(self.person), grant, scopes)
    }

    /// Sign one permission for a chosen caller kind using the common test CA.
    fn permit_as(&self, subject: Subject, grant: Grant, scopes: &[Scope]) -> Vec<u8> {
        let permission = Permission::new(
            subject,
            self.host,
            grant,
            scopes.to_vec(),
            self.client_key(),
            now(),
            now() + 60,
        );
        node_permission::sign(&permission, &self.grant.certificate, &self.grant.key).unwrap()
    }

    /// Sign one producer for the current assignment and fixture Mesh peer.
    #[cfg(feature = "logs")]
    fn logs_permit(&self, source: Uuid) -> Vec<u8> {
        self.permit_as(
            Subject::Node(source),
            Grant::LogsDeliver {
                assignment: self.assignment,
                peer: 2,
            },
            &[Scope::Write],
        )
    }

    /// Admit a logs producer through the same TLS path as terminals.
    #[cfg(feature = "logs")]
    async fn admit_logs(&self, permission: &[u8]) -> io::Result<Client> {
        self.logs_request(permission, serde_json::json!({})).await
    }

    /// Present the request verbatim so the collector decides what to accept.
    #[cfg(feature = "logs")]
    async fn logs_request(
        &self,
        permission: &[u8],
        request: serde_json::Value,
    ) -> io::Result<Client> {
        tokio::time::timeout(
            BOUND,
            Client::admit(
                self.address,
                self.host,
                std::slice::from_ref(&self.ca.certificate),
                permission,
                &self.client,
                request,
                None,
            ),
        )
        .await
        .expect("logs admission must finish")
        .map(|(client, _)| client)
    }

    /// A signed permission to read and type in the fixture's session.
    fn attach_permit(&self) -> Vec<u8> {
        self.permit(
            Grant::TerminalAttach {
                session: self.session,
            },
            &[Scope::Read, Scope::Write],
        )
    }

    /// Admit with `permission` and `key`, attaching to `session` in the same flight.
    async fn admit(
        &self,
        permission: &[u8],
        key: &PKey<Private>,
        session: Uuid,
    ) -> io::Result<Client> {
        let id = session.into_bytes();
        let attach = Frame::AttachTerm {
            session_id: &id,
            last_out_seq: 0,
            last_in_seq: 0,
        };
        let (mut client, reply) = tokio::time::timeout(
            BOUND,
            Client::admit(
                self.address,
                self.host,
                std::slice::from_ref(&self.ca.certificate),
                permission,
                key,
                serde_json::json!({"cols": 80, "rows": 24}),
                Some(&attach),
            ),
        )
        .await
        .expect("admission hung")?;
        assert!(reply["session_id"].is_string());
        client.send(&Frame::Credit { bytes: 1 << 20 }).await?;
        Ok(client)
    }

    /// The next thing the shim was asked, within the bound.
    async fn asked(&mut self) -> Asked {
        tokio::time::timeout(BOUND, self.asked.recv())
            .await
            .expect("the shim was not asked")
            .expect("the shim ended")
    }
}

/// Exercise the collector's admission and frame refusals over the node listener.
#[cfg(feature = "logs")]
#[path = "node_service_logs_tests.rs"]
mod logs_refusals;

/// Read until the output holds `marker`.
async fn output_until(client: &mut Client, marker: &[u8]) {
    let mut seen = Vec::new();
    while !seen.windows(marker.len()).any(|window| window == marker) {
        let frame = tokio::time::timeout(BOUND, client.receive())
            .await
            .expect("output stopped")
            .expect("connection closed");
        if let Frame::Output { bytes, .. } = frame {
            seen.extend_from_slice(bytes);
        }
    }
}

/// Wait until the node closes the connection; the close code of the last
/// `Close` frame it sent first, if any.
async fn closed(client: &mut Client) -> Option<u16> {
    tokio::time::timeout(BOUND, async {
        let mut code = None;
        while let Ok(frame) = client.receive().await {
            if let Frame::Close { code: sent, .. } = frame {
                code = Some(sent);
            }
        }
        code
    })
    .await
    .expect("the node kept the connection")
}

/// A permitted client attaches, types and resumes with the same writer.
#[tokio::test]
async fn a_permitted_client_attaches_types_and_resumes_with_the_same_writer() {
    let mut fixture = Fixture::new().await;
    let permission = fixture.attach_permit();
    let writer = crate::node_terminals::writer_id(&fixture.client_key(), fixture.session);
    let mut client = fixture
        .admit(&permission, &fixture.client, fixture.session)
        .await
        .unwrap();
    assert_eq!(fixture.asked().await, Asked::Writer(writer));
    output_until(&mut client, b"ready$ ").await;
    client
        .send(&Frame::Input {
            in_seq: 0,
            bytes: b"ls\n",
        })
        .await
        .unwrap();
    assert_eq!(fixture.asked().await, Asked::Input(0, b"ls\n".to_vec()));
    output_until(&mut client, b"ls\n").await;
    drop(client);
    // The same key resumes the same shim cursor: the node reports it as the Ack.
    let id = fixture.session.into_bytes();
    let attach = Frame::AttachTerm {
        session_id: &id,
        last_out_seq: 0,
        last_in_seq: 3,
    };
    let (mut again, _) = Client::admit(
        fixture.address,
        fixture.host,
        std::slice::from_ref(&fixture.ca.certificate),
        &permission,
        &fixture.client,
        serde_json::Value::Null,
        Some(&attach),
    )
    .await
    .unwrap();
    assert_eq!(fixture.asked().await, Asked::Writer(writer));
    let frame = tokio::time::timeout(BOUND, again.receive())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame, Frame::Ack { in_seq_acked: 3 });
}

/// A view-only client never reaches the shell with input.
#[tokio::test]
async fn a_view_only_client_never_reaches_the_shell_with_input() {
    let mut fixture = Fixture::new().await;
    let permission = fixture.permit(
        Grant::TerminalAttach {
            session: fixture.session,
        },
        &[Scope::Read],
    );
    for refused in [
        Frame::Input {
            in_seq: 0,
            bytes: b"rm\n",
        },
        Frame::Resize {
            cols: 1,
            rows: 1,
            px_w: 0,
            px_h: 0,
        },
        Frame::InputReply {
            query_seq: 7,
            bytes: b"\x1b[1;1R",
        },
    ] {
        let mut client = fixture
            .admit(&permission, &fixture.client, fixture.session)
            .await
            .unwrap();
        assert!(matches!(fixture.asked().await, Asked::Writer(_)));
        output_until(&mut client, b"ready$ ").await;
        client.send(&refused).await.unwrap();
        closed(&mut client).await;
    }
    assert!(
        fixture.asked.try_recv().is_err(),
        "nothing reached the shim"
    );
}

/// One query gets one reply from two direct viewers.
#[tokio::test]
async fn one_query_gets_one_reply_from_two_direct_viewers() {
    let mut fixture = Fixture::new().await;
    let first_key = PKey::generate_ed25519().unwrap();
    let permission = fixture.attach_permit();
    let mut first = fixture
        .admit(&permission, &fixture.client, fixture.session)
        .await
        .unwrap();
    assert!(matches!(fixture.asked().await, Asked::Writer(_)));
    let other = Permission::new(
        Subject::Person(fixture.person),
        fixture.host,
        Grant::TerminalAttach {
            session: fixture.session,
        },
        vec![Scope::Read, Scope::Write],
        first_key.raw_public_key().unwrap().try_into().unwrap(),
        now(),
        now() + 60,
    );
    let other =
        node_permission::sign(&other, &fixture.grant.certificate, &fixture.grant.key).unwrap();
    let mut second = fixture
        .admit(&other, &first_key, fixture.session)
        .await
        .unwrap();
    assert!(matches!(fixture.asked().await, Asked::Writer(_)));
    output_until(&mut first, b"ready$ ").await;
    output_until(&mut second, b"ready$ ").await;
    // The query's ESC sits at output position 7.
    let reply = Frame::InputReply {
        query_seq: 7,
        bytes: b"\x1b[1;1R",
    };
    first.send(&reply).await.unwrap();
    assert_eq!(fixture.asked().await, Asked::Reply(b"\x1b[1;1R".to_vec()));
    second.send(&reply).await.unwrap();
    second
        .send(&Frame::Input {
            in_seq: 0,
            bytes: b"x",
        })
        .await
        .unwrap();
    // The duplicate reply was dropped: the next thing the shim sees is typing.
    assert_eq!(fixture.asked().await, Asked::Input(0, b"x".to_vec()));
}

/// A permission attaches only its own session.
#[tokio::test]
async fn a_permission_attaches_only_its_own_session() {
    let mut fixture = Fixture::new().await;
    let elsewhere = fixture.permit(
        Grant::TerminalAttach {
            session: Uuid::new_v4(),
        },
        &[Scope::Read, Scope::Write],
    );
    // The service refuses before it answers: there is no such shell on this node.
    assert!(
        fixture
            .admit(&elsewhere, &fixture.client, fixture.session)
            .await
            .is_err()
    );
    assert!(fixture.asked.try_recv().is_err());
    // A permission for the live shell cannot attach to another session id.
    let mut client = fixture
        .admit(&fixture.attach_permit(), &fixture.client, Uuid::new_v4())
        .await
        .unwrap();
    closed(&mut client).await;
    assert!(fixture.asked.try_recv().is_err());
}

/// Bad permissions and stolen ones are not admitted.
#[tokio::test]
async fn bad_permissions_and_stolen_ones_are_not_admitted() {
    let mut fixture = Fixture::new().await;
    let permission = fixture.attach_permit();
    // Someone else's copy of a good permission.
    let thief = PKey::generate_ed25519().unwrap();
    assert!(
        fixture
            .admit(&permission, &thief, fixture.session)
            .await
            .is_err()
    );
    // A permission for another node.
    let mut other_node = Permission::new(
        Subject::Person(fixture.person),
        Uuid::new_v4(),
        Grant::TerminalAttach {
            session: fixture.session,
        },
        vec![Scope::Read],
        fixture.client_key(),
        now(),
        now() + 60,
    );
    let signed =
        node_permission::sign(&other_node, &fixture.grant.certificate, &fixture.grant.key).unwrap();
    assert!(
        fixture
            .admit(&signed, &fixture.client, fixture.session)
            .await
            .is_err()
    );
    // An expired one, and one signed by the node's own certificate.
    other_node.host = fixture.host;
    other_node.issued_at = now() - 600;
    other_node.expires_at = now() - 120;
    let expired =
        node_permission::sign(&other_node, &fixture.grant.certificate, &fixture.grant.key).unwrap();
    let own = node_fixtures::host(&fixture.ca, fixture.host);
    other_node.issued_at = now();
    other_node.expires_at = now() + 60;
    let forged = node_permission::sign(&other_node, &own.certificate, &own.key).unwrap();
    // A node subject is not a terminal viewer.
    other_node.subject = Subject::Node(fixture.host);
    let node_subject =
        node_permission::sign(&other_node, &fixture.grant.certificate, &fixture.grant.key).unwrap();
    for refused in [expired, forged, node_subject] {
        assert!(
            fixture
                .admit(&refused, &fixture.client, fixture.session)
                .await
                .is_err()
        );
    }
    assert!(fixture.asked.try_recv().is_err());
}

/// A revoked person is refused even with a current permission.
#[tokio::test]
async fn a_revoked_person_is_refused_even_with_a_current_permission() {
    // A root test run keeps revocation markers in the host's /run.
    if nix::unistd::Uid::effective().is_root() {
        return;
    }
    let mut fixture = Fixture::new().await;
    let permission = fixture.attach_permit();
    let locks = fixture.state.join("infraternal-login-locks");
    std::fs::create_dir_all(&locks).unwrap();
    std::fs::write(
        locks.join(format!("{}.revoked", fixture.person.simple())),
        [],
    )
    .unwrap();
    assert!(
        fixture
            .admit(&permission, &fixture.client, fixture.session)
            .await
            .is_err()
    );
    assert!(fixture.asked.try_recv().is_err());
}

/// A reused open permission finds its shell and never reopens an ended one.
#[tokio::test]
async fn a_reused_open_permission_finds_its_shell_and_never_reopens_an_ended_one() {
    let mut fixture = Fixture::new().await;
    let permission = fixture.permit(
        Grant::TerminalOpen {
            session: fixture.session,
            account: None,
            login: LoginGrant::default(),
        },
        &[Scope::Read, Scope::Write],
    );
    // The shell exists (as after a lost reply or an agent restart): attach, and
    // start nothing (the shim image here does not exist).
    let mut client = fixture
        .admit(&permission, &fixture.client, fixture.session)
        .await
        .unwrap();
    assert!(matches!(fixture.asked().await, Asked::Writer(_)));
    output_until(&mut client, b"ready$ ").await;
    drop(client);
    let socket = sessions::rendezvous(&fixture.state, fixture.session.into_bytes());
    infraternal_shim::ended::record(&socket, 0, 0).unwrap();
    assert!(
        fixture
            .admit(&permission, &fixture.client, fixture.session)
            .await
            .is_err()
    );
}

/// A source no mesh peer owns is closed before TLS.
#[tokio::test]
async fn a_source_no_mesh_peer_owns_is_closed_before_tls() {
    let fixture = Fixture::with_peer(IpAddr::from([10, 254, 0, 9])).await;
    let mut stream = tokio::net::TcpStream::connect(fixture.address)
        .await
        .unwrap();
    let mut byte = [0; 1];
    let read = tokio::time::timeout(BOUND, tokio::io::AsyncReadExt::read(&mut stream, &mut byte))
        .await
        .expect("the node kept a stranger's connection");
    assert!(matches!(read, Ok(0) | Err(_)));
    assert_eq!(fixture.service.refusals.load(Ordering::Relaxed), 0);
}

/// An unadmitted peer is bounded in bytes.
#[tokio::test]
async fn an_unadmitted_peer_is_bounded_in_bytes() {
    let fixture = Fixture::new().await;
    let roots = std::slice::from_ref(&fixture.ca.certificate);
    let (channel, _) = node_transport::connect(fixture.address, fixture.host, roots)
        .await
        .unwrap();
    // One frame announcing more than the bound, then more than the bound of it.
    let mut frame = Vec::new();
    encode_frame_into(
        &Frame::Call {
            call_id: ADMIT_CALL,
            action_id: ADMIT_ACTION,
            input_json: &vec![b' '; ADMISSION_BYTES * 2],
        },
        &mut frame,
    )
    .unwrap();
    // The node closes at the bound, so the write or the read after it fails.
    let _ = channel.write(&frame).await;
    let mut byte = [0; 1];
    let read = tokio::time::timeout(BOUND, channel.read(&mut byte))
        .await
        .expect("the node kept reading past the bound");
    assert!(matches!(read, Ok(0) | Err(_)));
}

/// The first frame of the largest valid admission, with the request room the
/// service promises, is inside the bytes a peer may send before it is admitted,
/// and the hex bound of the permission is exact.
#[test]
fn the_largest_valid_admission_fits_before_the_peer_is_admitted() {
    let permission = "ff".repeat(MAX_PERMISSION);
    let input = serde_json::to_vec(&serde_json::json!({
        "permission": permission,
        "proof": "ff".repeat(64),
        "request": "r".repeat(REQUEST_ROOM),
    }))
    .unwrap();
    let mut frame = Vec::new();
    infraternal_protocol::encode_frame_into(
        &Frame::Call {
            call_id: ADMIT_CALL,
            action_id: ADMIT_ACTION,
            input_json: &input,
        },
        &mut frame,
    )
    .unwrap();
    assert!(
        frame.len() + ENVELOPE_ROOM / 2 <= ADMISSION_BYTES,
        "{} bytes",
        frame.len()
    );
    assert_eq!(
        unhex(&permission, MAX_PERMISSION).unwrap().len(),
        MAX_PERMISSION
    );
    assert!(unhex(&format!("{permission}ff"), MAX_PERMISSION).is_none());
}

/// A stand-in service that answers every admission and then holds the connection.
struct Hold;

impl Handler for Hold {
    fn serves(&self, _: &Grant) -> bool {
        true
    }

    fn serve(self: Arc<Self>, mut admitted: Admitted) -> Served {
        Box::pin(async move {
            admitted.accept(&serde_json::json!({})).await?;
            // Held until the client closes, as a real service is.
            while admitted.receive.next(&admitted.connection).await.is_ok() {}
            Ok(())
        })
    }
}

/// One subject holds at most [`SUBJECT_CONNECTIONS`] admitted connections at a
/// time, and a closed one frees its place, so one person cannot exhaust the
/// node's handlers (D214).
#[tokio::test]
async fn a_subject_is_held_to_its_connection_bound() {
    let directory = crate::socket_test_dir("state/x");
    let state = sessions::state(Some(directory.path().join("state"))).unwrap();
    let ca = node_fixtures::root();
    let host = Uuid::new_v4();
    let leaf = node_fixtures::host(&ca, host);
    let service = NodeService::new(
        Node {
            host,
            roots: vec![ca.certificate.clone()],
            identity: Box::new(move || {
                Ok(Identity {
                    certificate: leaf.certificate.clone(),
                    key: leaf.key.clone(),
                })
            }),
            state,
        },
        vec![Arc::new(Hold)],
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_mesh, views) = watch::channel(Some(view(IpAddr::from([127, 0, 0, 1]))));
    let _accept = Owned(tokio::spawn(service.accept_on(listener, views)));
    let grant = node_fixtures::grant_key(&ca);
    let person = Uuid::new_v4();
    let connect = || async {
        let key = PKey::generate_ed25519().unwrap();
        let permission = Permission::new(
            Subject::Person(person),
            host,
            Grant::TerminalAttach {
                session: Uuid::new_v4(),
            },
            vec![Scope::Read],
            key.raw_public_key().unwrap().try_into().unwrap(),
            now(),
            now() + 60,
        );
        let signed = node_permission::sign(&permission, &grant.certificate, &grant.key).unwrap();
        tokio::time::timeout(
            BOUND,
            Client::admit(
                address,
                host,
                std::slice::from_ref(&ca.certificate),
                &signed,
                &key,
                serde_json::Value::Null,
                None,
            ),
        )
        .await
        .expect("admission hung")
    };
    let mut held = Vec::new();
    for _ in 0..SUBJECT_CONNECTIONS {
        held.push(connect().await.expect("within the bound"));
    }
    assert!(connect().await.is_err(), "one more than the bound");
    drop(held.pop());
    // The node notices the closed connection on its own schedule.
    let mut freed = false;
    for _ in 0..100 {
        if connect().await.is_ok() {
            freed = true;
            break;
        }
        // sleep: the node frees the slot when it sees the close.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(freed, "a closed connection frees its place");
}

/// The listener binds a mesh address, never a wildcard one that would answer on
/// every interface.
#[tokio::test]
async fn a_wildcard_address_is_never_listened_on() {
    for address in ["0.0.0.0:0", "[::]:0"] {
        assert_eq!(
            listen(address.parse().unwrap(), "lo").unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "{address}"
        );
    }
}

impl Fixture {
    /// An attach permission for the fixture's session issued at `issued`, lasting
    /// `lifetime` seconds, under `sign_in` when given.
    fn permit_between(&self, issued: u64, lifetime: u64, sign_in: Option<Uuid>) -> Permission {
        let permission = Permission::new(
            Subject::Person(self.person),
            self.host,
            Grant::TerminalAttach {
                session: self.session,
            },
            vec![Scope::Read, Scope::Write],
            self.client_key(),
            issued,
            issued + lifetime,
        );
        match sign_in {
            Some(id) => permission.under_sign_in(id),
            None => permission,
        }
    }

    /// `permission`, signed by the fixture's grant key.
    fn sign(&self, permission: &Permission) -> Vec<u8> {
        node_permission::sign(permission, &self.grant.certificate, &self.grant.key).unwrap()
    }
}

/// When a sign-in ends, its direct connections close and its permissions are
/// refused, while another sign-in's connection is untouched (provisional).
#[tokio::test]
async fn a_sign_out_closes_its_connections_and_refuses_its_permissions() {
    let fixture = Fixture::new().await;
    let signed_out = Uuid::new_v4();
    let staying = Uuid::new_v4();
    let leaving_key = PKey::generate_ed25519().unwrap();
    let mut permission = fixture.permit_between(now(), 60, Some(signed_out));
    permission.client_key = leaving_key.raw_public_key().unwrap().try_into().unwrap();
    let mut leaving = fixture
        .admit(&fixture.sign(&permission), &leaving_key, fixture.session)
        .await
        .unwrap();
    let mut other = fixture
        .admit(
            &fixture.sign(&fixture.permit_between(now(), 60, Some(staying))),
            &fixture.client,
            fixture.session,
        )
        .await
        .unwrap();
    crate::node_sign_ins::end(signed_out, None, crate::node_sign_ins::ALL).unwrap();
    closed(&mut leaving).await;
    // The same permission is refused afterwards, and the other sign-in still works.
    assert!(
        fixture
            .admit(&fixture.sign(&permission), &leaving_key, fixture.session)
            .await
            .is_err()
    );
    other
        .send(&Frame::Input {
            in_seq: 0,
            bytes: b"x",
        })
        .await
        .unwrap();
}

/// A permission the node admitted can be resumed after it expired, and one it
/// never admitted cannot (provisional).
#[tokio::test]
async fn an_admitted_permission_resumes_after_it_expired_and_no_other_does() {
    let fixture = Fixture::new().await;
    let long_ago = now() - 3_000;
    let admitted = fixture.permit_between(long_ago, 600, None);
    let stranger = fixture.permit_between(long_ago, 600, None);
    // The node admitted the first one while it was current.
    fixture.service.resumable.admitted(&admitted);
    assert!(
        fixture
            .admit(&fixture.sign(&admitted), &fixture.client, fixture.session)
            .await
            .is_ok()
    );
    assert!(
        fixture
            .admit(&fixture.sign(&stranger), &fixture.client, fixture.session)
            .await
            .is_err()
    );
    // A sign-out ends the right to resume.
    let sign_in = Uuid::new_v4();
    let under = fixture.permit_between(long_ago, 600, Some(sign_in));
    fixture.service.resumable.admitted(&under);
    crate::node_sign_ins::end(sign_in, None, crate::node_sign_ins::ALL).unwrap();
    assert!(
        fixture
            .admit(&fixture.sign(&under), &fixture.client, fixture.session)
            .await
            .is_err()
    );
}

/// An open permission for `session` of the fixture's person.
fn open_permission(fixture: &Fixture, session: Uuid, issued: u64, lifetime: u64) -> Permission {
    Permission::new(
        Subject::Person(fixture.person),
        fixture.host,
        Grant::TerminalOpen {
            session,
            account: None,
            login: LoginGrant::default(),
        },
        vec![Scope::Read, Scope::Write],
        fixture.client_key(),
        issued,
        issued + lifetime,
    )
}

/// A permission is resumable only once the service accepted it: one for a shell
/// that does not exist is refused by the service and must never be remembered
/// (J1668 P1).
#[tokio::test]
async fn a_permission_the_service_refused_is_never_resumable() {
    let fixture = Fixture::new().await;
    let missing = Uuid::new_v4();
    let permission = Permission::new(
        Subject::Person(fixture.person),
        fixture.host,
        Grant::TerminalAttach { session: missing },
        vec![Scope::Read, Scope::Write],
        fixture.client_key(),
        now(),
        now() + 60,
    );
    let signed = fixture.sign(&permission);
    assert!(
        fixture
            .admit(&signed, &fixture.client, missing)
            .await
            .is_err(),
        "no such shell: refused at service admission"
    );
    assert!(!fixture.service.resumable.may_resume(&permission));
    // One that was accepted is remembered.
    let live = fixture.permit_between(now(), 60, None);
    fixture
        .admit(&fixture.sign(&live), &fixture.client, fixture.session)
        .await
        .unwrap();
    assert!(fixture.service.resumable.may_resume(&live));
}

/// An open permission that expired never reaches shell creation: resuming it
/// needs the shell to be alive already, and then no open is attempted. Both
/// expiry points are covered: the permission's own time and the grant key's.
#[tokio::test]
async fn an_expired_open_permission_never_creates_a_shell() {
    let fixture = Fixture::new().await;
    let long_ago = now() - 3_000;
    let expired_key = node_fixtures::leaf(
        &fixture.ca,
        node_permission::GRANT_KEY_USAGE_OID,
        &[node_permission::GRANT_KEY_URI],
        -3_500,
        -1_000,
    );
    for (what, grant_key_expired) in [("permission time", false), ("grant key time", true)] {
        let issued = if grant_key_expired {
            now() - 2_000
        } else {
            long_ago
        };
        // Short enough to end before the expired grant key does.
        let lifetime = if grant_key_expired { 300 } else { 600 };
        let signer = if grant_key_expired {
            &expired_key
        } else {
            &fixture.grant
        };
        // The node admitted it while it was current, so it may be resumed.
        let absent = Uuid::new_v4();
        let permission = open_permission(&fixture, absent, issued, lifetime);
        fixture.service.resumable.admitted(&permission);
        let bytes = node_permission::sign(&permission, &signer.certificate, &signer.key).unwrap();
        assert!(
            fixture
                .admit(&bytes, &fixture.client, absent)
                .await
                .is_err(),
            "{what}: no shell, so the resume is refused"
        );
        assert_eq!(
            fixture.terminals.attempted_opens(),
            0,
            "{what}: no shell was created"
        );
        // With the shell alive, the same kind of permission resumes it, still without an open.
        let permission = open_permission(&fixture, fixture.session, issued, lifetime);
        fixture.service.resumable.admitted(&permission);
        let resumed = node_permission::sign(&permission, &signer.certificate, &signer.key).unwrap();
        fixture
            .admit(&resumed, &fixture.client, fixture.session)
            .await
            .unwrap_or_else(|error| panic!("{what}: live shell resume failed: {error}"));
        assert_eq!(
            fixture.terminals.attempted_opens(),
            0,
            "{what}: resume never opens"
        );
    }
}

/// With no word from the coordinator, an admitted connection ends when its local
/// bound does (D432): a cut that never reached the node still holds.
#[tokio::test]
async fn an_admitted_connection_ends_at_its_local_bound_without_the_coordinator() {
    let fixture = Fixture::new().await;
    fixture.service.set_stream_cap(1);
    let mut client = fixture
        .admit(
            &fixture.sign(&fixture.permit_between(now(), 60, Some(Uuid::new_v4()))),
            &fixture.client,
            fixture.session,
        )
        .await
        .unwrap();
    assert_eq!(
        closed(&mut client).await,
        Some(infraternal_protocol::CLOSE_ACCESS_ENDED),
        "the person is told access ended"
    );
}

/// A renewal moves the end of an open connection only when the grant key signed it
/// as a renewal: a permission's signature, a signature for another sign-in, person
/// or generation, and an unsigned word all leave the end where it was (D432).
#[tokio::test]
async fn only_a_signed_renewal_for_the_same_stream_moves_its_end() {
    let fixture = Fixture::new().await;
    let sign_in = Uuid::new_v4();
    let wall = now();
    let mut client = fixture
        .admit(
            &fixture.sign(
                &fixture
                    .permit_between(wall, 1, Some(sign_in))
                    .at_generation(3)
                    .with_stream_until(wall + 2),
            ),
            &fixture.client,
            fixture.session,
        )
        .await
        .unwrap();
    let mut second = fixture
        .admit(
            &fixture.sign(
                &fixture
                    .permit_between(wall, 1, Some(sign_in))
                    .at_generation(3)
                    .with_stream_until(wall + 4),
            ),
            &fixture.client,
            fixture.session,
        )
        .await
        .unwrap();
    let roots = vec![fixture.ca.certificate.clone()];
    let renewal = |edit: &dyn Fn(Permission) -> Permission| {
        let permission = edit(
            fixture
                .permit_between(wall, 900, Some(sign_in))
                .at_generation(3)
                .with_stream_until(wall + 3600),
        );
        node_permission::sign_renewal(&permission, &fixture.grant.certificate, &fixture.grant.key)
            .unwrap()
    };
    let accept =
        |bytes: &[u8]| crate::node_sign_ins::renew_signed_with(fixture.host, &roots, bytes, wall);
    // A permission signature is not a renewal.
    let as_permission = fixture.sign(
        &fixture
            .permit_between(wall, 900, Some(sign_in))
            .at_generation(3)
            .with_stream_until(wall + 3600),
    );
    assert!(!accept(&as_permission));
    // These signatures verify but the node refuses them because they name no
    // matching live connection. The coordinator must keep the original bound.
    assert!(!accept(&renewal(&|p| Permission {
        subject: Subject::Person(Uuid::new_v4()),
        ..p
    })));
    assert!(!accept(&renewal(&|p| p.at_generation(4))));
    assert!(!accept(&renewal(&|p| p.under_sign_in(Uuid::new_v4()))));
    assert_eq!(
        closed(&mut client).await,
        Some(infraternal_protocol::CLOSE_ACCESS_ENDED),
        "none of those moved the end: the connection ended at its signed bound"
    );
    // The right one, in time, moves the other connection (its bound is later) on.
    assert!(accept(&renewal(&|p| p)));
    assert!(
        tokio::time::timeout(Duration::from_secs(4), closed(&mut second))
            .await
            .is_err(),
        "the signed renewal moved the end later"
    );
}

/// The collector stores the producer snapshot and ends its stream when the
/// producer loses its Mesh membership. Dedicated reads remain off.
#[cfg(feature = "logs")]
#[tokio::test]
async fn a_logs_writer_loses_its_stream_when_the_machine_is_removed() {
    let fixture = Fixture::new().await;
    let machine = Uuid::new_v4();
    let write = fixture.logs_permit(machine);
    let (mut producer, _) = Client::admit(
        fixture.address,
        fixture.host,
        std::slice::from_ref(&fixture.ca.certificate),
        &write,
        &fixture.client,
        serde_json::json!({}),
        None,
    )
    .await
    .unwrap();
    let snapshot = serde_json::to_vec(&serde_json::json!({
        "captured": now() + 30,
        "groups": [{ "event": "service_failed", "repeat": 7 }]
    }))
    .unwrap();
    producer
        .send(&Frame::Call {
            call_id: 2,
            action_id: "logs.summary.replace",
            input_json: &snapshot,
        })
        .await
        .unwrap();
    assert!(matches!(
        producer.receive().await.unwrap(),
        Frame::Result {
            call_id: 2,
            ok: true,
            ..
        }
    ));

    let read = fixture.permit(Grant::LogsRead { machine }, &[Scope::Read]);
    assert!(
        Client::admit(
            fixture.address,
            fixture.host,
            std::slice::from_ref(&fixture.ca.certificate),
            &read,
            &fixture.client,
            serde_json::json!({ "query": "failed" }),
            None,
        )
        .await
        .is_err()
    );
    assert!(fixture.state.join("logs-summary.sqlite").is_file());

    fixture.mesh.send_replace(None);
    closed(&mut producer).await;
}

/// An old permit must stay refused after the same collector is reassigned.
#[cfg(feature = "logs")]
#[tokio::test]
async fn an_old_logs_permit_cannot_reenter_after_reassignment() {
    let fixture = Fixture::new().await;
    let write = fixture.logs_permit(Uuid::new_v4());
    let mut producer = fixture.admit_logs(&write).await.unwrap();
    fixture.logs.set_collector(None);
    fixture.logs.set_collector(Some(Uuid::new_v4()));
    closed(&mut producer).await;
    assert!(fixture.admit_logs(&write).await.is_err());
}

/// Mesh address reuse must close the old producer and refuse its permit.
#[cfg(feature = "logs")]
#[tokio::test]
async fn a_new_peer_at_the_same_address_cannot_keep_a_logs_stream() {
    let fixture = Fixture::new().await;
    let write = fixture.logs_permit(Uuid::new_v4());
    let mut producer = fixture.admit_logs(&write).await.unwrap();
    let mut replacement = view(fixture.address.ip());
    let old = replacement.peers.remove(&2).unwrap();
    replacement.peers.insert(3, old);
    fixture.mesh.send_replace(Some(replacement));
    closed(&mut producer).await;
    assert!(fixture.admit_logs(&write).await.is_err());
}

/// The last free collector slot returns when a live producer loses its grant.
#[cfg(feature = "logs")]
#[tokio::test]
async fn withdrawal_returns_a_collector_slot_at_capacity() {
    let fixture = Fixture::new().await;
    let _occupied = fixture.logs.reserve_all_but_one().unwrap();
    let first = fixture.logs_permit(Uuid::new_v4());
    let next = fixture.logs_permit(Uuid::new_v4());
    let mut producer = fixture.admit_logs(&first).await.unwrap();
    assert!(fixture.admit_logs(&next).await.is_err());
    fixture.mesh.send_replace(None);
    closed(&mut producer).await;
    fixture.mesh.send_replace(Some(view(fixture.address.ip())));
    fixture.admit_logs(&next).await.unwrap();
}

/// How long [`late_close_relay`] keeps the client's side open after the node closed.
/// Far below [`BOUND`], and far above the time a runtime takes to go idle.
#[cfg(feature = "logs")]
const LATE_CLOSE: Duration = Duration::from_millis(500);

/// Start a loopback relay for one client connection to `node`, on threads outside
/// the test's runtime. It carries bytes both ways. Once the node closes, it keeps
/// the client's side open for [`LATE_CLOSE`] before closing it, the way a busy
/// host delivers a loopback close late (#1087). Returns the address to dial.
#[cfg(feature = "logs")]
fn late_close_relay(node: SocketAddr) -> SocketAddr {
    use std::net::{Shutdown, TcpListener, TcpStream};
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (client, _) = listener.accept().unwrap();
        let toward_node = TcpStream::connect(node).unwrap();
        let (mut from_client, mut to_node) = (
            client.try_clone().unwrap(),
            toward_node.try_clone().unwrap(),
        );
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut from_client, &mut to_node);
            let _ = to_node.shutdown(Shutdown::Both);
        });
        let (mut from_node, mut to_client) = (toward_node, client);
        let _ = std::io::copy(&mut from_node, &mut to_client);
        // sleep: the injected late close; the node has closed, the client hears it later.
        std::thread::sleep(LATE_CLOSE);
        let _ = to_client.shutdown(Shutdown::Both);
    });
    address
}

/// The real connection expires before dispatch when its held frame becomes ready.
///
/// The producer reaches the node through [`late_close_relay`], so the client learns
/// of the close only after the runtime has gone idle. With the clock still paused
/// at that point, the runtime would jump to `closed`'s bound and fail (#1087).
#[cfg(feature = "logs")]
#[tokio::test]
async fn logs_expiry_wins_against_a_ready_frame_on_an_admitted_connection() {
    let fixture = Fixture::new().await;
    let machine = Uuid::new_v4();
    let permit = fixture.logs_permit(machine);
    let (mut producer, _) = tokio::time::timeout(
        BOUND,
        Client::admit(
            late_close_relay(fixture.address),
            fixture.host,
            std::slice::from_ref(&fixture.ca.certificate),
            &permit,
            &fixture.client,
            serde_json::json!({}),
            None,
        ),
    )
    .await
    .expect("logs admission must finish")
    .unwrap();
    let (received, release, dispatched) = fixture.logs.probe_next_frame();
    let snapshot = serde_json::to_vec(&serde_json::json!({
        "captured": now(),
        "groups": [{"event": "service_failed", "repeat": 7}]
    }))
    .unwrap();
    producer
        .send(&Frame::Call {
            call_id: 2,
            action_id: crate::node_logs::DELIVER_ACTION,
            input_json: &snapshot,
        })
        .await
        .unwrap();
    let deadline = tokio::time::timeout(BOUND, received)
        .await
        .unwrap()
        .unwrap();
    tokio::time::pause();
    let remaining = deadline.duration_since(tokio::time::Instant::now());
    assert!(
        !remaining.is_zero(),
        "producer expired before becoming ready"
    );
    release.send(()).unwrap();
    tokio::time::advance(remaining + Duration::from_millis(1)).await;
    // The race is decided by now: the frame and the deadline were both ready
    // before the node's task ran again. Resume the clock before waiting on the
    // socket. A paused runtime with no ready task jumps its clock to the next
    // timer, so `closed`'s bound would fire at once whenever the close had not
    // reached the client yet (#1087). The resumed clock keeps the advanced
    // time, so the deadline stays in the past.
    tokio::time::resume();
    closed(&mut producer).await;
    assert!(dispatched.await.is_err(), "the ready frame won over expiry");
    assert_eq!(
        fixture
            .logs
            .store()
            .await
            .unwrap()
            .search(machine, "failed", i64::try_from(now()).unwrap(),)
            .await
            .unwrap(),
        [] as [infraternal_plugin_logs::Group; 0],
    );
}
