//! The browser mesh lease after the server stopped relaying terminals (#893, D422 as
//! amended on 2026-12-11, plan r5 §1, r7 §1).
//!
//! The device's infraternal agent is a fake leg B the test drives, so each test sees every
//! call the coordinator makes and answers it as a real device would. The tests cover:
//! - a device without `BROWSER_PEER_CAPABILITY` is never asked, and answers `no_private_route`
//!   from both the lease and the pin;
//! - refused or timed-out opens leave no session row and always end the shell they may have
//!   started (`terminal.end`);
//! - a successful open records the account the device reports, and an older device that
//!   reports none is refused;
//! - one account holds at most 32 relay streams;
//! - a lease never restores or prepares a login on the device (#1118): a fixture puts the
//!   device in the exact state where a lease used to send `terminal.login.restore` (a new,
//!   approved system enrollment that still owes it) and answers the open, so the lease
//!   completes and every call it made is on record. A device's refusal of the open (C1)
//!   cannot hide a restore that way, because the open succeeds here.

use super::*;
use crate::{auth::Auth, embedded::EmbeddedAgent, remote_runtime::RemoteHosts};
use infraternal_plugin_api::channel::BROWSER_PEER_CAPABILITY;
use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// The sign-in session token of the fixture's person.
const TOKEN: &str = "lease-session-token";

/// A signed-in owner with one rootful device, and the coordinator's state.
struct Fixture {
    mesh: BrowserMeshState,
    terminals: crate::websocket::WebSocketState,
    pool: sqlx::SqlitePool,
    person: String,
    host: uuid::Uuid,
    /// The device's infraternal agent as the coordinator sees it.
    agent: EmbeddedAgent,
    /// The other end of the server's own embedded agent, kept open.
    _embedded: tokio::net::UnixStream,
}

/// The fake device's end of leg B.
struct Device {
    stream: tokio::net::UnixStream,
    receive: BytesMut,
}

impl Fixture {
    /// Create the person, their device and the coordinator. The device's agent offers `caps`
    /// in its Hello; the returned [`Device`] has already greeted.
    async fn new(caps: u64) -> (Self, Device) {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                "sqlite::memory:"
                    .parse::<SqliteConnectOptions>()
                    .unwrap()
                    .foreign_keys(true),
            )
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let person = uuid::Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO users(id,name,username,owner,recovery_hash) VALUES (?,'kayg','kayg',1,'t')")
            .bind(&person)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,?,'d',unixepoch()+60,unixepoch(),1)")
            .bind(crate::auth::hash(TOKEN))
            .bind(&person)
            .execute(&pool)
            .await
            .unwrap();
        let mut connection = pool.acquire().await.unwrap();
        crate::login_access::add_owner_defaults(&mut connection, &person)
            .await
            .unwrap();
        drop(connection);
        let host = uuid::Uuid::new_v4();
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES (?,?,'rootful',0,unixepoch())")
            .bind(host.as_bytes().as_slice())
            .bind(&person)
            .execute(&pool)
            .await
            .unwrap();
        let auth = Auth::new(
            pool.clone(),
            "login.example.test",
            "https://login.example.test",
        )
        .await
        .unwrap();
        let (local, embedded) = tokio::net::UnixStream::pair().unwrap();
        let terminals = crate::websocket::WebSocketState::new_with_hosts(
            auth.clone(),
            pool.clone(),
            EmbeddedAgent::from_test_socket(local),
            RemoteHosts::default(),
        )
        .await
        .unwrap()
        .without_rule_engine();
        let mesh = BrowserMeshState::new(auth, None).unwrap();
        let (agent_end, stream) = tokio::net::UnixStream::pair().unwrap();
        let agent = EmbeddedAgent::from_test_socket(agent_end).with_peer_capabilities(caps);
        let mut device = Device {
            stream,
            receive: BytesMut::new(),
        };
        // The coordinator greets first; the device answers with its own Hello.
        let hello = device.next_frame().await;
        assert!(matches!(
            decode_muxed_frame(&hello).unwrap().frame,
            Frame::Hello { .. }
        ));
        device
            .send(&Frame::Hello {
                version: 1,
                caps,
                client_info: "lease-device",
            })
            .await;
        (
            Self {
                mesh,
                terminals,
                pool,
                person,
                host,
                agent,
                _embedded: embedded,
            },
            device,
        )
    }

    /// Check a new shell on the fixture's device, as the lease does first.
    async fn check(&self) -> crate::websocket::BrowserTerminal {
        crate::websocket::browser_terminal(
            &self.terminals,
            &self.person,
            &crate::auth::hash(TOKEN),
            self.host,
            None,
        )
        .await
        .unwrap()
    }

    /// Run the device step of a lease for `terminal`.
    async fn lease(
        &self,
        terminal: &crate::websocket::BrowserTerminal,
    ) -> Result<serde_json::Value, MeshRefusal> {
        let hash = crate::auth::hash(TOKEN);
        let lease = Lease {
            user: &self.person,
            token_hash: &hash,
            session_scope: [3; 16],
            host: self.host,
            attach: None,
            wg_public_key: [1; 32],
            commitment: [2; 32],
        };
        lease_on_device(
            &self.mesh,
            &self.terminals,
            &lease,
            terminal,
            &self.agent,
            0,
        )
        .await
    }

    /// Put the device where a new-shell lease used to send `terminal.login.restore` before
    /// its open: a new, passkey-approved system enrollment, its join receipt consumed, and
    /// the old restore flag still set. Nothing reads the flag any more (#1118); the state is
    /// kept so a restore that came back would fire here.
    async fn owe_login_restore(&self) {
        sqlx::query(
            "UPDATE remote_hosts SET device_approved=1, login_restore_pending=1 WHERE id=?",
        )
        .bind(self.host.as_bytes().as_slice())
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO remote_join_tokens(host_id,mode,digest,issued_at,expires_at,consumed_at) VALUES (?,'rootful',zeroblob(32),100,1000,101)")
            .bind(self.host.as_bytes().as_slice())
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// Whether the old restore flag is still set: a lease must leave it alone.
    async fn restore_owed(&self) -> bool {
        sqlx::query_scalar("SELECT login_restore_pending FROM remote_hosts WHERE id=?")
            .bind(self.host.as_bytes().as_slice())
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// The terminal rows and the recorded shells of every account.
    async fn records(&self) -> (i64, i64) {
        let rows = sqlx::query_scalar("SELECT count(*) FROM terminal_sessions")
            .fetch_one(&self.pool)
            .await
            .unwrap();
        let shells = sqlx::query_scalar("SELECT count(*) FROM node_shells")
            .fetch_one(&self.pool)
            .await
            .unwrap();
        (rows, shells)
    }
}

impl Device {
    /// The next frame the coordinator sent, within 20 s.
    async fn next_frame(&mut self) -> Bytes {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            let mut scratch = [0_u8; 4096];
            loop {
                if let Ok(decoded) = decode_muxed_frame(&self.receive) {
                    return self.receive.split_to(decoded.wire_len).freeze();
                }
                let read = self.stream.read(&mut scratch).await.unwrap();
                assert_ne!(read, 0, "the coordinator closed leg B");
                self.receive.extend_from_slice(&scratch[..read]);
            }
        })
        .await
        .expect("the coordinator sent a frame")
    }

    /// The next `browser_peer.*`, `terminal.end` or `terminal.login.*` call: its id, action
    /// and input. Any other frame (the coordinator's own upkeep) is skipped. A login call is
    /// returned, never skipped, so a test that forbids it sees it.
    async fn next_call(&mut self) -> (u32, String, serde_json::Value) {
        loop {
            let wire = self.next_frame().await;
            if let Frame::Call {
                call_id,
                action_id,
                input_json,
            } = decode_muxed_frame(&wire).unwrap().frame
                && (action_id.starts_with("browser_peer.")
                    || action_id == "terminal.end"
                    || action_id.starts_with("terminal.login."))
            {
                return (
                    call_id,
                    action_id.to_owned(),
                    serde_json::from_slice(input_json).unwrap(),
                );
            }
        }
    }

    /// Whether the coordinator asks the device anything within 300 ms.
    async fn asked_within_300_ms(&mut self) -> bool {
        tokio::time::timeout(std::time::Duration::from_millis(300), self.next_call())
            .await
            .is_ok()
    }

    /// Answer call `call_id`.
    async fn answer(&mut self, call_id: u32, ok: bool, json: &serde_json::Value) {
        let json = serde_json::to_vec(json).unwrap();
        self.send(&Frame::Result {
            call_id,
            ok,
            json: &json,
        })
        .await;
    }

    /// Send one frame on the control stream.
    async fn send(&mut self, frame: &Frame<'_>) {
        let mut encoded = Vec::new();
        encode_muxed_frame_into(0, frame, &mut encoded).unwrap();
        self.stream.write_all(&encoded).await.unwrap();
    }

    /// Expect `terminal.end` for `session` next, and answer it as a device does.
    async fn expect_end(&mut self, session: uuid::Uuid) {
        let (call_id, action, input) = self.next_call().await;
        assert_eq!(action, "terminal.end");
        assert_eq!(input, json!(session));
        self.answer(call_id, true, &json!(0)).await;
    }
}

/// The body of a refused pin or lease response.
async fn body(response: Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// A device whose agent does not offer `BROWSER_PEER_CAPABILITY` (macOS, an older agent)
/// is never asked for a key or a link: the pin and the lease answer `no_private_route`.
#[tokio::test]
async fn a_device_without_the_browser_peer_bit_has_no_private_route() {
    let (fixture, mut device) = Fixture::new(0).await;
    let pin = pin_from_device(&fixture.agent, fixture.host).await;
    assert_eq!(pin.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body(pin).await["reason"], "no_private_route");
    let terminal = fixture.check().await;
    assert_eq!(
        fixture.lease(&terminal).await.err(),
        Some(MeshRefusal::NoPrivateRoute)
    );
    assert!(
        !device.asked_within_300_ms().await,
        "no browser_peer call reached the device"
    );
    assert_eq!(fixture.records().await, (0, 0));
    let response = MeshRefusal::NoPrivateRoute.response();
    assert_eq!(body(response).await["reason"], "no_private_route");
}

/// Ten opens the device refuses leave no session row and no recorded shell, and each ends
/// the shell it may have started. `permission` stays `permission` (no retry); a busy device
/// passes its own reason on.
#[tokio::test]
async fn refused_opens_leave_no_row_and_end_their_shell() {
    let (fixture, mut device) = Fixture::new(BROWSER_PEER_CAPABILITY).await;
    for round in 0..10 {
        let terminal = fixture.check().await;
        assert!(terminal.opens);
        let session = terminal.session;
        let (refusal, expected) = if round == 0 {
            ("permission", MeshRefusal::Permission)
        } else if round == 1 {
            ("links_full", MeshRefusal::Unavailable)
        } else {
            ("host_memory_low", MeshRefusal::HostMemoryLow)
        };
        let (result, ()) = tokio::join!(fixture.lease(&terminal), async {
            let (call_id, action, input) = device.next_call().await;
            assert_eq!(action, "browser_peer.open");
            assert_eq!(
                input["session"],
                json!(session),
                "the coordinator chose the id"
            );
            assert_eq!(input["opens"], true);
            device
                .answer(call_id, false, &json!({ "error": refusal }))
                .await;
        });
        assert_eq!(result.err(), Some(expected), "round {round}");
        device.expect_end(session).await;
        drop(terminal);
    }
    assert_eq!(fixture.records().await, (0, 0));
}

/// An open the device never answers is given up after `NODE_CALL_TIME`, writes no row, and
/// still ends the shell the device may finish starting later.
#[tokio::test]
async fn a_timed_out_open_ends_its_shell() {
    let (fixture, mut device) = Fixture::new(BROWSER_PEER_CAPABILITY).await;
    let terminal = fixture.check().await;
    let session = terminal.session;
    let (result, ()) = tokio::join!(fixture.lease(&terminal), async {
        let (_, action, _) = device.next_call().await;
        assert_eq!(action, "browser_peer.open");
        // No answer: the device is stuck opening the shell.
    });
    assert_eq!(result.err(), Some(MeshRefusal::Unavailable));
    device.expect_end(session).await;
    assert_eq!(fixture.records().await, (0, 0));
}

/// A device that opened the shell reports its session and account. The lease records that
/// account and answers with the session. An older device that names no account is refused
/// with `permission`: its link is closed and its shell ended, and nothing is recorded.
#[tokio::test]
async fn an_open_records_the_account_the_device_reports() {
    let (fixture, mut device) = Fixture::new(BROWSER_PEER_CAPABILITY).await;
    let node_wg = BASE64.encode([9_u8; 32]);

    let older = fixture.check().await;
    let older_session = older.session;
    let (result, ()) = tokio::join!(fixture.lease(&older), async {
        let (call_id, _, _) = device.next_call().await;
        device
            .answer(call_id, true, &json!({ "link": 1, "node_wg": node_wg }))
            .await;
        let (call_id, action, input) = device.next_call().await;
        assert_eq!(action, "browser_peer.close");
        assert_eq!(input["link"], 1);
        device.answer(call_id, true, &json!({})).await;
    });
    assert_eq!(result.err(), Some(MeshRefusal::Permission));
    device.expect_end(older_session).await;
    drop(older);
    assert_eq!(fixture.records().await, (0, 0));

    let terminal = fixture.check().await;
    let session = terminal.session;
    let (result, ()) = tokio::join!(fixture.lease(&terminal), async {
        let (call_id, _, input) = device.next_call().await;
        // The device opens the shell as the account the person's preference names.
        let account = input["account"].as_str().unwrap_or("kayg").to_owned();
        device
            .answer(
                call_id,
                true,
                &json!({ "link": 2, "node_wg": node_wg, "session": session, "account": account }),
            )
            .await;
    });
    let answer = result.unwrap();
    assert_eq!(answer["session_id"], json!(session));
    assert_eq!(fixture.records().await, (1, 1));
    assert!(
        fixture
            .terminals
            .remote_hosts()
            .grant_keys()
            .ends()
            .shell_account(session)
            .await
            .unwrap()
            .flatten()
            .is_some(),
        "the reported account is on record"
    );
}

/// One account holds at most 32 relay streams at once, one per web terminal; a 33rd is
/// refused until one ends. Another account is not affected.
#[test]
fn an_account_holds_at_most_32_relay_streams() {
    let limiter = Arc::new(AccountStreamLimiter::default());
    let held: Vec<_> = (0..33)
        .filter_map(|_| limiter.try_acquire("person"))
        .collect();
    assert_eq!(held.len(), 32);
    assert!(limiter.try_acquire("person").is_none());
    assert!(limiter.try_acquire("another person").is_some());
    drop(held);
    assert!(limiter.try_acquire("person").is_some());
}

/// Answer every call a lease makes until its `browser_peer.open`, which is answered as a
/// device that opened the shell (as account `kayg` for a new shell). Any other call, a
/// login restore or preparation included, gets an empty success so a lease that sent one
/// is not stuck on it and still completes. Returns every action, in order.
async fn answer_through_the_open(
    device: &mut Device,
    link: u64,
    session: uuid::Uuid,
) -> Vec<String> {
    let mut actions = Vec::new();
    loop {
        let (call_id, action, input) = device.next_call().await;
        actions.push(action.clone());
        if action == "browser_peer.open" {
            let account = input["account"].as_str().unwrap_or("kayg").to_owned();
            device
                .answer(
                    call_id,
                    true,
                    &json!({
                        "link": link,
                        "node_wg": BASE64.encode([9_u8; 32]),
                        "session": session,
                        "account": account,
                    }),
                )
                .await;
            return actions;
        }
        device.answer(call_id, true, &json!({})).await;
    }
}

/// A new-shell lease on a device in the state where the lease used to restore the owner's
/// login first completes, and the only call it made is `browser_peer.open`: no
/// `terminal.login.restore` and no `terminal.login.prepare` (#1118, signed opens C2s). The
/// device answers the open, so the lease reaches and passes the old restore point; a C1
/// refusal of the open cannot stand in for the missing restore. The old flag is left as it
/// was, and the shell is recorded.
#[tokio::test]
async fn a_lease_at_the_old_restore_point_completes_without_restoring_a_login() {
    let (fixture, mut device) = Fixture::new(BROWSER_PEER_CAPABILITY).await;
    fixture.owe_login_restore().await;
    let terminal = fixture.check().await;
    assert!(
        terminal.opens,
        "a new shell, the only kind that used to restore"
    );
    let session = terminal.session;
    let (result, actions) = tokio::join!(
        fixture.lease(&terminal),
        answer_through_the_open(&mut device, 1, session)
    );
    assert_eq!(
        actions,
        ["browser_peer.open"],
        "the lease sent the device a login call"
    );
    let answer = result.expect("the lease completes");
    assert_eq!(answer["session_id"], json!(session));
    drop(terminal);
    assert_eq!(fixture.records().await, (1, 1), "the shell is on record");
    assert!(
        fixture.restore_owed().await,
        "the lease left the old flag alone"
    );
}

/// An attach lease on the same device also asks only for its link: neither kind of lease
/// restores or prepares a login (#1118).
#[tokio::test]
async fn an_attach_lease_at_the_old_restore_point_sends_no_login_call() {
    let (fixture, mut device) = Fixture::new(BROWSER_PEER_CAPABILITY).await;
    fixture.owe_login_restore().await;
    let terminal = fixture.check().await;
    let session = terminal.session;
    let (result, actions) = tokio::join!(
        fixture.lease(&terminal),
        answer_through_the_open(&mut device, 1, session)
    );
    assert_eq!(actions, ["browser_peer.open"]);
    result.unwrap();
    drop(terminal);

    let attach = crate::websocket::browser_terminal(
        &fixture.terminals,
        &fixture.person,
        &crate::auth::hash(TOKEN),
        fixture.host,
        Some(session),
    )
    .await
    .unwrap();
    assert!(!attach.opens);
    let (result, actions) = tokio::join!(
        fixture.lease(&attach),
        answer_through_the_open(&mut device, 2, session)
    );
    assert_eq!(
        actions,
        ["browser_peer.open"],
        "the attach sent the device a login call"
    );
    result.expect("the attach lease completes");
    assert!(fixture.restore_owed().await);
}
