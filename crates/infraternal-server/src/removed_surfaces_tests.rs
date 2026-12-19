//! The server surfaces of the removed add-a-device-over-SSH flow and the removed root upgrade
//! answer exactly like things that never existed (#1140, #1141, plan r3 §5.2).
//!
//! Each former surface is called with the credential it really took and through the adapter
//! it really used: an owner session cookie for the browser routes and sockets, an owner API key
//! for the bearer socket, the command bearer for the CLI routes, and a key on the generic action
//! route. Each answer is compared with the answer for a path, action or token that never
//! existed, sent with the same credential. The database is copied table by table, every row
//! sorted, before and after the negatives, so a removed surface that came back and wrote
//! anything would show. Only after that copy do the live controls run, with the same credential
//! through the same adapter, to prove each credential and adapter was alive the whole time.
//!
//! The `/remote/join` row lives in `remote_http_tests.rs`, whose enrollment harness is private
//! to that module; it uses [`table_rows`] from here.

use super::*;
use axum::http::StatusCode;

/// The action IDs the removed flows defined: the SSH add-device actions of the SSH plugin
/// (from its manifest before the deletion), the root upgrade's server action, and the device
/// privilege actions of its relay. None is in any catalogue any more.
const RETIRED_ACTIONS: [&str; 18] = [
    "ssh.start",
    "ssh.start-fresh",
    "ssh.retry",
    "ssh.confirm-host-key",
    "ssh.replay",
    "ssh.setup-watch",
    "ssh.setup-retry",
    "ssh.up",
    "ssh.down",
    "ssh.status",
    "remote.host.promote",
    "privilege.probe",
    "privilege.key",
    "privilege.elevate",
    "privilege.pump",
    "privilege.end",
    "privilege.take_over",
    "privilege.abandon",
];

/// The address every plain HTTP request of these tests comes from, so their source budgets
/// stay apart from the registration's loopback address.
const CALLER: [u8; 4] = [192, 0, 2, 10];

/// Every row of every table in `pool`, as text, table by table with the rows sorted.
///
/// Two snapshots are equal exactly when no row was added, removed or changed anywhere. SQLite's
/// own bookkeeping tables (`sqlite_*`) are left out; any write that touches them also touches a
/// table read here.
pub(crate) async fn table_rows(pool: &sqlx::SqlitePool) -> Vec<(String, Vec<String>)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut snapshot = Vec::new();
    for table in tables {
        // Safe to splice: every table and column name comes from the schema itself, never from
        // input, and each is quoted.
        let columns: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{table}') ORDER BY cid"
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        let row = columns
            .iter()
            .map(|column| format!("quote(\"{column}\")"))
            .collect::<Vec<_>>()
            .join("||','||");
        let mut rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {row} FROM \"{table}\""
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        rows.sort();
        snapshot.push((table, rows));
    }
    snapshot
}

/// The production server router with a registered owner, served on a loopback TCP port.
///
/// `pool` is a second connection pool on the server's own database file, for reading rows.
/// The folder and the infraternal agent socket peer are kept only so they outlive the router.
struct Server {
    /// The router, for plain requests that need no socket.
    app: axum::Router,
    /// The address real WebSocket upgrades are sent to.
    address: SocketAddr,
    /// The task serving `app` on `address`; aborted at the end of the test.
    served: tokio::task::JoinHandle<()>,
    /// A reader of the server's database.
    pool: SqlitePool,
    /// The owner's session cookie pair, `name=value`.
    cookie: String,
    /// The owner's account ID.
    owner: String,
    /// The server's data folder, removed on drop.
    _directory: infraternal_test_support::SocketTempDir,
    /// The other end of the embedded infraternal agent's socket.
    _agent: UnixStream,
}

/// Boot the same router the server serves (every route and the real source admission) on a
/// fresh data folder, register the owner over HTTP and serve it on loopback.
async fn server() -> Server {
    let directory = infraternal_test_support::SocketTempDir::new("setup-token.sock")
        .expect("private server test directory");
    let (agent, peer) = UnixStream::pair().unwrap();
    // Boxed: the whole server's startup future is large.
    let (app, setup) = Box::pin(router_with_agent(
        ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            data_dir: directory.to_path_buf(),
            public_origin: ORIGIN.to_owned(),
            passkey_domain: None,
            web_root: None,
            tls: Some(TlsFiles {
                certificate: PathBuf::from("unused.crt"),
                private_key: PathBuf::from("unused.key"),
            }),
            behind_proxy: false,
            trusted_proxies: Vec::new(),
            inherited: crate::InheritedListeners::default(),
        },
        EmbeddedAgent::from_test_socket(agent),
    ))
    .await
    .unwrap();
    let (owner, cookie) = register_over_http(&app, &setup).await;
    let pool = SqlitePoolOptions::new()
        .connect_with(SqliteConnectOptions::new().filename(directory.join("infraternal.sqlite")))
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let service = app
        .clone()
        .into_make_service_with_connect_info::<SocketAddr>();
    let served = tokio::spawn(async move {
        axum::serve(listener, service).await.unwrap();
    });
    Server {
        app,
        address,
        served,
        pool,
        cookie,
        owner,
        _directory: directory,
        _agent: peer,
    }
}

/// Send one request through the router from [`CALLER`] and return its status and raw body.
async fn answer(
    app: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&'static str, &str)],
    body: &Value,
) -> (StatusCode, Bytes) {
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((CALLER, 5000))));
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (
        status,
        response.into_body().collect().await.unwrap().to_bytes(),
    )
}

/// Try a real WebSocket upgrade of `path` over TCP with `headers`.
///
/// `Ok` carries the status of an accepted upgrade (101). `Err` carries the status and body of
/// the HTTP answer that refused it. Any failure below HTTP fails the test.
async fn upgrade(
    address: SocketAddr,
    path: &str,
    headers: &[(&'static str, &str)],
) -> std::result::Result<StatusCode, (StatusCode, Option<Vec<u8>>)> {
    let mut request = format!("ws://{address}{path}")
        .into_client_request()
        .unwrap();
    for &(name, value) in headers {
        request.headers_mut().insert(
            axum::http::HeaderName::from_static(name),
            axum::http::HeaderValue::from_str(value).unwrap(),
        );
    }
    match connect_async(request).await {
        Ok((socket, response)) => {
            drop(socket);
            Ok(response.status())
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(refusal)) => {
            Err((refusal.status(), refusal.body().clone()))
        }
        Err(error) => panic!("the upgrade of {path} failed below HTTP: {error}"),
    }
}

/// Rows 1 to 5 and 8 of plan §5.2 on the production router: every former browser route,
/// socket, CLI route and retired action ID answers exactly like one that never existed, under
/// the credential it really took, and the database is unchanged by all of them. Then the same
/// credentials succeed through the same adapters.
///
/// - Rows 1 and 3 and the session half of row 2: the owner session cookie and the matching
///   Origin, by plain `GET`/`POST` and by real WebSocket upgrades. Controls: the owner's
///   session reads back over `/auth/session`, `/healthz` answers 200 to the same cookie, and
///   the surviving browser socket `/v1/ws` upgrades with it.
/// - The bearer half of row 2, and row 4: an owner API key holding `hosts:write`, no cookie, by
///   real WebSocket upgrades. No upgraded route takes an API key any more (see
///   `websocket_upgrade_census_tests.rs`), so the control is the same key on the bearer action
///   adapter: a `remote.host.remove` dry run, which needs `hosts:write`, answers 200.
/// - Row 5: the same key as the command bearer, without and with the browser Origin, with the
///   body each route took. Control: `people-command-start` with the same bearer files a request
///   and answers 428 with its challenge.
/// - Row 8: each retired action ID on `/v1/actions/{id}` with the same key answers the 404 an
///   unknown ID gets once the key is admitted. Controls: `server.status` and the dry run above.
#[tokio::test]
async fn each_removed_surface_answers_like_one_that_never_existed() {
    let server = server().await;
    let now = crate::runtime::unix_seconds().unwrap();
    let key = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'removed-surfaces',?,?,?,?)")
        .bind(hash(&key))
        .bind(&server.owner)
        .bind(json!(["hosts:write", "people:write", "status:read"]).to_string())
        .bind(now)
        .bind(now + 3600)
        .bind(now + 3600)
        .execute(&server.pool)
        .await
        .unwrap();
    // The owner's device the hosts:write control reviews for removal.
    let host = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,?,'rootful',0,1)")
        .bind(host.as_bytes().as_slice())
        .bind(&server.owner)
        .execute(&server.pool)
        .await
        .unwrap();
    let bearer = format!("Bearer {key}");
    let session = [("cookie", server.cookie.as_str()), ("origin", ORIGIN)];
    let command = [("authorization", bearer.as_str())];
    let command_from_page = [("authorization", bearer.as_str()), ("origin", ORIGIN)];
    let empty = json!({});
    let before = table_rows(&server.pool).await;

    // Rows 1 and 3: the former browser routes under the owner's session.
    let never = "/v1/never-existed";
    let unknown_get = answer(&server.app, "GET", never, &session, &empty).await;
    let unknown_post = answer(&server.app, "POST", never, &session, &empty).await;
    assert_eq!(unknown_get.0, StatusCode::NOT_FOUND);
    for path in [
        "/v1/bootstrap/ssh-key",
        "/v1/bootstrap/ws",
        "/v1/bootstrap/setup/ws",
        "/v1/bootstrap/direct/ws",
    ] {
        assert_eq!(
            answer(&server.app, "GET", path, &session, &empty).await,
            unknown_get,
            "GET {path} with the owner's session"
        );
        assert_eq!(
            answer(&server.app, "POST", path, &session, &empty).await,
            unknown_post,
            "POST {path} with the owner's session"
        );
    }

    // Rows 2, 3 and 4: real upgrades of the former sockets, by session and by bearer.
    let unknown_session_socket = upgrade(server.address, never, &session).await;
    assert!(
        matches!(&unknown_session_socket, Err((StatusCode::NOT_FOUND, _))),
        "{unknown_session_socket:?}"
    );
    for path in ["/v1/bootstrap/ws", "/v1/bootstrap/setup/ws"] {
        assert_eq!(
            upgrade(server.address, path, &session).await,
            unknown_session_socket,
            "upgrade of {path} with the owner's session"
        );
    }
    let unknown_bearer_socket = upgrade(server.address, never, &command).await;
    assert!(
        matches!(&unknown_bearer_socket, Err((StatusCode::NOT_FOUND, _))),
        "{unknown_bearer_socket:?}"
    );
    for path in ["/v1/bootstrap/ws", "/v1/bootstrap/direct/ws"] {
        assert_eq!(
            upgrade(server.address, path, &command).await,
            unknown_bearer_socket,
            "upgrade of {path} with the owner's hosts:write key"
        );
    }

    // Row 5: the former CLI routes, each with the body it took, under the command bearer.
    for (path, body) in [
        ("/auth/host-promote-start", json!({"host_id": host})),
        (
            "/auth/host-promote-finish",
            json!({"token": random(), "sealed": null}),
        ),
        ("/auth/host-promote-status", json!({"token": random()})),
    ] {
        for (origin, headers) in [("no", &command[..]), ("the", &command_from_page[..])] {
            assert_eq!(
                answer(&server.app, "POST", path, headers, &body).await,
                answer(&server.app, "POST", "/auth/never-existed", headers, &body).await,
                "POST {path} with the command bearer and {origin} browser Origin"
            );
        }
    }

    // Row 8: the retired action IDs on the generic action route, with the same key. The key is
    // live and admitted, so an unknown ID is a bare 404 (a refused key would read 403).
    let actions = |id: &str| format!("/v1/actions/{id}");
    let unknown_action = answer(
        &server.app,
        "POST",
        &actions("never.existed"),
        &command,
        &empty,
    )
    .await;
    assert_eq!(unknown_action, (StatusCode::NOT_FOUND, Bytes::new()));
    for id in RETIRED_ACTIONS {
        assert_eq!(
            answer(&server.app, "POST", &actions(id), &command, &empty).await,
            unknown_action,
            "retired action {id}"
        );
    }

    assert_eq!(
        table_rows(&server.pool).await,
        before,
        "a removed surface changed the database"
    );

    // Controls, after the copy: the same credentials through the same adapters still work.
    let (status, body) = answer(&server.app, "POST", "/auth/session", &session, &empty).await;
    assert_eq!(status, StatusCode::OK);
    let read: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(read["user_id"], server.owner.as_str());
    assert_eq!(
        answer(&server.app, "GET", "/healthz", &session, &empty)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        upgrade(server.address, "/v1/ws", &session).await,
        Ok(StatusCode::SWITCHING_PROTOCOLS),
        "the surviving browser socket upgrades with the owner's session"
    );
    let (status, body) = answer(
        &server.app,
        "POST",
        &actions("remote.host.remove"),
        &command,
        &json!({"host_id": host, "dry_run": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let review: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(review["dry_run"], true);
    assert_eq!(review["host_id"], host.to_string());
    assert!(review["review_token"].is_string(), "{review}");
    let (status, body) = answer(
        &server.app,
        "POST",
        &actions("server.status"),
        &command,
        &empty,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["role"],
        "server"
    );
    let (status, body) = answer(
        &server.app,
        "POST",
        "/auth/people-command-start",
        &command,
        &json!({"kind": "invite", "username": "ravi", "role": "member"}),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{body:?}");
    let challenge: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(challenge["type"], "challenge");
    assert_eq!(challenge["code"], "approval_needed");
    server.served.abort();
}

/// Rows 6 and 7 of plan §5.2 on the auth adapter the browser and the CLI use.
///
/// Row 6: a well-formed request token that was never issued gets exactly the answer a missing
/// request gets today (401, `authorization failed`) on both review aliases, the approval start
/// and the approval finish, and changes no row. Row 7: the people command decoder refuses the
/// shape the removed root upgrade's approval was serialized with, by name, and the HTTP start
/// answers it with the plain invalid-request refusal.
///
/// Controls, after the copy: a valid Invite decodes; a real Invite request from the same bearer
/// is reviewed on both aliases, approved with the owner's passkey through the same start and
/// finish, and its invitation exists. The never-issued token still finds nothing while that
/// real request is pending.
#[tokio::test]
async fn never_issued_approval_tokens_and_the_retired_command_shape_are_refused() {
    let mut f = fixture().await;
    f.auth.set_test_http_time(NOW);
    let bearer = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'removed-surfaces','[\"people:write\"]',?,?,?)")
        .bind(hash(&bearer))
        .bind(&f.user)
        .bind(NOW)
        .bind(NOW + DAY)
        .bind(NOW + DAY)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let mut command = axum::http::HeaderMap::new();
    command.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {bearer}").parse().unwrap(),
    );
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
    let (agent, _peer) = UnixStream::pair().unwrap();
    let app = super::super::http::runtime_router(
        f.auth.clone(),
        None,
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::from_test_socket(agent),
        crate::remote_runtime::RemoteHosts::from_source(None),
        None,
    );
    let missing_request = (
        StatusCode::UNAUTHORIZED,
        json!({"error": "authorization failed"}),
    );
    let never_issued = random();
    let token = json!({"token": never_issued});
    let finish = json!({"token": never_issued, "ceremony": random(), "proof": {}});
    // The approval the removed root upgrade filed, as its command serialized it.
    let retired_shape = json!({
        "kind": "hostpromote",
        "intent": {"host": uuid::Uuid::new_v4(), "name": "laptop"},
    });
    let before = table_rows(&f.auth.pool).await;

    for (action, body) in [
        ("people-command-review", &token),
        ("action-approval-review", &token),
        ("action-approve-start", &token),
        ("action-approve-finish", &finish),
    ] {
        let (status, _, value) =
            http_post_json_with_cookie(&app, action, body.clone(), &cookie).await;
        assert_eq!((status, value), missing_request, "{action}");
    }
    let Err(rejection) =
        serde_json::from_value::<crate::auth::people_command::Request>(retired_shape.clone())
    else {
        panic!("the people command decoder accepted the retired approval shape");
    };
    assert_eq!(
        rejection.to_string(),
        "unknown variant `hostpromote`, expected one of `invite`, `role`, `cancel`, `remove`"
    );
    let (status, _, value) = http_post_json_with_headers(
        &app,
        "people-command-start",
        retired_shape,
        None,
        command.clone(),
    )
    .await;
    assert_eq!(
        (status, value),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid request"}))
    );
    assert_eq!(
        table_rows(&f.auth.pool).await,
        before,
        "a refused approval token or command changed the database"
    );

    // Controls, after the copy.
    let invite = json!({"kind": "invite", "username": "ravi", "role": "member"});
    let decoded = serde_json::from_value::<crate::auth::people_command::Request>(invite.clone());
    assert!(
        matches!(
            decoded,
            Ok(crate::auth::people_command::Request::Invite { .. })
        ),
        "a valid Invite decodes"
    );
    let (status, _, event) =
        http_post_json_with_headers(&app, "people-command-start", invite, None, command).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let request = json!({"token": str_field(&event, "request_id")});
    for alias in ["people-command-review", "action-approval-review"] {
        let (status, _, review) =
            http_post_json_with_cookie(&app, alias, request.clone(), &cookie).await;
        assert_eq!(status, StatusCode::OK, "{alias}");
        assert_eq!(review["user_id"], f.user.as_str(), "{alias}");
    }
    let (status, _, value) =
        http_post_json_with_cookie(&app, "action-approval-review", token, &cookie).await;
    assert_eq!(
        (status, value),
        missing_request,
        "a never-issued token beside a pending request"
    );
    let (status, _, ceremony) =
        http_post_json_with_cookie(&app, "action-approve-start", request.clone(), &cookie).await;
    assert_eq!(status, StatusCode::OK);
    let proof = f.software.login(&ceremony, ORIGIN, true);
    let approved = json!({
        "token": request["token"],
        "ceremony": str_field(&ceremony, "ceremony"),
        "proof": proof,
    });
    let (status, _, _) =
        http_post_json_with_cookie(&app, "action-approve-finish", approved, &cookie).await;
    assert_eq!(status, StatusCode::OK);
    let invited: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM people_invites WHERE username='ravi')")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert!(invited, "the approved Invite made its invitation");
}
