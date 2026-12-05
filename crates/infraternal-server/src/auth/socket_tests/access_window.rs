//! Every change that creates or widens access needs the browser's admin window
//! [D209, D333, D375 A4] (#733). These tests send the real calls over a signed-in socket whose
//! tap is old, then again after a new tap.
use super::*;

/// The client end of the browser socket used by these tests.
type Browser =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Open the fixture's browser socket and finish the protocol greeting.
async fn browser(f: &Fixture, address: SocketAddr) -> Browser {
    let cookie = format!("__Host-infraternal={}", f.session);
    let (mut socket, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut socket).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "access-window",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    socket
}

/// Send one action call and return whether it succeeded, with its result body.
async fn call(socket: &mut Browser, action: &str, input: &Value) -> (bool, Value) {
    let input = serde_json::to_vec(input).unwrap();
    client_ws_send(
        socket,
        0,
        &Frame::Call {
            call_id: 733,
            action_id: action,
            input_json: &input,
        },
    )
    .await;
    let wire = read_client_frame(socket).await;
    let Frame::Result {
        call_id: 733,
        ok,
        json,
    } = decode_muxed_frame(&wire).unwrap().frame
    else {
        panic!("missing result for {action}")
    };
    (ok, serde_json::from_slice(json).unwrap())
}

/// Two machines, one tag and one network rule: enough for every Mesh widening to be valid.
async fn mesh_inventory(pool: &sqlx::SqlitePool) {
    for (id, name, key) in [(1_i64, "laptop", 1_u8), (2, "build", 2)] {
        sqlx::query("INSERT INTO mesh_nodes(id,name,public_key) VALUES (?,?,?)")
            .bind(id)
            .bind(name)
            .bind([key; 32].as_slice())
            .execute(pool)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO mesh_tags(name,created_at) VALUES ('prod',unixepoch())")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mesh_grants(name,from_kind,from_value,to_kind,to_value,both_ways,ports_json) VALUES ('web','node','1','node','2',0,'\"All\"')")
        .execute(pool)
        .await
        .unwrap();
}

/// Every stored fact that decides access, as one string, so "nothing changed" is one comparison.
async fn access_state(pool: &sqlx::SqlitePool) -> Vec<String> {
    let mut state = Vec::new();
    for query in [
        "SELECT coalesce(group_concat(name||':'||from_kind||':'||from_value||':'||to_kind||':'||to_value),'') FROM mesh_grants",
        "SELECT coalesce(group_concat(tag_name||':'||node_id),'') FROM mesh_tag_members",
        "SELECT CAST(revision AS TEXT) FROM mesh_state",
        "SELECT CAST(count(*) AS TEXT) FROM mesh_audit",
        "SELECT coalesce(group_concat(id||':'||coalesce(subject,'*')||':'||account_kind||':'||coalesce(account,'*')),'') FROM login_rules",
        "SELECT CAST(count(*) AS TEXT) FROM login_names_match",
        "SELECT coalesce(group_concat(host||':'||enabled),'') FROM mesh_ssh_hosts",
    ] {
        state.push(
            sqlx::query_scalar::<_, String>(query)
                .fetch_one(pool)
                .await
                .unwrap(),
        );
    }
    state
}

/// Move this session's passkey tap to `age` seconds ago.
async fn tapped(pool: &sqlx::SqlitePool, age: i64) {
    sqlx::query("UPDATE sessions SET fresh=unixepoch()-?")
        .bind(age)
        .execute(pool)
        .await
        .unwrap();
}

/// Network rule create and rename, and tag member add, are refused once the window closed,
/// leave nothing behind, and work again right after a new tap.
#[tokio::test]
async fn widening_the_mesh_needs_the_admin_window() {
    let _guard = SERIAL.lock().await;
    let (f, address, server) = socket_fixture().await;
    mesh_inventory(&f.auth.pool).await;
    tapped(&f.auth.pool, f.auth.admin_window.seconds() + 1).await;
    let mut socket = browser(&f, address).await;
    let changes = [
        (
            "mesh.grant.create",
            json!({"name":"everyone","from":{"Node":2},"to":{"Node":1},"both_ways":true}),
        ),
        (
            "mesh.grant.rename",
            json!({"name":"web","new_name":"wider"}),
        ),
        ("mesh.tag.member.add", json!({"tag":"prod","node_id":1})),
    ];
    let before = access_state(&f.auth.pool).await;
    for (action, input) in &changes {
        let (ok, result) = call(&mut socket, action, input).await;
        assert!(!ok, "{action} ran without a recent passkey tap: {result}");
        assert_eq!(
            result["error"], "confirm with your passkey again",
            "{action}"
        );
        assert_eq!(access_state(&f.auth.pool).await, before, "{action}");
    }
    tapped(&f.auth.pool, 0).await;
    for (action, input) in &changes {
        let (ok, result) = call(&mut socket, action, input).await;
        assert!(ok, "{action} after a new tap: {result}");
        let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM mesh_audit WHERE action=?")
            .bind(action)
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
        assert_eq!(audits, 1, "{action} records one audit entry");
    }
    server.abort();
}

/// Login rule add, "names match" on and mesh SSH on follow the same window; the matching
/// narrowing changes still work with an old tap, as before. Every change is audited.
#[cfg(all(feature = "ssh", feature = "remote"))]
#[tokio::test]
async fn widening_login_access_needs_the_admin_window() {
    let _guard = SERIAL.lock().await;
    let (f, address, server) = socket_fixture().await;
    tapped(&f.auth.pool, f.auth.admin_window.seconds() + 1).await;
    let mut socket = browser(&f, address).await;
    let widen = [
        (
            "mesh-ssh.login-rule-add",
            json!({"subject":null,"account_kind":"named","account":"root","host":null}),
        ),
        (
            "mesh-ssh.names-match",
            json!({"host":"server","enabled":true}),
        ),
        ("mesh-ssh.set", json!({"host":"server","enabled":true})),
    ];
    let before = access_state(&f.auth.pool).await;
    for (action, input) in &widen {
        let (ok, result) = call(&mut socket, action, input).await;
        assert!(!ok, "{action} ran without a recent passkey tap: {result}");
        assert_eq!(
            result["error"], "confirm with your passkey again",
            "{action}"
        );
        assert_eq!(access_state(&f.auth.pool).await, before, "{action}");
    }
    tapped(&f.auth.pool, 0).await;
    let mut rule = Value::Null;
    for (action, input) in &widen {
        let (ok, result) = call(&mut socket, action, input).await;
        assert!(ok, "{action} after a new tap: {result}");
        if *action == "mesh-ssh.login-rule-add" {
            rule = result["id"].clone();
        }
    }
    tapped(&f.auth.pool, f.auth.admin_window.seconds() + 1).await;
    let (ok, preview) = call(
        &mut socket,
        "mesh.rule.preview",
        &json!({"change":{"operation":"login_remove","id":rule}}),
    )
    .await;
    assert!(ok && preview["review"].is_string(), "{preview}");
    for (action, input) in [
        (
            "mesh-ssh.login-rule-remove",
            json!({"id":rule,"review":preview["review"]}),
        ),
        (
            "mesh-ssh.names-match",
            json!({"host":"server","enabled":false}),
        ),
        ("mesh-ssh.set", json!({"host":"server","enabled":false})),
    ] {
        let (ok, result) = call(&mut socket, action, &input).await;
        assert!(ok, "narrowing {action} needs no new tap: {result}");
    }
    let audits: Vec<(String, String)> = sqlx::query_as(
        "SELECT user_id,action FROM mesh_audit WHERE action LIKE 'mesh-ssh.%' ORDER BY id",
    )
    .fetch_all(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(
        audits,
        [
            "mesh-ssh.login-rule-add",
            "mesh-ssh.names-match",
            "mesh-ssh.set",
            "mesh-ssh.login-rule-remove",
            "mesh-ssh.names-match",
            "mesh-ssh.set",
        ]
        .map(|action| (f.user.clone(), action.to_owned()))
    );
    server.abort();
}

/// The same socket keeps the sign-in tap but sees a policy edit before the next write.
#[tokio::test]
async fn mesh_rotation_reads_the_live_window_on_the_same_socket() {
    let _guard = SERIAL.lock().await;
    let (f, address, server) = socket_fixture().await;
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state WHERE singleton=1")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    tapped(&f.auth.pool, 600).await;
    let mut socket = browser(&f, address).await;
    let (ok, result) = call(
        &mut socket,
        "mesh.rotation.interval.set",
        &json!({"rotation_period_secs": 900, "expected_revision": revision}),
    )
    .await;
    assert!(ok, "a ten-minute tap still allows rotation: {result}");
    f.auth.admin_window.publish_minutes(5);
    let (ok, result) = call(
        &mut socket,
        "mesh.rotation.interval.set",
        &json!({"rotation_period_secs": 1800, "expected_revision": revision + 1}),
    )
    .await;
    assert!(!ok);
    assert_eq!(result["error"], "confirm with your passkey again");
    let saved: i64 =
        sqlx::query_scalar("SELECT rotation_period_secs FROM mesh_dataplane WHERE singleton=1")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(saved, 900);
    server.abort();
}
