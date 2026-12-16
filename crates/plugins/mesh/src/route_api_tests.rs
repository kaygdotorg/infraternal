//! Subnet routes end to end through storage (D197 M3): a node's advertisement, the owner's approval,
//! the snapshots that follow, and revocation. These pin the security rules that matter most: nothing
//! is routed without approval and an explicit grant, only the owner approves (with fresh authority when a session asks),
//! overlaps are refused with the reason, a withdrawn network stops at once, and a revoked approval
//! takes its arrows with it.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::{
    api::MeshService,
    dataplane::Config,
    policy::{
        model::{NodeId, PublicKey},
        networks::Network,
        rules::TrafficPolicy,
    },
};

/// Parse a network the test knows is valid.
fn net(text: &str) -> Network {
    text.parse().unwrap()
}

/// A migrated in-memory server with an owner `owner`, a member `alice`, and the server plus nodes
/// `router` and `client`, all able to receive subnet routes.
async fn mesh() -> (MeshService, [NodeId; 3], SqlitePool) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!("../../infraternal-server/migrations")
        .run(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES('owner','owner',1,'fixture','owner','Owner'),('alice','alice',0,'fixture','alice','Alice')")
        .execute(&pool)
        .await
        .unwrap();
    let service = MeshService::new(pool.clone());
    let store = service.dataplane();
    let mut ids = Vec::new();
    // The server's own device is the host the server agent mark names (#1116).
    crate::server_device_fixture::mark_device(&pool, crate::server_device_fixture::SERVER_DEVICE)
        .await
        .unwrap();
    for (host, key) in [
        (crate::server_device_fixture::SERVER_DEVICE, 1),
        ("router", 2),
        ("client", 3),
    ] {
        let (id, _) = store
            .attach(
                host,
                PublicKey([key; 32]),
                Some("198.51.100.10:10254".parse().unwrap()),
                false,
            )
            .await
            .unwrap();
        store.record_routes(id, Some(&[])).await.unwrap();
        ids.push(id);
    }
    (service, ids.try_into().unwrap(), pool)
}

/// Run a route action as the owner without a session freshness check (the adapter's part).
async fn owner(service: &MeshService, action: &str, input: Value) -> Value {
    service
        .execute("owner", action, &serde_json::to_vec(&input).unwrap(), 1_000)
        .await
        .unwrap()
}

/// Approval registers a subnet. An explicit rule gives the client access to it.
async fn grant_subnet(service: &MeshService, client: NodeId, route: &Value) {
    let created = owner(
        service,
        "mesh.grant.create",
        json!({"name": "client-lan", "from": {"Node": client.0}, "to": {"Network": route}, "both_ways": false}),
    )
    .await;
    assert!(created["grant_id"].is_u64(), "{created}");
}

/// The networks `config`'s node reaches through `router`.
fn through(config: &Config, router: NodeId) -> Vec<Network> {
    config.peers[&router]
        .networks
        .through
        .iter()
        .map(|network| network.network)
        .collect()
}

/// Nothing is routed before the owner approves; non-owners and stale sessions cannot; withdrawal pauses and revoke re-lists under a new id.
#[tokio::test]
async fn an_advertised_network_is_routed_only_after_the_owner_approves_it() {
    let (service, [_, router, client], pool) = mesh().await;
    let store = service.dataplane();
    assert!(
        store
            .record_routes(router, Some(&[net("192.168.1.0/24")]))
            .await
            .unwrap()
    );
    // Advertised, not approved: no snapshot mentions it.
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
    let listed = owner(&service, LIST, json!({})).await;
    assert_eq!(listed["routes"][0]["state"], "waiting for approval");

    // A member who is not the owner cannot approve.
    let denied = service
        .execute(
            "alice",
            APPROVE,
            br#"{"node_id":2,"network":"192.168.1.0/24"}"#,
            1_000,
        )
        .await;
    assert_eq!(denied, Err(MeshApiError::Denied));
    // A session whose passkey authority is not fresh cannot either.
    let settings = store.mesh_settings().await.unwrap();
    let stale = execute(
        &pool,
        &settings,
        Actor::User {
            id: "owner",
            fresh: Some(("no-such-session", &AdminWindow::default())),
        },
        Request::Approve(Approve {
            node_id: router.0,
            network: net("192.168.1.0/24"),
            masquerade: true,
        }),
        1_000,
    )
    .await;
    assert_eq!(stale, Err(MeshApiError::FreshRequired));

    let approved = owner(
        &service,
        APPROVE,
        json!({"node_id": router.0, "network": "192.168.1.0/24"}),
    )
    .await;
    assert_eq!(approved["state"], "approved");
    let route = approved["route_id"].as_u64().unwrap();
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
    grant_subnet(&service, client, &approved["route_id"]).await;
    let client_view = store.config(client).await.unwrap();
    assert_eq!(through(&client_view, router), [net("192.168.1.0/24")]);
    assert_eq!(
        client_view.peers[&router].networks.through[0].outbound,
        TrafficPolicy::All
    );
    let router_view = store.config(router).await.unwrap();
    let served = &router_view.peers[&client].networks.served[0];
    assert_eq!(served.network, net("192.168.1.0/24"));
    assert!(!served.keep_source, "masquerade is the default");

    // The node stops advertising it: routing stops, the approval stays for later.
    assert!(store.record_routes(router, Some(&[])).await.unwrap());
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
    assert_eq!(
        owner(&service, LIST, json!({})).await["routes"][0]["state"],
        "approved, not advertised"
    );
    assert!(
        store
            .record_routes(router, Some(&[net("192.168.1.0/24")]))
            .await
            .unwrap()
    );
    assert_eq!(
        through(&store.config(client).await.unwrap(), router),
        [net("192.168.1.0/24")]
    );

    // Revoke: routing stops and the network waits for approval again under a new identity.
    let revoked = owner(&service, REVOKE, json!({"route_id": route})).await;
    assert_eq!(revoked["state"], "revoked");
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
    let listed = owner(&service, LIST, json!({})).await;
    assert_eq!(listed["routes"][0]["state"], "waiting for approval");
    assert_ne!(listed["routes"][0]["route_id"].as_u64(), Some(route));
}

/// Overlaps, the mesh range and unadvertised networks are refused with the reason, and the list shows it in advance.
#[tokio::test]
async fn overlaps_and_unroutable_networks_are_refused_with_the_reason() {
    let (service, [_, router, client], _pool) = mesh().await;
    let store = service.dataplane();
    store
        .record_routes(router, Some(&[net("192.168.0.0/16")]))
        .await
        .unwrap();
    store
        .record_routes(client, Some(&[net("192.168.7.0/24"), net("10.254.9.0/24")]))
        .await
        .unwrap();
    owner(
        &service,
        APPROVE,
        json!({"node_id": router.0, "network": "192.168.0.0/16"}),
    )
    .await;
    let overlap = owner(
        &service,
        APPROVE,
        json!({"node_id": client.0, "network": "192.168.7.0/24"}),
    )
    .await;
    assert_eq!(overlap["state"], "refused");
    assert!(
        overlap["reason"]
            .as_str()
            .unwrap()
            .contains("overlaps 192.168.0.0/16, which is already approved"),
        "{overlap}"
    );
    let mesh_range = owner(
        &service,
        APPROVE,
        json!({"node_id": client.0, "network": "10.254.9.0/24"}),
    )
    .await;
    assert!(
        mesh_range["reason"]
            .as_str()
            .unwrap()
            .contains("mesh's own range"),
        "{mesh_range}"
    );
    // The list says why before anyone tries.
    let listed = owner(&service, LIST, json!({})).await;
    let waiting: Vec<_> = listed["routes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|route| route["state"] == "waiting for approval")
        .collect();
    assert_eq!(waiting.len(), 2);
    assert!(waiting.iter().all(|route| route["refused"].is_string()));
    // A network the node does not advertise cannot be approved.
    let absent = owner(
        &service,
        APPROVE,
        json!({"node_id": client.0, "network": "172.16.0.0/24"}),
    )
    .await;
    assert!(
        absent["reason"]
            .as_str()
            .unwrap()
            .contains("does not advertise"),
        "{absent}"
    );
}

/// Under deny by default only an arrow to the network grants it, with its ports; networks are never sources; revoke removes the arrow.
#[tokio::test]
async fn arrows_to_a_network_decide_who_reaches_it_and_go_with_its_revocation() {
    let (service, [server, router, client], pool) = mesh().await;
    let store = service.dataplane();
    owner(
        &service,
        "mesh.default.set",
        json!({"default_policy": "Deny", "expected_revision": revision(&pool).await}),
    )
    .await;
    store
        .record_routes(router, Some(&[net("192.168.1.0/24")]))
        .await
        .unwrap();
    let route = owner(
        &service,
        APPROVE,
        json!({"node_id": router.0, "network": "192.168.1.0/24", "masquerade": false}),
    )
    .await["route_id"]
        .as_u64()
        .unwrap();
    // Deny by default: approved, but nobody may reach it yet.
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
    // An arrow from the client to the network grants exactly its ports.
    let created = owner(
        &service,
        "mesh.grant.create",
        json!({"name": "client-lan", "from": {"Node": client.0}, "to": {"Network": route}, "both_ways": false, "ports": {"Ports": [{"protocol": "Tcp", "number": 5432}]}}),
    )
    .await;
    assert!(created["grant_id"].is_u64(), "{created}");
    let view = store.config(client).await.unwrap();
    assert_eq!(through(&view, router), [net("192.168.1.0/24")]);
    let outbound = &view.peers[&router].networks.through[0].outbound;
    assert!(matches!(outbound, TrafficPolicy::Ports(ports) if ports.len() == 1));
    assert_eq!(
        through(&store.config(server).await.unwrap(), router),
        [],
        "a node outside the arrow gets nothing"
    );
    let router_view = store.config(router).await.unwrap();
    assert!(router_view.peers[&client].networks.served[0].keep_source);
    // A network is never an arrow's source, and never two-way.
    for grant in [
        json!({"name": "from-lan", "from": {"Network": route}, "to": {"Node": client.0}, "both_ways": false}),
        json!({"name": "both", "from": {"Node": client.0}, "to": {"Network": route}, "both_ways": true}),
    ] {
        assert_eq!(
            service
                .execute(
                    "owner",
                    "mesh.grant.create",
                    &serde_json::to_vec(&grant).unwrap(),
                    1_000
                )
                .await,
            Err(MeshApiError::InvalidInput),
            "{grant}"
        );
    }
    // Revoking removes the arrow too, so it can never point at a later approval.
    let revoked = owner(&service, REVOKE, json!({"route_id": route})).await;
    assert_eq!(revoked["arrows_removed"], 1);
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
    let arrows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mesh_grants WHERE to_kind='network'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(arrows, 0);
}

/// The mesh revision now.
async fn revision(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT revision FROM mesh_state WHERE singleton=1")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A node that cannot decode subnet routes never receives them, as client or as router.
#[tokio::test]
async fn a_node_that_does_not_understand_routes_never_receives_them() {
    let (service, [_, router, client], _pool) = mesh().await;
    let store = service.dataplane();
    store
        .record_routes(router, Some(&[net("192.168.1.0/24")]))
        .await
        .unwrap();
    owner(
        &service,
        APPROVE,
        json!({"node_id": router.0, "network": "192.168.1.0/24"}),
    )
    .await;
    // The client reinstalls an older build: its probe answer says nothing about routes.
    assert!(store.record_routes(client, None).await.unwrap());
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
    // A router that stops understanding routes stops being one.
    assert!(store.record_routes(router, None).await.unwrap());
    store.record_routes(client, Some(&[])).await.unwrap();
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
}

/// Root on the server machine approves without a session (D400), audited as the owner via the local socket.
#[tokio::test]
async fn the_local_operator_approves_without_a_session() {
    let (service, [_, router, client], pool) = mesh().await;
    let store = service.dataplane();
    store
        .record_routes(router, Some(&[net("192.168.1.0/24")]))
        .await
        .unwrap();
    let approved = service
        .execute_local_route(
            APPROVE,
            br#"{"node_id":2,"network":"192.168.1.0/24"}"#,
            1_000,
        )
        .await
        .unwrap();
    assert_eq!(approved["state"], "approved", "{approved}");
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
    grant_subnet(&service, client, &approved["route_id"]).await;
    assert_eq!(
        through(&store.config(client).await.unwrap(), router),
        [net("192.168.1.0/24")]
    );
    // The audit names the owner and says the call came from the server machine.
    let detail: String = sqlx::query_scalar(
        "SELECT detail_json FROM mesh_audit WHERE action='mesh.route.approve' AND user_id='owner'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(detail.contains(r#""via":"local""#), "{detail}");
}

/// A declined network stops waiting and is remembered through a withdrawal and a re-advertisement; only the owner
/// declines; an approved network cannot be declined (that is a revoke); Approve still works and clears the decline.
#[tokio::test]
async fn a_declined_network_is_remembered_until_the_owner_approves_it() {
    let (service, [_, router, client], pool) = mesh().await;
    let store = service.dataplane();
    store
        .record_routes(router, Some(&[net("192.168.1.0/24")]))
        .await
        .unwrap();
    let route = owner(&service, LIST, json!({})).await["routes"][0]["route_id"]
        .as_u64()
        .unwrap();
    let denied = service
        .execute(
            "alice",
            DECLINE,
            &serde_json::to_vec(&json!({"route_id": route})).unwrap(),
            1_000,
        )
        .await;
    assert_eq!(denied, Err(MeshApiError::Denied));

    let before = revision(&pool).await;
    let declined = owner(&service, DECLINE, json!({"route_id": route})).await;
    assert_eq!(declined["state"], "declined");
    assert_eq!(
        revision(&pool).await,
        before + 1,
        "a decline is one revision"
    );
    // Declining again writes nothing.
    let again = owner(&service, DECLINE, json!({"route_id": route})).await;
    assert!(again.get("revision").is_none(), "{again}");
    assert_eq!(revision(&pool).await, before + 1);
    let listed = owner(&service, LIST, json!({})).await;
    assert_eq!(listed["routes"][0]["state"], "declined");
    assert_eq!(listed["routes"][0]["advertised"], true);
    assert!(listed["routes"][0].get("refused").is_none());

    // The machine withdraws it and advertises it again: still declined, same identity.
    store.record_routes(router, Some(&[])).await.unwrap();
    let withdrawn = owner(&service, LIST, json!({})).await;
    assert_eq!(withdrawn["routes"][0]["state"], "declined");
    assert_eq!(withdrawn["routes"][0]["advertised"], false);
    store
        .record_routes(router, Some(&[net("192.168.1.0/24")]))
        .await
        .unwrap();
    let back = owner(&service, LIST, json!({})).await;
    assert_eq!(back["routes"][0]["state"], "declined");
    assert_eq!(back["routes"][0]["route_id"].as_u64(), Some(route));
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);

    // Approve still works and takes the decline back.
    let approved = owner(
        &service,
        APPROVE,
        json!({"node_id": router.0, "network": "192.168.1.0/24"}),
    )
    .await;
    assert_eq!(approved["state"], "approved");
    assert_eq!(through(&store.config(client).await.unwrap(), router), []);
    grant_subnet(&service, client, &approved["route_id"]).await;
    assert_eq!(
        through(&store.config(client).await.unwrap(), router),
        [net("192.168.1.0/24")]
    );
    let declined_at: Option<i64> =
        sqlx::query_scalar("SELECT declined_at FROM mesh_routes WHERE id=?")
            .bind(i64::try_from(route).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(declined_at, None);
    // An approved network is revoked, never declined.
    let refused = service
        .execute(
            "owner",
            DECLINE,
            &serde_json::to_vec(&json!({"route_id": route})).unwrap(),
            1_000,
        )
        .await;
    assert_eq!(refused, Err(MeshApiError::NotFound));
    // Revoke puts it back to waiting (not declined), with a new identity.
    owner(&service, REVOKE, json!({"route_id": route})).await;
    let waiting = owner(&service, LIST, json!({})).await;
    assert_eq!(waiting["routes"][0]["state"], "waiting for approval");
}

/// Publish node assignments follow stable node IDs, are audited once, and change no mesh access.
#[tokio::test]
async fn publish_assignments_reach_only_the_selected_node() {
    use crate::publish_node_api::{LIST, MARK, UNMARK};

    let (service, [server, selected, other], pool) = mesh().await;
    let store = service.dataplane();
    let remote = uuid::Uuid::from_u128(42);
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootful',0,1)")
        .bind(remote.as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO remote_host_bootstrap(host_id,address,linux_at_enrollment) VALUES(?,'root@fixture',1)",
    )
    .bind(remote.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE mesh_nodes SET dataplane_host=? WHERE id=?")
        .bind(remote.to_string())
        .bind(i64::try_from(selected.0).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    service.invalidate_dataplane().await;
    let before = store.config(selected).await.unwrap();
    let mark = serde_json::to_vec(&json!({"node": selected.0.to_string()})).unwrap();
    let initial = service
        .execute_local_publish_node(LIST, b"{}", 1000)
        .await
        .unwrap();
    assert_eq!(initial["publish_nodes"], json!([]));
    let bad = service
        .execute_local_publish_node(MARK, br#"{"node":"missing"}"#, 1001)
        .await;
    assert_eq!(bad, Err(MeshApiError::NotFound));
    let assigned = service
        .execute_local_publish_node(MARK, &mark, 1002)
        .await
        .unwrap();
    assert_eq!(assigned["publish_node"]["node_id"], selected.0);
    assert_eq!(assigned["assigned"], true);
    assert_eq!(assigned["changed"], true);
    let same = service
        .execute_local_publish_node(MARK, &mark, 1003)
        .await
        .unwrap();
    assert_eq!(same["changed"], false);
    assert!(same.get("revision").is_none());
    let assigned_nodes = service
        .execute_local_publish_node(LIST, b"{}", 1004)
        .await
        .unwrap();
    assert_eq!(
        assigned_nodes["publish_nodes"],
        json!([assigned["publish_node"]])
    );
    let snapshot = store.snapshot().await.unwrap();
    assert!(snapshot.publish_assigned(selected));
    assert_eq!(store.config(selected).await.unwrap().peers, before.peers);
    for node in [server, other] {
        assert!(!snapshot.publish_assigned(node));
    }
    let name = serde_json::to_vec(&json!({"node": assigned["publish_node"]["name"]})).unwrap();
    let cleared = service
        .execute_local_publish_node(UNMARK, &name, 1005)
        .await
        .unwrap();
    assert_eq!(cleared["assigned"], false);
    assert!(!store.snapshot().await.unwrap().publish_assigned(selected));
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM mesh_audit WHERE action LIKE 'mesh.publish.assignment.%' ORDER BY revision",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(audit, [MARK, UNMARK]);
}

/// Large publish node inventories cross the control socket as bounded, disjoint pages.
#[tokio::test]
async fn publish_node_listing_pages_by_stable_node_number() {
    let (service, _, pool) = mesh().await;
    sqlx::query(
        "WITH RECURSIVE node(id) AS (SELECT 1000 UNION ALL SELECT id+1 FROM node WHERE id<1299)          INSERT INTO mesh_nodes(id,name,public_key,publish_assigned)          SELECT id,'node-'||id,CAST(printf('%032d',id) AS BLOB),1 FROM node",
    )
    .execute(&pool)
    .await
    .unwrap();
    let first = service
        .execute_local_publish_node(crate::publish_node_api::LIST, b"{}", 1000)
        .await
        .unwrap();
    assert_eq!(first["publish_nodes"].as_array().unwrap().len(), 256);
    assert_eq!(first["next_after"], 1255);
    let rest = service
        .execute_local_publish_node(crate::publish_node_api::LIST, br#"{"after":1255}"#, 1000)
        .await
        .unwrap();
    let publish_nodes = rest["publish_nodes"].as_array().unwrap();
    assert_eq!(publish_nodes.len(), 44);
    assert_eq!(publish_nodes.first().unwrap()["node_id"], 1256);
    assert_eq!(publish_nodes.last().unwrap()["node_id"], 1299);
    assert!(rest.get("next_after").is_none());
}

/// A numeric name and a different node with that number must not select either one.
#[tokio::test]
async fn publish_node_refuses_an_ambiguous_numeric_selector() {
    use crate::publish_node_api::{LIST, MARK, UNMARK};

    let (service, [_, numbered, named], pool) = mesh().await;
    let selector = numbered.0.to_string();
    owner(
        &service,
        "mesh.node.rename",
        json!({"node_id": named.0, "name": selector}),
    )
    .await;
    let input = serde_json::to_vec(&json!({"node": selector})).unwrap();
    for action in [MARK, UNMARK] {
        assert_eq!(
            service
                .execute_local_publish_node(action, &input, 1000)
                .await,
            Err(MeshApiError::InvalidInput)
        );
    }
    for noncanonical in [format!("0{selector}"), format!("+{selector}")] {
        let input = serde_json::to_vec(&json!({"node": noncanonical})).unwrap();
        assert_eq!(
            service.execute_local_publish_node(MARK, &input, 1000).await,
            Err(MeshApiError::NotFound)
        );
    }
    let listed = service
        .execute_local_publish_node(LIST, b"{}", 1001)
        .await
        .unwrap();
    assert_eq!(listed["publish_nodes"], json!([]));
    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_audit WHERE action LIKE 'mesh.publish.assignment.%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit, 0);
}

/// Publish allows rootful Linux nodes and exposes how the server knows their OS (D408, #640).
#[tokio::test]
async fn publish_node_mark_requires_a_rootful_linux_host() {
    use crate::publish_node_api::{LIST, MARK};

    let (service, [_, selected, _], pool) = mesh().await;
    let input = serde_json::to_vec(&json!({"node": selected.0.to_string()})).unwrap();
    assert!(
        service
            .execute_local_publish_node(MARK, &input, 1000)
            .await
            .is_err()
    );
    let root = Some(0);
    let linux = Some("Linux");
    let verified = Some((true, None));
    let inventory_only = Some((false, Some("Debian GNU/Linux")));
    for (index, (mode, uid, bootstrap, hello_os, revoked_at, linux_source)) in [
        ("device", None, verified, linux, None, None),
        ("rootless", Some(1000), None, linux, None, None),
        ("rootful", root, inventory_only, None, None, None),
        ("rootful", root, None, Some("macOS"), None, None),
        ("rootful", root, None, linux, Some(2_i64), None),
        ("rootful", root, None, linux, None, Some("reported")),
        (
            "rootful",
            root,
            inventory_only,
            linux,
            None,
            Some("reported"),
        ),
        ("rootful", root, verified, None, None, Some("verified")),
        ("rootful", root, verified, linux, None, Some("verified")),
    ]
    .into_iter()
    .enumerate()
    {
        let host = uuid::Uuid::from_u128(u128::try_from(index).unwrap() + 1);
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,reported_os,revoked_at) VALUES(?,'owner',?,?,1,?,?)")
            .bind(host.as_bytes().as_slice()).bind(mode).bind(uid).bind(hello_os).bind(revoked_at)
            .execute(&pool).await.unwrap();
        if let Some((verified_linux, inventory_os)) = bootstrap {
            sqlx::query(
                "INSERT INTO remote_host_bootstrap(host_id,address,linux_at_enrollment,os) VALUES(?,'root@fixture',?,?)",
            )
            .bind(host.as_bytes().as_slice())
            .bind(verified_linux)
            .bind(inventory_os)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query("UPDATE mesh_nodes SET dataplane_host=? WHERE id=?")
            .bind(host.to_string())
            .bind(i64::try_from(selected.0).unwrap())
            .execute(&pool)
            .await
            .unwrap();
        let result = service.execute_local_publish_node(MARK, &input, 1001).await;
        if let Some(source) = linux_source {
            let marked = result.unwrap();
            assert_eq!(marked["publish_node"]["linux_source"], source);
            let listed = service
                .execute_local_publish_node(LIST, b"{}", 1002)
                .await
                .unwrap();
            assert_eq!(listed["publish_nodes"], json!([marked["publish_node"]]));
        } else {
            assert_eq!(
                result,
                Err(MeshApiError::PublishIneligible),
                "{mode} {bootstrap:?} {hello_os:?} {revoked_at:?}"
            );
        }
    }
    let listed = service
        .execute_local_publish_node(LIST, b"{}", 1002)
        .await
        .unwrap();
    assert_eq!(listed["publish_nodes"].as_array().unwrap().len(), 1);
    sqlx::query("UPDATE mesh_nodes SET dataplane_host=NULL WHERE id=?")
        .bind(i64::try_from(selected.0).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let cleared = service
        .execute_local_publish_node(crate::publish_node_api::UNMARK, &input, 1003)
        .await
        .unwrap();
    assert_eq!(cleared["assigned"], false);
}
/// Publish operator actions reject non-objects, extra fields and selectors outside their bound.
#[tokio::test]
async fn publish_node_validates_operator_input_before_writing() {
    use crate::publish_node_api::{LIST, MARK};
    let (service, _, pool) = mesh().await;
    for input in [
        br#"["server"]"#.as_slice(),
        br#"{"node":"server","unexpected":true}"#,
        br#"{"node":"server","node":"server"}"#,
        br#"{"node":" server"}"#,
        br#"{"node":""}"#,
    ] {
        assert_eq!(
            service.execute_local_publish_node(MARK, input, 1000).await,
            Err(MeshApiError::InvalidInput)
        );
    }
    let oversized = serde_json::to_vec(&json!({"node": "a".repeat(254)})).unwrap();
    assert_eq!(
        service
            .execute_local_publish_node(MARK, &oversized, 1000)
            .await,
        Err(MeshApiError::InvalidInput)
    );
    assert_eq!(
        service
            .execute_local_publish_node(LIST, br#"{"after":-1}"#, 1000)
            .await,
        Err(MeshApiError::InvalidInput)
    );
    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_audit WHERE action LIKE 'mesh.publish.assignment.%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit, 0);
}

/// D29 under D410: the owner and an unscoped role cover every node; a role scoped to tags covers a
/// node only when it covers every one of its tags, never an untagged one; a person without the
/// permission is refused before anything is read. A list names only covered nodes.
#[tokio::test]
async fn publish_assignment_follows_the_node_management_grant() {
    use crate::publish_node_api::{LIST, MARK, UNMARK};
    use crate::test_caller::Caller;

    let (service, [_, tagged, other], pool) = mesh().await;
    for node in [tagged, other] {
        let host = uuid::Uuid::from_u128(u128::from(node.0) + 100);
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootful',0,1)")
            .bind(host.as_bytes().as_slice()).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO remote_host_bootstrap(host_id,address,linux_at_enrollment) VALUES(?,'root@fixture',1)")
            .bind(host.as_bytes().as_slice()).execute(&pool).await.unwrap();
        sqlx::query("UPDATE mesh_nodes SET dataplane_host=? WHERE id=?")
            .bind(host.to_string())
            .bind(i64::try_from(node.0).unwrap())
            .execute(&pool)
            .await
            .unwrap();
    }
    for tag in ["web", "db"] {
        owner(&service, "mesh.tag.create", json!({"name": tag})).await;
    }
    owner(
        &service,
        "mesh.tag.member.add",
        json!({"tag": "web", "node_id": tagged.0}),
    )
    .await;
    sqlx::raw_sql("INSERT INTO mesh_roles(name,created_at) VALUES('web-nodes',1); INSERT INTO mesh_role_actions(role_name,action,scope_tag) VALUES('web-nodes','mesh.manage_nodes','web'); INSERT INTO mesh_user_roles(user_id,role_name) VALUES('alice','web-nodes');")
        .execute(&pool)
        .await
        .unwrap();
    let alice = Caller::web(pool.clone(), "alice");
    let owner_browser = Caller::web(pool.clone(), "owner");
    let of = |node: NodeId| serde_json::to_vec(&json!({"node": node.0.to_string()})).unwrap();

    // Covered: the only tag is in her role. Untagged: only an unscoped role.
    service
        .publish_assignment(&alice, MARK, &of(tagged), 1000)
        .await
        .unwrap();
    assert_eq!(
        service
            .publish_assignment(&alice, MARK, &of(other), 1000)
            .await,
        Err(MeshApiError::NotPermitted)
    );
    service
        .publish_assignment(&owner_browser, MARK, &of(other), 1000)
        .await
        .unwrap();
    let listed = |value: Value| -> Vec<u64> {
        value["publish_nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["node_id"].as_u64().unwrap())
            .collect()
    };
    let seen = service
        .publish_assignment(&alice, LIST, b"{}", 1000)
        .await
        .unwrap();
    assert_eq!(listed(seen), [tagged.0]);
    let all = service
        .publish_assignment(&owner_browser, LIST, b"{}", 1000)
        .await
        .unwrap();
    assert_eq!(listed(all), [tagged.0, other.0]);

    // A second tag she does not cover takes the node out of her reach, list included.
    owner(
        &service,
        "mesh.tag.member.add",
        json!({"tag": "db", "node_id": tagged.0}),
    )
    .await;
    assert_eq!(
        service
            .publish_assignment(&alice, UNMARK, &of(tagged), 1000)
            .await,
        Err(MeshApiError::NotPermitted)
    );
    let seen = service
        .publish_assignment(&alice, LIST, b"{}", 1000)
        .await
        .unwrap();
    assert_eq!(listed(seen), Vec::<u64>::new());

    // An unscoped role covers both.
    sqlx::query("INSERT INTO mesh_role_actions(role_name,action,scope_tag) VALUES('web-nodes','mesh.manage_nodes',NULL)")
        .execute(&pool)
        .await
        .unwrap();
    service
        .publish_assignment(&alice, UNMARK, &of(other), 1000)
        .await
        .unwrap();

    // Without the permission nothing is admitted, a read included.
    sqlx::query("DELETE FROM mesh_user_roles")
        .execute(&pool)
        .await
        .unwrap();
    for (action, input) in [(LIST, b"{}".to_vec()), (MARK, of(tagged))] {
        assert_eq!(
            service
                .publish_assignment(&alice, action, &input, 1000)
                .await,
            Err(MeshApiError::NotPermitted)
        );
    }
}

/// #643, #686: a removed account holds no node grant, whatever its role rows say. This is defence
/// in depth: removal deletes the person's mesh roles, sessions and keys in one transaction, so the
/// first case needs a hand-made database, and the second is a race inside one request. A holder of
/// a Mesh role and an administrator are both refused at the point the grant is asked, a list
/// included, and a person who is not removed still passes.
#[tokio::test]
async fn a_removed_account_holds_no_node_grant() {
    use crate::publish_node_api::{LIST, MARK, run};
    use crate::test_caller::Caller;

    let (_, [_, node, _], pool) = mesh().await;
    let host = uuid::Uuid::from_u128(u128::from(node.0) + 100);
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootful',0,1)")
        .bind(host.as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO remote_host_bootstrap(host_id,address,linux_at_enrollment) VALUES(?,'root@fixture',1)")
        .bind(host.as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("UPDATE mesh_nodes SET dataplane_host=? WHERE id=?")
        .bind(host.to_string())
        .bind(i64::try_from(node.0).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users(id,name,owner,admin,recovery_hash,username,display_name) VALUES('boss','boss',0,1,'fixture','boss','Boss')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql("INSERT INTO mesh_roles(name,created_at) VALUES('nodes',1); INSERT INTO mesh_role_actions(role_name,action,scope_tag) VALUES('nodes','mesh.manage_nodes',NULL); INSERT INTO mesh_user_roles(user_id,role_name) VALUES('alice','nodes');")
        .execute(&pool)
        .await
        .unwrap();
    let alice = Caller::web(pool.clone(), "alice");
    let boss = Caller::web(pool.clone(), "boss");
    let of = serde_json::to_vec(&json!({"node": node.0.to_string()})).unwrap();
    for caller in [&alice, &boss] {
        run(&pool, caller, LIST, b"{}", 1000).await.unwrap();
    }

    sqlx::query("UPDATE users SET removed_at=1 WHERE id IN ('alice','boss')")
        .execute(&pool)
        .await
        .unwrap();
    for (who, caller) in [("role holder", &alice), ("administrator", &boss)] {
        for (action, input) in [(LIST, b"{}".to_vec()), (MARK, of.clone())] {
            assert_eq!(
                run(&pool, caller, action, &input, 1000).await,
                Err(MeshApiError::NotPermitted),
                "{who} {action}"
            );
        }
    }
    // The grant asked again inside the writer transaction, after the call was admitted, refuses
    // the same account: the commit of a mark by an administrator removed meanwhile.
    let mut tx = infraternal_plugin_api::storage::begin_immediate(&pool)
        .await
        .unwrap();
    assert_eq!(
        crate::api::authorize_node_manager(&mut tx, "boss", i64::try_from(node.0).unwrap()).await,
        Err(MeshApiError::Denied)
    );
    drop(tx);
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT publish_assigned FROM mesh_nodes WHERE id=?")
            .bind(i64::try_from(node.0).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap()
    );
}

/// A Mesh watch loses view access when its account is removed, even with a retained role.
#[tokio::test]
async fn a_removed_account_cannot_rearm_a_mesh_watch() {
    let (service, _, pool) = mesh().await;
    sqlx::raw_sql("INSERT INTO mesh_roles(name,created_at) VALUES('watcher',1); INSERT INTO mesh_role_actions(role_name,action,scope_tag) VALUES('watcher','mesh.manage_nodes',NULL); INSERT INTO mesh_user_roles(user_id,role_name) VALUES('alice','watcher');")
        .execute(&pool)
        .await
        .unwrap();
    let filter = crate::api::MeshFilter::default();
    assert!(service.watch_deadline("alice", &filter, 1000).await.is_ok());
    sqlx::query("UPDATE users SET removed_at=1 WHERE id='alice'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        service.watch_deadline("alice", &filter, 1000).await,
        Err(MeshApiError::Denied)
    );
}
