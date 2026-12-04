//! App proof and node separation tests for durable credential proxy grants.

use super::*;
use infraternal_plugin_secrets::proxy_policy::{
    Account, GrantScope, HostApproval, HostChoice, ProxyReceipts, RenewalKey,
};

/// A scoped CLI key can stage, but only the app's exact tap can approve a standing grant.
#[tokio::test]
async fn app_tap_is_required_and_a_standing_caller_cannot_become_a_proxy() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    let key = zeroize::Zeroizing::new(random());
    sqlx::query(
        "INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at)
         VALUES(?,?,'proxy-test','[\"secrets:proxy\"]',?,?,?)",
    )
    .bind(hash(&key))
    .bind(&f.user)
    .bind(NOW)
    .bind(NOW + 60)
    .bind(NOW + 60)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    enroll_proxy_test_nodes(&f.auth.pool, &f.user).await;
    f.auth.proxy_set_role(&key, 102, true, NOW).await.unwrap();
    let proxy_identity = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    sqlx::query("UPDATE credential_proxy_nodes SET tls_identity=? WHERE node_id=102")
        .bind(proxy_identity)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let request = f
        .auth
        .proxy_grant_start(
            &key,
            GrantScope {
                id: [0; 16],
                proxy_node: 102,
                account: Account {
                    node: 101,
                    uid: 4,
                    name: "ci-bot".into(),
                    node_name: "untrusted label".into(),
                },
                key_name: "release".into(),
                expires_at: None,
                renewal_verifier: RenewalKey::generate().unwrap().verifier(),
                host_approval: None,
                host_decision: None,
                proxy_identity: None,
                device_approval: None,
            },
            NOW,
        )
        .await
        .unwrap();
    let device_approval = infraternal_plugin_secrets::proxy_approval::DeviceApproval {
        device: "fixture-device".into(),
        signature: "synthetic-device-proof".into(),
    };
    let code = str_field(&request, "request");
    let pending = f.auth.proxy_grant_result(&key, code, NOW).await.unwrap();
    assert_eq!(pending["state"], "pending");
    assert!(matches!(
        f.auth
            .proxy_grant_approve(&f.session, code, None, Some(device_approval.clone()), NOW)
            .await,
        Err(Error::Denied)
    ));
    let shown = f
        .auth
        .proxy_grant_review(&f.session, code, NOW)
        .await
        .unwrap();
    assert!(shown["scope"]["expires_at"].is_null());
    assert!(
        shown["scope"]["host_decision"]["generation"]
            .as_i64()
            .unwrap()
            > 0
    );
    assert_eq!(shown["scope"]["account"]["name"], "ci-bot");
    assert_eq!(shown["scope"]["account"]["node_name"], "account");
    assert_eq!(pending["account_name"], "ci-bot");
    assert_eq!(pending["node_name"], "account");
    let host_approval = HostApproval {
        origin: "https://api.example.com:443".into(),
        choice: HostChoice::Once,
    };
    let action = TapAction::ProxyGrant {
        request: str_field(&shown, "request").to_owned(),
        host_approval: Some(host_approval.clone()),
    };
    let start = f
        .auth
        .login_start_for(&f.user, Some(&action), NOW)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    let tapped_session = f
        .auth
        .login_finish(str_field(&start, "ceremony"), proof, "browser", NOW)
        .await
        .unwrap();
    assert!(matches!(
        f.auth
            .proxy_grant_approve(
                &tapped_session,
                code,
                None,
                Some(device_approval.clone()),
                NOW
            )
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        f.auth
            .proxy_grant_approve(
                &tapped_session,
                code,
                Some(host_approval.clone()),
                None,
                NOW
            )
            .await,
        Err(Error::Denied)
    ));
    let approval = f
        .auth
        .proxy_grant_approve(
            &tapped_session,
            code,
            Some(host_approval),
            Some(device_approval),
            NOW,
        )
        .await
        .unwrap();
    let approved = f.auth.proxy_grant_result(&key, code, NOW).await.unwrap();
    assert_eq!(approved["grant"], approval["grant"]);
    assert_eq!(approved["state"], "pending_activation");
    let id = Uuid::parse_str(str_field(&approval, "grant")).unwrap();
    let mut receipts = ProxyReceipts::default();
    receipts.applied(102, 1, Vec::new(), vec![id]);
    let rejected = f.auth.proxy_grant_result(&key, code, NOW).await.unwrap();
    assert_eq!(rejected["state"], "refused");
    receipts.applied(102, 2, vec![id], Vec::new());
    let ready = f.auth.proxy_grant_result(&key, code, NOW).await.unwrap();
    assert_eq!(ready["state"], "done");
    drop(receipts);
    let disconnected = f.auth.proxy_grant_result(&key, code, NOW).await.unwrap();
    assert_eq!(disconnected["state"], "pending_activation");
    assert!(matches!(
        f.auth.proxy_set_role(&key, 101, true, NOW).await,
        Err(Error::Denied)
    ));
    f.auth
        .proxy_grant_revoke(&key, str_field(&approval, "grant"), NOW)
        .await
        .unwrap();
    assert!(matches!(
        f.auth.proxy_set_role(&key, 101, true, NOW).await,
        Err(Error::Denied)
    ));
}

/// An administrator's proxy key can only manage their own machines and grants.
#[tokio::test]
async fn cross_account_proxy_changes_are_refused() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let key = zeroize::Zeroizing::new(random());
    sqlx::query(
        "INSERT INTO users(id,name,owner,admin,recovery_hash,username,display_name)
         VALUES('other-account','Other',0,1,'fixture','other-account','Other')",
    )
    .execute(&f.auth.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at)
         VALUES(?,'other-account','proxy-test','[\"secrets:proxy\"]',?,?,?)",
    )
    .bind(hash(&key))
    .bind(NOW)
    .bind(NOW + 60)
    .bind(NOW + 60)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    enroll_proxy_test_nodes(&f.auth.pool, &f.user).await;
    sqlx::query("INSERT INTO credential_proxy_nodes(node_id) VALUES(102)")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let grant_id = Uuid::new_v4();
    let grant = grant_id.to_string();
    let scope = GrantScope {
        id: *grant_id.as_bytes(),
        proxy_node: 102,
        account: Account {
            node: 101,
            uid: 4,
            name: "fixture".into(),
            node_name: "account".into(),
        },
        key_name: "fixture-key".into(),
        expires_at: None,
        renewal_verifier: RenewalKey::generate().unwrap().verifier(),
        host_approval: None,
        host_decision: None,
        proxy_identity: None,
        device_approval: None,
    };
    sqlx::query(
        "INSERT INTO credential_proxy_grants
         (id,request_hash,requester,requester_key_hash,request_deadline,proxy_node,program_node,scope_json,approved_at)
         VALUES(?,'fixture-request',?,'fixture-key',?,102,101,?,?)",
    )
    .bind(&grant)
    .bind(&f.user)
    .bind(NOW + 60)
    .bind(serde_json::to_string(&scope).unwrap())
    .bind(NOW)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    let mark = f.auth.proxy_set_role(&key, 102, true, NOW).await;
    let revoke = f.auth.proxy_grant_revoke(&key, &grant, NOW).await;
    let unmark = f.auth.proxy_set_role(&key, 102, false, NOW).await;
    assert!(matches!(mark, Err(Error::Denied)));
    assert!(matches!(revoke, Err(Error::Denied)));
    assert!(matches!(unmark, Err(Error::Denied)));
}

/// Create a caller and a proxy tied to the same person’s approved machines.
async fn enroll_proxy_test_nodes(pool: &sqlx::SqlitePool, owner: &str) {
    for (node, name) in [(101, "account"), (102, "proxy")] {
        let host = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved)
             VALUES(?,?,'rootful',0,?,1)",
        )
        .bind(host.as_bytes().as_slice())
        .bind(owner)
        .bind(NOW)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO mesh_nodes(id,name,public_key,dataplane_host) VALUES(?,?,randomblob(32),?)",
        )
        .bind(node)
        .bind(name)
        .bind(host.to_string())
        .execute(pool)
        .await
        .unwrap();
    }
}
