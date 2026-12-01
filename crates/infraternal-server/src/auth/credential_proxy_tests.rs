//! App proof and node separation tests for durable credential proxy grants.

use super::*;
use infraternal_plugin_secrets::proxy_policy::{
    GrantScope, HostApproval, HostChoice, Program, RenewalKey,
};

/// A scoped CLI key can stage, but only the app's exact tap can approve a standing grant.
#[tokio::test]
async fn the_app_tap_is_required_and_a_standing_program_cannot_become_a_proxy() {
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
    sqlx::query("INSERT INTO mesh_nodes(id,name,public_key) VALUES(101,'program',zeroblob(32)),(102,'proxy',randomblob(32))")
        .execute(&f.auth.pool).await.unwrap();
    f.auth.proxy_set_role(&key, 102, true, NOW).await.unwrap();
    let request = f
        .auth
        .proxy_grant_start(
            &key,
            GrantScope {
                id: [0; 16],
                proxy_node: 102,
                program: Program {
                    node: 101,
                    uid: [4; 16],
                    name: "ci-bot".into(),
                    node_name: "untrusted label".into(),
                },
                key_name: "release".into(),
                expires_at: None,
                renewal_verifier: RenewalKey::generate().verifier(),
                host_approval: None,
            },
            NOW,
        )
        .await
        .unwrap();
    let code = str_field(&request, "request");
    let pending = f.auth.proxy_grant_result(&key, code, NOW).await.unwrap();
    assert_eq!(pending["state"], "pending");
    assert!(matches!(
        f.auth
            .proxy_grant_approve(&f.session, code, None, NOW)
            .await,
        Err(Error::Denied)
    ));
    let shown = f
        .auth
        .proxy_grant_review(&f.session, code, NOW)
        .await
        .unwrap();
    assert!(shown["scope"]["expires_at"].is_null());
    assert_eq!(shown["scope"]["program"]["name"], "ci-bot");
    assert_eq!(shown["scope"]["program"]["node_name"], "program");
    assert_eq!(pending["program_name"], "ci-bot");
    assert_eq!(pending["node_name"], "program");
    let host_approval = HostApproval {
        host: "api.example.com".into(),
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
            .proxy_grant_approve(&tapped_session, code, None, NOW)
            .await,
        Err(Error::Denied)
    ));
    let approval = f
        .auth
        .proxy_grant_approve(&tapped_session, code, Some(host_approval), NOW)
        .await
        .unwrap();
    let approved = f.auth.proxy_grant_result(&key, code, NOW).await.unwrap();
    assert_eq!(approved["grant"], approval["grant"]);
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
