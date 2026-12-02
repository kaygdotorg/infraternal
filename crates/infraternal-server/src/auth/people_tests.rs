//! Exercise Community invite transactions with the existing software passkey fixture.
use super::*;
use crate::auth::{device_approval::can_approve_devices, people::Role};

/// Read the public token as an invitee would, from the fragment rather than the URL path.
fn invite_secret(link: &Value) -> &str {
    str_field(link, "link").split_once("#invite=").unwrap().1
}

/// Use a new authenticator and browser-made key envelopes to finish one enrollment.
async fn enroll_member(auth: &Auth, start: &Value) -> Result<String> {
    let device = Software::new();
    let user = str_field(start, "user_id");
    let dek = rand::random::<[u8; 32]>();
    let words = bip39::Mnemonic::generate(bip39::WordCount::Words24)
        .unwrap()
        .to_string();
    auth.registration_finish_with_verifier(
        str_field(start, "ceremony"),
        device.registration(start, ORIGIN, true),
        browser_wrap(&device.prf(start), &dek, user, "passkey"),
        Some(browser_wrap(
            &recovery_material(&words, "wrap"),
            &dek,
            user,
            "recovery",
        )),
        Some(recovery_verifier(&words)),
        NOW,
    )
    .await
}

/// An owner tap for one username and role cannot create a different invite.
#[tokio::test]
async fn people_invite_is_bound_to_name_and_role() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    for result in [
        f.auth
            .create_people_invite(&f.session, "asha", Role::Admin, NOW)
            .await,
        f.auth
            .create_people_invite(&f.session, "ravi", Role::Member, NOW)
            .await,
    ] {
        assert!(matches!(result, Err(Error::Denied)));
    }
    f.auth
        .create_people_invite(&f.session, "asha", Role::Member, NOW)
        .await
        .unwrap();
    assert!(matches!(
        f.auth
            .create_people_invite(&f.session, "asha", Role::Member, NOW)
            .await,
        Err(Error::Denied)
    ));
}

/// Two ceremonies can start, but just one can turn the reservation into an account.
#[tokio::test]
async fn people_invite_registers_one_private_account() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    let link = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "asha", Role::Member, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let secret = invite_secret(&link);
    let a = f
        .auth
        .people_invite_start(secret, Some("Asha Verma"), NOW)
        .await
        .unwrap();
    let b = f
        .auth
        .people_invite_start(secret, Some("Other Name"), NOW)
        .await
        .unwrap();
    let session = enroll_member(&f.auth, &a).await.unwrap();
    assert!(matches!(
        enroll_member(&f.auth, &b).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        f.auth.people_invite_preview(secret, NOW).await,
        Err(Error::Denied)
    ));
    let member = f.auth.session(&session, NOW).await.unwrap();
    assert_eq!(member.username, "asha");
    assert_eq!(member.display_name, "Asha Verma");
    assert!(matches!(
        f.auth.people_list(&session, NOW).await,
        Err(Error::Denied)
    ));
    let member_wraps = f.auth.wraps(&session, NOW).await.unwrap();
    let owner_wraps = f.auth.wraps(&f.session, NOW).await.unwrap();
    assert_ne!(member_wraps, owner_wraps);
    assert_eq!(member_wraps.as_array().unwrap().len(), 2);
    assert_eq!(owner_wraps.as_array().unwrap().len(), 2);
    sqlx::query(
        "INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at)
         VALUES(?,?,'owner-cli','[\"status:read\"]',?,?,?)",
    )
    .bind(hash(&random()))
    .bind(&f.user)
    .bind(NOW)
    .bind(NOW + DAY)
    .bind(NOW + DAY)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(f.auth.api_list(&session, NOW).await.unwrap(), json!([]));
    assert_eq!(
        f.auth.api_list(&f.session, NOW).await.unwrap()[0]["device"],
        "owner-cli"
    );
}

/// The fifth invite takes the last place. Cancellation releases it and kills that link.
#[tokio::test]
async fn people_open_invites_hold_places() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let mut saved = None;
    for username in ["asha", "ravi", "nina", "lea", "jo"] {
        bind_tap(
            &f.auth,
            &f.session,
            json!({"kind":"people.invite","username":username,"role":"member"}),
            NOW,
        )
        .await;
        saved = Some(
            serde_json::to_value(
                f.auth
                    .create_people_invite(&f.session, username, Role::Member, NOW)
                    .await
                    .unwrap(),
            )
            .unwrap(),
        );
    }
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"sam","role":"member"}),
        NOW,
    )
    .await;
    assert!(matches!(
        f.auth
            .create_people_invite(&f.session, "sam", Role::Member, NOW)
            .await,
        Err(Error::PeopleFull)
    ));
    let last = saved.unwrap();
    let id = str_field(&last, "id");
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite.cancel","id":id}),
        NOW,
    )
    .await;
    f.auth
        .cancel_people_invite(&f.session, id.to_owned(), NOW)
        .await
        .unwrap();
    assert!(matches!(
        f.auth
            .people_invite_preview(invite_secret(&last), NOW)
            .await,
        Err(Error::Denied)
    ));
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"sam","role":"member"}),
        NOW,
    )
    .await;
    f.auth
        .create_people_invite(&f.session, "sam", Role::Member, NOW)
        .await
        .unwrap();
}

/// A replacement keeps the seat and invalidates a ceremony started with the old link.
#[tokio::test]
async fn people_rotating_an_invite_invalidates_the_old_ceremony() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    let invite = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "asha", Role::Member, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let old = f
        .auth
        .people_invite_start(invite_secret(&invite), None, NOW)
        .await
        .unwrap();
    let id = str_field(&invite, "id");
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite.rotate","id":id}),
        NOW,
    )
    .await;
    let new = serde_json::to_value(
        f.auth
            .rotate_people_invite(&f.session, id.to_owned(), NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(new["id"], invite["id"]);
    assert_ne!(invite_secret(&new), invite_secret(&invite));
    assert!(matches!(
        enroll_member(&f.auth, &old).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        f.auth
            .people_invite_preview(invite_secret(&new), NOW + DAY)
            .await,
        Err(Error::Denied)
    ));
}

/// The current role is checked in the mutation transaction, and an admin cannot demote the owner.
#[tokio::test]
async fn people_role_changes_preserve_the_owner() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"admin"}),
        NOW,
    )
    .await;
    let invite = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "asha", Role::Admin, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let start = f
        .auth
        .people_invite_start(invite_secret(&invite), None, NOW)
        .await
        .unwrap();
    let admin = enroll_member(&f.auth, &start).await.unwrap();
    let roster = f.auth.people_list(&admin, NOW).await.unwrap();
    let recipient = roster["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|person| person["username"] == "asha")
        .unwrap();
    assert_eq!(recipient["ca_pending"], true);
    bind_tap(
        &f.auth,
        &admin,
        json!({"kind":"people.role","id":f.user,"role":"member"}),
        NOW,
    )
    .await;
    assert!(matches!(
        f.auth
            .set_person_role(&admin, f.user.clone(), Role::Member, NOW)
            .await,
        Err(Error::Denied)
    ));
    let id = str_field(&start, "user_id");
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.role","id":id,"role":"member"}),
        NOW,
    )
    .await;
    f.auth
        .set_person_role(&f.session, id.to_owned(), Role::Member, NOW)
        .await
        .unwrap();
    assert!(matches!(
        f.auth.people_list(&admin, NOW).await,
        Err(Error::Denied)
    ));
}

/// Removal tears down account authority, publishes its wake and frees the username.
#[cfg(feature = "remote")]
#[tokio::test]
async fn people_removal_only_revokes_the_target_account() {
    use crate::auth::people_removal::PeopleRemoval;
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    let invite = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "asha", Role::Member, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let start = f
        .auth
        .people_invite_start(invite_secret(&invite), None, NOW)
        .await
        .unwrap();
    let member = enroll_member(&f.auth, &start).await.unwrap();
    let account = str_field(&start, "user_id");
    let mut wake = f.auth.revocation_events(account);
    let owner_wake = f.auth.revocation_events(&f.user);
    let (socket, _peer) = UnixStream::pair().unwrap();
    let service = PeopleRemoval::new(
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::from_source(None),
    );
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.remove","id":account}),
        NOW,
    )
    .await;
    service
        .remove(&f.auth, &f.session, account.to_owned(), NOW)
        .await
        .unwrap();
    assert!(wake.has_changed().unwrap());
    wake.borrow_and_update();
    assert!(!owner_wake.has_changed().unwrap());
    assert!(matches!(
        f.auth.session(&member, NOW).await,
        Err(Error::Denied)
    ));
    assert!(f.auth.session(&f.session, NOW).await.is_ok());
    let credentials: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id=?")
        .bind(account)
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(credentials, 0);
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    f.auth
        .create_people_invite(&f.session, "asha", Role::Member, NOW)
        .await
        .unwrap();
}

/// Members can join their own machines. A device approval needs the owner or an Admin.
#[tokio::test]
async fn people_only_admins_can_approve_devices() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let person = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES(?,'asha',0,'x','asha','Asha')")
        .bind(&person).execute(&f.auth.pool).await.unwrap();
    assert!(
        !can_approve_devices(&f.auth.pool, &person, Some("device"))
            .await
            .unwrap()
    );
    assert!(
        can_approve_devices(&f.auth.pool, &person, Some("user"))
            .await
            .unwrap()
    );
    assert!(
        can_approve_devices(&f.auth.pool, &f.user, Some("device"))
            .await
            .unwrap()
    );
    sqlx::query("UPDATE users SET admin=1 WHERE id=?")
        .bind(&person)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(
        can_approve_devices(&f.auth.pool, &person, Some("device"))
            .await
            .unwrap()
    );
}

/// A scoped key can request an invite, but only the exact browser tap produces a receipt.
#[cfg(feature = "remote")]
#[tokio::test]
async fn people_cli_requires_a_request_bound_browser_tap() {
    use crate::auth::{
        people_command::{PeopleCommands, Request},
        people_removal::PeopleRemoval,
    };
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    let key = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'test-cli','[\"people:write\"]',?,?,?)")
        .bind(hash(&key)).bind(&f.user).bind(NOW).bind(NOW+DAY).bind(NOW+DAY)
        .execute(&f.auth.pool).await.unwrap();
    let (socket, _peer) = UnixStream::pair().unwrap();
    let service = PeopleRemoval::new(
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::from_source(None),
    );
    let commands = PeopleCommands::default();
    let request = commands
        .start(
            &f.auth,
            &key,
            Request::Invite {
                username: "asha".to_owned(),
                role: Role::Member,
            },
            NOW,
        )
        .await
        .unwrap();
    let secret = str_field(&request, "request_id");
    assert_eq!(
        commands.result(&f.auth, &key, secret, NOW).await.unwrap()["state"],
        "pending"
    );
    let shown = commands
        .review(&f.auth, &f.session, secret, NOW)
        .await
        .unwrap();
    assert_eq!(shown["action"]["username"], "asha");
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.command","request":shown["request"]}),
        NOW,
    )
    .await;
    commands
        .approve(&f.auth, &service, &f.session, secret, NOW)
        .await
        .unwrap();
    let receipt = commands.result(&f.auth, &key, secret, NOW).await.unwrap();
    assert_eq!(receipt["state"], "done");
    let safe = PeopleCommands::default()
        .result(&f.auth, &key, secret, NOW)
        .await
        .expect("a new process can recover the completed request");
    assert_eq!(safe["state"], "done");
    assert_eq!(safe["action"], "people.invite.request");
    assert!(safe["audit_id"].as_i64().is_some());
    assert!(
        safe.get("value").is_none(),
        "no invite secret in the audit receipt"
    );
    assert!(
        f.auth
            .people_invite_preview(invite_secret(&receipt["value"]), NOW)
            .await
            .is_ok()
    );
    assert_eq!(
        commands.result(&f.auth, &key, secret, NOW).await.unwrap(),
        safe,
        "reading the safe receipt again must not mint another invite"
    );

    let second = commands
        .start(
            &f.auth,
            &key,
            Request::Invite {
                username: "ravi".to_owned(),
                role: Role::Member,
            },
            NOW,
        )
        .await
        .unwrap();
    let request = str_field(&second, "request_id");
    let ceremony = commands
        .approval_start(&f.auth, &f.session, request, NOW)
        .await
        .unwrap();
    let proof = f.software.login(&ceremony, ORIGIN, true);
    commands
        .approval_finish(
            &f.auth,
            &service,
            None,
            &f.session,
            request,
            str_field(&ceremony, "ceremony"),
            proof,
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(
        commands.result(&f.auth, &key, request, NOW).await.unwrap()["state"],
        "done"
    );
}

/// Read the three People changes this matrix permits in its fixture.
#[cfg(feature = "remote")]
async fn approval_matrix_effects(auth: &Auth, member: &str) -> (bool, bool, bool) {
    sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM people_invites WHERE username='ravi'),
                admin, removed_at IS NOT NULL FROM users WHERE id=?",
    )
    .bind(member)
    .fetch_one(&auth.pool)
    .await
    .unwrap()
}

/// Every People request reaches the same exact browser ceremony from every bearer adapter.
#[cfg(feature = "remote")]
#[tokio::test]
async fn every_people_action_requires_one_bound_browser_tap_on_the_bearer_route() {
    use axum::http::{HeaderMap, StatusCode, header::AUTHORIZATION};
    use infraternal_plugin_api::{
        PEOPLE_APPROVAL_ACTIONS,
        authority::{SURFACE_HEADER, Surface},
    };

    let _guard = SERIAL.lock().await;
    for surface in [Surface::Api, Surface::Cli, Surface::Mcp] {
        let mut f = fixture().await;
        f.auth.set_test_http_time(NOW);
        bind_tap(
            &f.auth,
            &f.session,
            json!({"kind":"people.invite","username":"asha","role":"member"}),
            NOW,
        )
        .await;
        let invite = serde_json::to_value(
            f.auth
                .create_people_invite(&f.session, "asha", Role::Member, NOW)
                .await
                .unwrap(),
        )
        .unwrap();
        let registration = f
            .auth
            .people_invite_start(invite_secret(&invite), None, NOW)
            .await
            .unwrap();
        let member = str_field(&registration, "user_id");
        enroll_member(&f.auth, &registration).await.unwrap();

        let bearer = random();
        sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'matrix','[\"people:write\"]',?,?,?)")
            .bind(hash(&bearer)).bind(&f.user).bind(NOW).bind(NOW+DAY).bind(NOW+DAY)
            .execute(&f.auth.pool).await.unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {bearer}").parse().unwrap());
        headers.insert(SURFACE_HEADER, surface.label().parse().unwrap());
        let cookie = format!("__Host-infraternal={}", f.session);
        let (agent, _peer) = UnixStream::pair().unwrap();
        let app = super::super::http::runtime_router(
            f.auth.clone(),
            None,
            crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
            EmbeddedAgent::from_test_socket(agent),
            crate::remote_runtime::RemoteHosts::from_source(None),
            None,
        );
        let cases = [
            (
                json!({"kind":"invite","username":"ravi","role":"member"}),
                (true, false, false),
            ),
            (
                json!({"kind":"role","username":"asha","role":"admin"}),
                (true, true, false),
            ),
            (
                json!({"kind":"cancel","username":"ravi"}),
                (false, true, false),
            ),
            (
                json!({"kind":"remove","username":"asha"}),
                (false, false, true),
            ),
        ];
        for ((kind, action), (input, after)) in PEOPLE_APPROVAL_ACTIONS.into_iter().zip(cases) {
            assert_eq!(input["kind"], kind);
            let before = approval_matrix_effects(&f.auth, member).await;
            let (status, _, event) = http_post_json_with_headers(
                &app,
                "people-command-start",
                input,
                None,
                headers.clone(),
            )
            .await;
            assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{}", action.id);
            assert_eq!(event["type"], "challenge");
            assert_eq!(event["code"], "approval_needed");
            assert_eq!(event["action_id"], action.id);
            assert_eq!(
                event["challenge"],
                json!({"kind":"passkey","purpose":"approve_action"})
            );
            let token = str_field(&event, "request_id");
            let body = json!({"token":token});
            let (status, _, review) =
                http_post_json_with_cookie(&app, "action-approval-review", body.clone(), &cookie)
                    .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(review["reported_surface"], surface.label());
            assert_eq!(review["action"]["kind"], kind);
            let (status, _, pending) = http_post_json_with_headers(
                &app,
                "people-command-result",
                body.clone(),
                None,
                headers.clone(),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(pending["state"], "pending");
            assert_eq!(approval_matrix_effects(&f.auth, member).await, before);

            let (status, _, ceremony) =
                http_post_json_with_cookie(&app, "action-approve-start", body.clone(), &cookie)
                    .await;
            assert_eq!(status, StatusCode::OK);
            let proof = f.software.login(&ceremony, ORIGIN, true);
            let finish = json!({
                "token":token,"ceremony":str_field(&ceremony,"ceremony"),"proof":proof,
            });
            let (status, _, _) =
                http_post_json_with_cookie(&app, "action-approve-finish", finish.clone(), &cookie)
                    .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(approval_matrix_effects(&f.auth, member).await, after);
            let (status, _, _) =
                http_post_json_with_cookie(&app, "action-approve-finish", finish, &cookie).await;
            assert!(!status.is_success());
            for read in 0..3 {
                let (status, _, result) = http_post_json_with_headers(
                    &app,
                    "people-command-result",
                    body.clone(),
                    None,
                    headers.clone(),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(result["state"], "done");
                if read != 0 {
                    assert_eq!(result["action"], action.id);
                    assert!(result["audit_id"].is_i64());
                }
            }
            assert_eq!(approval_matrix_effects(&f.auth, member).await, after);
        }
    }
}

/// The browser and CLI write audit records for the same People operations.
#[cfg(feature = "remote")]
#[tokio::test]
async fn review_people_audit_records_only_safe_facts() {
    use crate::auth::{
        people_command::{PeopleCommands, Request},
        people_removal::PeopleRemoval,
    };
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let (socket, _peer) = UnixStream::pair().unwrap();
    let removal = PeopleRemoval::new(
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::from_source(None),
    );
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    let original = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "asha", Role::Member, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let id = str_field(&original, "id");
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite.rotate","id":id}),
        NOW,
    )
    .await;
    let invite = serde_json::to_value(
        f.auth
            .rotate_people_invite(&f.session, id.to_owned(), NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let start = f
        .auth
        .people_invite_start(invite_secret(&invite), None, NOW)
        .await
        .unwrap();
    enroll_member(&f.auth, &start).await.unwrap();

    let key = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'test-cli','[\"people:write\"]',?,?,?)")
        .bind(hash(&key)).bind(&f.user).bind(NOW).bind(NOW+DAY).bind(NOW+DAY)
        .execute(&f.auth.pool).await.unwrap();
    let commands = PeopleCommands::default();
    let request = commands
        .start(
            &f.auth,
            &key,
            Request::Role {
                username: "asha".to_owned(),
                role: Role::Admin,
            },
            NOW,
        )
        .await
        .unwrap();
    let request_secret = str_field(&request, "request_id");
    let review = commands
        .review(&f.auth, &f.session, request_secret, NOW)
        .await
        .unwrap();
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.command","request":review["request"]}),
        NOW,
    )
    .await;
    commands
        .approve(&f.auth, &removal, &f.session, request_secret, NOW)
        .await
        .unwrap();

    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.remove","id":id}),
        NOW,
    )
    .await;
    removal
        .remove(&f.auth, &f.session, id.to_owned(), NOW)
        .await
        .unwrap();
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"ravi","role":"member"}),
        NOW,
    )
    .await;
    let cancelled = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "ravi", Role::Member, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let cancelled_id = str_field(&cancelled, "id");
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite.cancel","id":cancelled_id}),
        NOW,
    )
    .await;
    f.auth
        .cancel_people_invite(&f.session, cancelled_id.to_owned(), NOW)
        .await
        .unwrap();

    let rows: Vec<(String,String,String,String)> = sqlx::query_as(
        "SELECT user_id,action,resource,detail_json FROM mesh_audit WHERE action LIKE 'people.%' ORDER BY id"
    ).fetch_all(&f.auth.pool).await.unwrap();
    let expected = [
        (
            f.user.as_str(),
            "people.invite.created",
            id,
            "browser",
            Some("member"),
        ),
        (
            f.user.as_str(),
            "people.invite.rotated",
            id,
            "browser",
            Some("member"),
        ),
        (id, "people.invite.accepted", id, "browser", Some("member")),
        (f.user.as_str(), "people.ca.granted", id, "cli", None),
        (
            f.user.as_str(),
            "people.role.changed",
            id,
            "cli",
            Some("admin"),
        ),
        (
            f.user.as_str(),
            "people.person.removed",
            id,
            "browser",
            None,
        ),
        (f.user.as_str(), "people.ca.revoked", id, "browser", None),
        (
            f.user.as_str(),
            "people.invite.created",
            cancelled_id,
            "browser",
            Some("member"),
        ),
        (
            f.user.as_str(),
            "people.invite.revoked",
            cancelled_id,
            "browser",
            Some("member"),
        ),
    ];
    assert_eq!(rows.len(), expected.len());
    for ((actor, action, target, detail), (who, did, to, source, role)) in rows.iter().zip(expected)
    {
        assert_eq!(
            (actor.as_str(), action.as_str(), target.as_str()),
            (who, did, to)
        );
        assert_eq!(
            serde_json::from_str::<Value>(detail).unwrap(),
            json!({"source":source,"outcome":"success","role":role})
        );
    }
    let facts = serde_json::to_string(&rows).unwrap();
    for secret in [
        invite_secret(&original),
        invite_secret(&invite),
        request_secret,
        &key,
    ] {
        assert!(!facts.contains(secret));
        assert!(!facts.contains(&hash(secret)));
    }
}

/// The auth API distinguishes invite and People refusals with stable codes.
#[tokio::test]
async fn review_people_http_errors_have_stable_codes() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let router = super::super::http::router(f.auth.clone());
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"owner","role":"member"}),
        crate::runtime::unix_seconds().unwrap(),
    )
    .await;
    let mut responses = Vec::new();
    for (action, body) in [
        ("people-invite", json!({"username":"root","role":"member"})),
        ("people-invite", json!({"username":"owner","role":"member"})),
        ("people-invite-preview", json!({"token":random()})),
    ] {
        let response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/auth/{action}"))
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .header("cookie", format!("__Host-infraternal={}", f.session))
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status().as_u16();
        let value: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        responses.push((status, value["code"].clone()));
    }
    assert_eq!(
        responses,
        vec![
            (400, json!("people_username_invalid")),
            (409, json!("people_username_taken")),
            (409, json!("invite_signed_in"))
        ]
    );
}

/// Build a removal service on the fixture's ledger and an isolated local socket.
#[cfg(feature = "remote")]
fn review_removal(
    f: &Fixture,
) -> (
    crate::auth::people_removal::PeopleRemoval,
    crate::enrollment::EnrollmentStore,
) {
    let (socket, _peer) = UnixStream::pair().unwrap();
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    let removal = crate::auth::people_removal::PeopleRemoval::new(
        store.clone(),
        EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::from_source(None),
    );
    (removal, store)
}

/// Seed a Member with one active host and the exact removal tap from the owner.
#[cfg(feature = "remote")]
async fn review_owned_host(f: &Fixture, mode: &str, uid: Option<i64>) -> (String, Uuid) {
    let person = Uuid::new_v4().to_string();
    let host = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,name,username,owner,recovery_hash) VALUES(?,'member','member',0,'test')")
        .bind(&person).execute(&f.auth.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,?,?,?,1)",
    )
    .bind(host.as_bytes().as_slice())
    .bind(&person)
    .bind(mode)
    .bind(uid)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.remove","id":person}),
        NOW,
    )
    .await;
    (person, host)
}

/// A commit refusal keeps the account and its machine available for reconnect.
#[cfg(feature = "remote")]
#[tokio::test]
async fn review_people_failed_commit_keeps_host_admissible() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let (removal, store) = review_removal(&f);
    let (person, host) = review_owned_host(&f, "rootless", Some(1000)).await;
    sqlx::raw_sql("CREATE TABLE test_parent(id INTEGER PRIMARY KEY);
        CREATE TABLE test_child(id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER test_refuse_commit AFTER UPDATE OF removed_at ON users
        BEGIN INSERT INTO test_child VALUES (1); END;")
        .execute(&f.auth.pool).await.unwrap();
    assert!(
        removal
            .remove(&f.auth, &f.session, person.clone(), NOW)
            .await
            .is_err()
    );
    assert!(
        !*store
            .1
            .register(host, 1000)
            .unwrap()
            .cut_receiver()
            .borrow()
    );
    let removed: bool = sqlx::query_scalar("SELECT removed_at IS NOT NULL FROM users WHERE id=?")
        .bind(person)
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert!(!removed);
}

/// A stale registration receives the same refusal even on an over-capacity database.
#[tokio::test]
async fn review_people_invalid_invite_precedes_seat_limit() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    let invite = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "asha", Role::Member, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let token = invite_secret(&invite);
    let stale = f.auth.people_invite_start(token, None, NOW).await.unwrap();
    let live = f.auth.people_invite_start(token, None, NOW).await.unwrap();
    for i in 0..6 {
        let name = format!("member{i}");
        sqlx::query(
            "INSERT INTO users(id,name,owner,username,recovery_hash) VALUES(?,?,0,?,'test')",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&name)
        .bind(&name)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    }
    assert!(matches!(
        enroll_member(&f.auth, &live).await,
        Err(Error::PeopleFull)
    ));
    assert!(f.auth.people_invite_preview(token, NOW).await.is_ok());
    sqlx::query("UPDATE people_invites SET expires=0")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(matches!(
        enroll_member(&f.auth, &stale).await,
        Err(Error::Denied)
    ));
}
/// A host cleanup receipt that already exists does not prevent account retirement.
#[cfg(feature = "remote")]
#[tokio::test]
async fn review_people_existing_confirmed_cleanup_keeps_removal_idempotent() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let (removal, _) = review_removal(&f);
    let (person, host) = review_owned_host(&f, "rootless", Some(1000)).await;
    sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id,confirmed) VALUES(?,?,1)")
        .bind(host.as_bytes().as_slice())
        .bind(&person)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    // The confirmed transition retires the machine. Recreate the legacy boundary
    // with a live row and a confirmed receipt in the same fixture.
    sqlx::query("UPDATE remote_hosts SET revoked_at=NULL WHERE id=?")
        .bind(host.as_bytes().as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        removal
            .remove(&f.auth, &f.session, person, NOW)
            .await
            .unwrap()["ok"],
        true
    );
    let receipts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM remote_login_cleanup WHERE host_id=? AND confirmed=1",
    )
    .bind(host.as_bytes().as_slice())
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    let retired: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM remote_hosts WHERE id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert!(retired);
    assert_eq!(receipts, 1);
}

/// A stale administrative row cannot read or modify People after retirement.
#[tokio::test]
async fn review_people_tombstoned_admin_authority_is_refused() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    sqlx::query("UPDATE users SET removed_at=unixepoch() WHERE id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let list = f.auth.people_list(&f.session, NOW).await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    let change = f
        .auth
        .create_people_invite(&f.session, "asha", Role::Member, NOW)
        .await;
    assert!(matches!(list, Err(Error::Denied)));
    assert!(matches!(change, Err(Error::Denied)));
}

/// A Member cannot spend People authority, and promotion still protects the Owner and self.
#[cfg(feature = "remote")]
#[tokio::test]
async fn review_people_member_and_protected_account_refusals() {
    use crate::auth::people_command::{PeopleCommands, Request};
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let (removal, _) = review_removal(&f);
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    let invite = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "asha", Role::Member, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let join = f
        .auth
        .people_invite_start(invite_secret(&invite), None, NOW)
        .await
        .unwrap();
    let member = enroll_member(&f.auth, &join).await.unwrap();
    let id = str_field(&join, "user_id");
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"ravi","role":"member"}),
        NOW,
    )
    .await;
    let other = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "ravi", Role::Member, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let other = str_field(&other, "id");

    bind_tap(
        &f.auth,
        &member,
        json!({"kind":"people.invite","username":"nina","role":"member"}),
        NOW,
    )
    .await;
    assert!(matches!(
        f.auth
            .create_people_invite(&member, "nina", Role::Member, NOW)
            .await,
        Err(Error::Denied)
    ));
    bind_tap(
        &f.auth,
        &member,
        json!({"kind":"people.role","id":id,"role":"admin"}),
        NOW,
    )
    .await;
    assert!(matches!(
        f.auth
            .set_person_role(&member, id.to_owned(), Role::Admin, NOW)
            .await,
        Err(Error::Denied)
    ));
    bind_tap(
        &f.auth,
        &member,
        json!({"kind":"people.invite.cancel","id":other}),
        NOW,
    )
    .await;
    assert!(matches!(
        f.auth
            .cancel_people_invite(&member, other.to_owned(), NOW)
            .await,
        Err(Error::Denied)
    ));
    bind_tap(
        &f.auth,
        &member,
        json!({"kind":"people.remove","id":f.user}),
        NOW,
    )
    .await;
    assert!(matches!(
        removal.remove(&f.auth, &member, f.user.clone(), NOW).await,
        Err(Error::Denied)
    ));

    let key = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'test-cli','[\"people:write\"]',?,?,?)")
        .bind(hash(&key)).bind(id).bind(NOW).bind(NOW+DAY).bind(NOW+DAY).execute(&f.auth.pool).await.unwrap();
    assert!(matches!(
        PeopleCommands::default()
            .start(
                &f.auth,
                &key,
                Request::Invite {
                    username: "nina".to_owned(),
                    role: Role::Member
                },
                NOW
            )
            .await,
        Err(Error::Denied)
    ));

    sqlx::query("UPDATE users SET admin=1 WHERE id=?")
        .bind(id)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    for protected in [&f.user[..], id] {
        bind_tap(
            &f.auth,
            &member,
            json!({"kind":"people.remove","id":protected}),
            NOW,
        )
        .await;
        assert!(matches!(
            removal
                .remove(&f.auth, &member, protected.to_owned(), NOW)
                .await,
            Err(Error::Denied)
        ));
    }
}

/// Concurrent creation and registration keep the last reserved place exclusive.
#[tokio::test]
async fn review_people_last_seat_is_exclusive() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    for username in ["asha", "ravi", "nina", "lea"] {
        bind_tap(
            &f.auth,
            &f.session,
            json!({"kind":"people.invite","username":username,"role":"member"}),
            NOW,
        )
        .await;
        f.auth
            .create_people_invite(&f.session, username, Role::Member, NOW)
            .await
            .unwrap();
    }
    let second = random();
    let mut tx = f.auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &second, &f.user, "Second browser", NOW, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"sam","role":"member"}),
        NOW,
    )
    .await;
    bind_tap(
        &f.auth,
        &second,
        json!({"kind":"people.invite","username":"pat","role":"member"}),
        NOW,
    )
    .await;
    let (first, second) = tokio::join!(
        f.auth
            .create_people_invite(&f.session, "sam", Role::Member, NOW),
        f.auth
            .create_people_invite(&second, "pat", Role::Member, NOW),
    );
    let invite = match (first, second) {
        (Ok(invite), Err(Error::PeopleFull)) | (Err(Error::PeopleFull), Ok(invite)) => {
            serde_json::to_value(invite).unwrap()
        }
        _ => panic!("only one new invite can claim the last place"),
    };
    let token = invite_secret(&invite);
    let first = f.auth.people_invite_start(token, None, NOW).await.unwrap();
    let second = f.auth.people_invite_start(token, None, NOW).await.unwrap();
    let (first, second) = tokio::join!(
        enroll_member(&f.auth, &first),
        enroll_member(&f.auth, &second)
    );
    assert!(matches!(
        (first, second),
        (Ok(_), Err(Error::Denied)) | (Err(Error::Denied), Ok(_))
    ));
    let roster = f.auth.people_list(&f.session, NOW).await.unwrap();
    assert_eq!(roster["people"].as_array().unwrap().len(), 2);
    assert_eq!(roster["invites"].as_array().unwrap().len(), 4);
}

/// Removal retires a phone directly and leaves a durable login cleanup for the person's machine.
#[cfg(feature = "remote")]
#[tokio::test]
async fn review_people_retire_owned_phone_and_machine() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let (removal, store) = review_removal(&f);
    let (person, machine) = review_owned_host(&f, "rootless", Some(1000)).await;
    let phone = Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,created_at) VALUES(?,?,'device',1)")
        .bind(phone.as_bytes().as_slice())
        .bind(&person)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let phone_signal = store
        .1
        .register(phone, crate::remote_device_link::DEVICE_EPOCH_UID)
        .unwrap();
    let machine_signal = store.1.register(machine, 1000).unwrap();
    assert_eq!(
        removal
            .remove(&f.auth, &f.session, person, NOW)
            .await
            .unwrap()["machines"],
        2
    );
    assert!(*phone_signal.cut_receiver().borrow());
    assert!(*machine_signal.cut_receiver().borrow());
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM remote_hosts WHERE id=?")
            .bind(phone.as_bytes().as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert!(revoked);
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM remote_login_cleanup WHERE host_id=? AND confirmed=0)",
    )
    .bind(machine.as_bytes().as_slice())
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    assert!(pending);
}

/// J1474 probe: enroll an Admin through an owner invite and return (session, account id).
async fn j1474_admin(f: &Fixture, name: &str) -> (String, String) {
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":name,"role":"admin"}),
        NOW,
    )
    .await;
    let invite = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, name, Role::Admin, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let start = f
        .auth
        .people_invite_start(invite_secret(&invite), None, NOW)
        .await
        .unwrap();
    let session = enroll_member(&f.auth, &start).await.unwrap();
    (session, str_field(&start, "user_id").to_owned())
}

/// J1474 probe: a link a demoted Admin made must not create an Admin.
#[tokio::test]
async fn j1474_demoted_admin_keeps_no_admin_link() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let (admin, id) = j1474_admin(&f, "asha").await;
    bind_tap(
        &f.auth,
        &admin,
        json!({"kind":"people.invite","username":"mallory","role":"admin"}),
        NOW,
    )
    .await;
    let link = serde_json::to_value(
        f.auth
            .create_people_invite(&admin, "mallory", Role::Admin, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let pending = f
        .auth
        .people_invite_start(invite_secret(&link), None, NOW)
        .await
        .unwrap();
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.role","id":id,"role":"member"}),
        NOW,
    )
    .await;
    f.auth
        .set_person_role(&f.session, id.clone(), Role::Member, NOW)
        .await
        .unwrap();
    assert!(matches!(
        f.auth
            .people_invite_start(invite_secret(&link), None, NOW)
            .await,
        Err(Error::Denied)
    ));
    let joined = enroll_member(&f.auth, &pending).await.is_ok();
    let admin_row: Option<bool> =
        sqlx::query_scalar("SELECT admin FROM users WHERE username='mallory'")
            .fetch_optional(&f.auth.pool)
            .await
            .unwrap();
    println!("J1474 demoted-admin link: joined={joined} new_account_admin={admin_row:?}");
    assert!(
        !joined,
        "a demoted Admin's link still created an account (admin={admin_row:?})"
    );
}

/// J1474 probe: a removed Admin who rotated the Owner's invite must not keep a working link.
#[cfg(feature = "remote")]
#[tokio::test]
async fn j1474_removed_admin_keeps_no_rotated_link() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let (removal, _) = review_removal(&f);
    let (admin, id) = j1474_admin(&f, "asha").await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"ravi","role":"admin"}),
        NOW,
    )
    .await;
    let first = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "ravi", Role::Admin, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let invite_id = str_field(&first, "id").to_owned();
    bind_tap(
        &f.auth,
        &admin,
        json!({"kind":"people.invite.rotate","id":invite_id}),
        NOW,
    )
    .await;
    let held = serde_json::to_value(
        f.auth
            .rotate_people_invite(&admin, invite_id.clone(), NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.remove","id":id}),
        NOW,
    )
    .await;
    removal.remove(&f.auth, &f.session, id, NOW).await.unwrap();
    let audit: String = sqlx::query_scalar("SELECT detail_json FROM mesh_audit WHERE action='people.invite.revoked' AND resource=? AND user_id=?")
        .bind(&invite_id).bind(&f.user).fetch_one(&f.auth.pool).await.unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&audit).unwrap(),
        json!({"outcome":"success","role":"admin","source":"browser"})
    );
    let joined = match f
        .auth
        .people_invite_start(invite_secret(&held), None, NOW)
        .await
    {
        Ok(start) => enroll_member(&f.auth, &start).await.is_ok(),
        Err(_) => false,
    };
    let admin_row: Option<bool> =
        sqlx::query_scalar("SELECT admin FROM users WHERE username='ravi'")
            .fetch_optional(&f.auth.pool)
            .await
            .unwrap();
    println!("J1474 removed-admin rotated link: joined={joined} new_account_admin={admin_row:?}");
    assert!(
        !joined,
        "a removed Admin's rotated link still created an account (admin={admin_row:?})"
    );
}

/// J1474 probe: what the web client receives at the first request of a People tap.
#[tokio::test]
async fn j1474_reserved_name_at_tap_start_has_a_typed_code() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let router = super::super::http::router(f.auth.clone());
    let mut seen = Vec::new();
    for username in ["asha", "root"] {
        let body = json!({"user_id":f.user,"action":{"kind":"people.invite","username":username,"role":"member"}});
        let response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/auth/login-start")
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .header("cookie", format!("__Host-infraternal={}", f.session))
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status().as_u16();
        let value: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        println!(
            "J1474 login-start {username}: status={status} code={} error={}",
            value["code"], value["error"]
        );
        seen.push((status, value["code"].clone()));
    }
    assert_eq!(seen[0].0, 200, "control: an ordinary name starts the tap");
    assert_eq!(
        seen[1].1,
        json!("people_username_invalid"),
        "the web gets no typed code for a reserved name"
    );
}

/// The approval page receives a taken-name code when the name becomes occupied.
#[cfg(feature = "remote")]
#[tokio::test]
async fn people_cli_browser_approval_reports_taken_name() {
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    f.auth.set_test_http_time(NOW);
    let (socket, _peer) = UnixStream::pair().unwrap();
    let router = super::super::http::runtime_router(
        f.auth.clone(),
        None,
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::from_source(None),
        None,
    );
    let key = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'test-cli','[\"people:write\"]',?,?,?)")
        .bind(hash(&key)).bind(&f.user).bind(NOW).bind(NOW+DAY).bind(NOW+DAY)
        .execute(&f.auth.pool).await.unwrap();
    let send = |path: &str, body: Value| {
        let request = Request::post(path).header("content-type", "application/json");
        let request = if path == "/auth/people-command-start" {
            request.header("authorization", format!("Bearer {key}"))
        } else {
            request
                .header("origin", ORIGIN)
                .header("cookie", format!("__Host-infraternal={}", f.session))
        };
        router
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
    };
    let missing = send(
        "/auth/people-command-start",
        json!({"kind":"remove","username":"absent"}),
    )
    .await
    .unwrap();
    assert_eq!(missing.status(), 400);
    let missing: Value =
        serde_json::from_slice(&missing.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(missing["code"], "people_person_not_found");

    let started = send(
        "/auth/people-command-start",
        json!({"kind":"invite","username":"asha"}),
    )
    .await
    .unwrap();
    assert_eq!(started.status(), 428);
    let started: Value =
        serde_json::from_slice(&started.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let token = str_field(&started, "request_id");

    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    f.auth
        .create_people_invite(&f.session, "asha", Role::Member, NOW)
        .await
        .unwrap();
    let review = send("/auth/people-command-review", json!({"token":token}))
        .await
        .unwrap();
    assert_eq!(review.status(), 200);
    let review: Value =
        serde_json::from_slice(&review.into_body().collect().await.unwrap().to_bytes()).unwrap();
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.command","request":review["request"]}),
        NOW,
    )
    .await;
    let refused = send("/auth/people-command-approve", json!({"token":token}))
        .await
        .unwrap();
    assert_eq!(refused.status(), 409);
    let refused: Value =
        serde_json::from_slice(&refused.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(refused["code"], "people_username_taken");
}

/// A valid scoped key with a wrong name reaches a typed input error.
#[cfg(feature = "remote")]
#[tokio::test]
async fn people_cli_wrong_name_is_not_a_key_failure() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let key = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'test-cli','[\"people:write\"]',?,?,?)")
        .bind(hash(&key)).bind(&f.user).bind(NOW).bind(NOW + DAY).bind(NOW + DAY)
        .execute(&f.auth.pool).await.unwrap();
    let commands = crate::auth::people_command::PeopleCommands::default();
    for (request, expected) in [
        (
            json!({"kind":"remove","username":"nobody-here"}),
            Error::PeoplePersonNotFound,
        ),
        (
            json!({"kind":"cancel","username":"nobody-here"}),
            Error::PeopleInviteNotFound,
        ),
        (
            json!({"kind":"remove","username":"owner"}),
            Error::PeopleOwnerProtected,
        ),
        (
            json!({"kind":"invite","username":"root"}),
            Error::PeopleUsernameInvalid,
        ),
    ] {
        let actual = commands
            .start(&f.auth, &key, serde_json::from_value(request).unwrap(), NOW)
            .await
            .unwrap_err();
        assert_eq!(
            std::mem::discriminant(&actual),
            std::mem::discriminant(&expected),
            "{actual}"
        );
    }
}

/// J1479: make an invite as `session`, returning the public answer.
async fn j1479_invite(f: &Fixture, session: &str, name: &str, role: &str) -> Value {
    bind_tap(
        &f.auth,
        session,
        json!({"kind":"people.invite","username":name,"role":role}),
        NOW,
    )
    .await;
    let role = if role == "admin" {
        Role::Admin
    } else {
        Role::Member
    };
    serde_json::to_value(
        f.auth
            .create_people_invite(session, name, role, NOW)
            .await
            .unwrap(),
    )
    .unwrap()
}

/// J1479: the owner changes one role.
async fn j1479_role(f: &Fixture, id: &str, role: &str) {
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.role","id":id,"role":role}),
        NOW,
    )
    .await;
    let role = if role == "admin" {
        Role::Admin
    } else {
        Role::Member
    };
    f.auth
        .set_person_role(&f.session, id.to_owned(), role, NOW)
        .await
        .unwrap();
}

/// J1479: demote then promote again must not revive the old link or ceremony.
#[tokio::test]
async fn people_j1479_demote_then_promote_keeps_link_dead() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let (admin, id) = j1474_admin(&f, "asha").await;
    let link = j1479_invite(&f, &admin, "mallory", "admin").await;
    let pending = f
        .auth
        .people_invite_start(invite_secret(&link), None, NOW)
        .await
        .unwrap();
    j1479_role(&f, &id, "member").await;
    j1479_role(&f, &id, "admin").await;
    let preview = f
        .auth
        .people_invite_start(invite_secret(&link), None, NOW)
        .await
        .is_ok();
    let joined = enroll_member(&f.auth, &pending).await.is_ok();
    println!("J1479 demote+promote: preview={preview} joined={joined}");
    assert!(!preview && !joined);
}

/// A scoped root request needs its owner and only admits its exact target once.
#[cfg(all(feature = "remote", feature = "ssh"))]
#[tokio::test]
async fn scoped_root_approval_is_bound_to_the_target_and_single_use() {
    use super::super::{RootDecision, people_removal::PeopleRemoval};
    use infraternal_plugin_ssh::model::{InstallMode, Target, TargetAddress};

    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    let key_hash = hash(&random());
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'fixture','[\"hosts:write\"]',?,?,?)")
        .bind(&key_hash).bind(&f.user).bind(NOW).bind(NOW+DAY).bind(NOW+DAY)
        .execute(&f.auth.pool).await.unwrap();
    let identity = crate::api_actions::AuthorizedKey {
        key_id: key_hash,
        person_id: f.user.clone(),
        device: "fixture".to_owned(),
    };
    let (socket, _peer) = UnixStream::pair().unwrap();
    let removal = PeopleRemoval::new(
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::from_source(None),
    );
    let mut target = Target {
        id: "fixture".to_owned(),
        address: TargetAddress::Manual("operator@fixture.invalid".to_owned()),
        credential: None,
        mode: InstallMode::Root,
        root_consent: true,
    };
    let issued = f
        .auth
        .request_scoped_root_install(
            &identity,
            &target,
            None,
            infraternal_plugin_api::authority::Surface::Api,
            NOW,
        )
        .await
        .unwrap();
    let RootDecision::Needed(asked) = f
        .auth
        .admit_scoped_root_install(
            &identity,
            &target,
            None,
            infraternal_plugin_api::authority::Surface::Api,
            NOW,
        )
        .await
        .unwrap()
    else {
        panic!("root work reached admission before owner approval");
    };
    assert_eq!(issued.request_id, asked.request_id);
    assert_eq!(issued.approval_url, asked.approval_url);
    let code = &asked.request_id;
    let ceremony = f
        .auth
        .action_approvals
        .approval_start(&f.auth, &f.session, code, NOW)
        .await
        .unwrap();
    let proof = f.software.login(&ceremony, ORIGIN, true);
    f.auth
        .action_approvals
        .approval_finish(
            &f.auth,
            &removal,
            None,
            &f.session,
            code,
            str_field(&ceremony, "ceremony"),
            proof,
            NOW,
        )
        .await
        .unwrap();

    let original = target.clone();
    target.address = TargetAddress::Manual("operator@replacement.invalid".to_owned());
    let RootDecision::Needed(replacement) = f
        .auth
        .admit_scoped_root_install(
            &identity,
            &target,
            None,
            infraternal_plugin_api::authority::Surface::Api,
            NOW,
        )
        .await
        .unwrap()
    else {
        panic!("changed destination inherited approval");
    };
    assert_ne!(replacement.request_id, asked.request_id);
    assert!(matches!(
        f.auth
            .admit_scoped_root_install(
                &identity,
                &original,
                None,
                infraternal_plugin_api::authority::Surface::Api,
                NOW
            )
            .await,
        Ok(RootDecision::Run(_))
    ));
    assert!(matches!(
        f.auth
            .admit_scoped_root_install(
                &identity,
                &original,
                None,
                infraternal_plugin_api::authority::Surface::Api,
                NOW
            )
            .await,
        Err(Error::Conflict)
    ));
}

/// A waiter gets a terminal refusal immediately. Restart and demotion cannot leak a receipt.
#[cfg(feature = "remote")]
#[tokio::test]
async fn people_refusal_wakes_waiter_and_receipt_rechecks_admin_role() {
    use crate::auth::people_command::{PeopleCommands, Request};

    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let key = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at)
                 VALUES(?,?,'fixture','[\"people:write\"]',?,?,?)")
        .bind(hash(&key)).bind(&f.user).bind(NOW).bind(NOW+DAY).bind(NOW+DAY)
        .execute(&f.auth.pool).await.unwrap();
    let store = &f.auth.action_approvals;
    let started = store
        .start(
            &f.auth,
            &key,
            Request::Invite {
                username: "ravi".to_owned(),
                role: Role::Member,
            },
            NOW,
        )
        .await
        .unwrap();
    let request = str_field(&started, "request_id");
    let reply = async {
        store
            .wait_for_result(&f.auth, &key, request, false, NOW)
            .await
            .unwrap()
    };
    let refuse = store.refuse(&f.auth, &f.session, request, NOW);
    let (reply, refused) = tokio::join!(reply, refuse);
    refused.unwrap();
    assert_eq!(reply["state"], "refused");
    assert_eq!(
        reply,
        PeopleCommands::default()
            .result(&f.auth, &key, request, NOW)
            .await
            .unwrap()
    );

    let started = store
        .start(
            &f.auth,
            &key,
            Request::Invite {
                username: "asha".to_owned(),
                role: Role::Member,
            },
            NOW,
        )
        .await
        .unwrap();
    let request = str_field(&started, "request_id");
    let expired_at = started["expires"].as_i64().unwrap();
    let first = store
        .result(&f.auth, &key, request, expired_at)
        .await
        .unwrap();
    assert_eq!(first["state"], "expired");
    assert_eq!(
        first,
        PeopleCommands::default()
            .result(&f.auth, &key, request, expired_at)
            .await
            .unwrap()
    );
    sqlx::query("UPDATE users SET owner=0,admin=0 WHERE id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(matches!(
        PeopleCommands::default()
            .result(&f.auth, &key, request, expired_at)
            .await,
        Err(Error::Denied)
    ));
}
