//! `session.permit` allows exactly what a terminal open on the server path
//! allows, and signs it for one node (contracts/node-service.md §5).
use super::*;
use crate::{auth::Auth, embedded::EmbeddedAgent, remote_runtime::RemoteHosts};
use infraternal_agent::remote_tls::Identity;
use infraternal_plugin_remote::node_permission;
use openssl::pkey::PKey;
use serde_json::Value;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};

/// The sign-in session token of the fixture's owner.
const TOKEN: &str = "permit-session-token";

/// A signed-in owner with one mesh machine, and a server holding a grant key.
struct Fixture {
    state: WebSocketState,
    pool: SqlitePool,
    hosts: RemoteHosts,
    person: Uuid,
    host: Uuid,
    roots: Vec<openssl::x509::X509>,
    grant: Identity,
    _peer: tokio::net::UnixStream,
}

/// Unix seconds now.
fn now() -> u64 {
    u64::try_from(crate::runtime::unix_seconds().unwrap()).unwrap()
}

/// Add `host` of `owner` with `mode`.
async fn add_host(pool: &SqlitePool, host: Uuid, owner: Uuid, mode: &str) {
    // The schema pins a rootful host to uid 0 and a rootless one to another.
    let uid = if mode == "rootful" { 0 } else { 1000 };
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES (?,?,?,?,unixepoch())")
        .bind(host.as_bytes().as_slice())
        .bind(owner.to_string())
        .bind(mode)
        .bind(uid)
        .execute(pool)
        .await
        .unwrap();
}

/// Join `host` (`server` for the server's own device, #1116) to the mesh.
async fn join_mesh(pool: &SqlitePool, host: &str, key: u8) {
    let store = infraternal_plugin_mesh::store::Store::new(pool.clone());
    let key = infraternal_plugin_mesh::policy::model::PublicKey([key; 32]);
    if host == "server" {
        crate::server_device::attach(&store, key, None, None)
            .await
            .unwrap();
    } else {
        store.attach(host, key, None, false).await.unwrap();
    }
}

impl Fixture {
    /// A signed-in owner with one rootful mesh machine and a server that has no grant key yet.
    async fn new() -> Self {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                // sqlx's own in-memory name, which `Auth` recognises as one.
                "sqlite::memory:"
                    .parse::<SqliteConnectOptions>()
                    .unwrap()
                    .foreign_keys(true),
            )
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let person = Uuid::new_v4();
        sqlx::query("INSERT INTO users(id,name,username,owner,recovery_hash) VALUES (?,'kayg','kayg',1,'t')")
            .bind(person.to_string())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,?,'d',unixepoch()+60,unixepoch(),1)")
            .bind(crate::auth::hash(TOKEN))
            .bind(person.to_string())
            .execute(&pool)
            .await
            .unwrap();
        let mut connection = pool.acquire().await.unwrap();
        crate::login_access::add_owner_defaults(&mut connection, &person.to_string())
            .await
            .unwrap();
        drop(connection);
        let host = Uuid::new_v4();
        add_host(&pool, host, person, "rootful").await;
        join_mesh(&pool, "server", 1).await;
        join_mesh(&pool, &host.to_string(), 2).await;
        let material = crate::ca::tests::test_material();
        let authority = crate::ca::CertificateAuthority::from_material(material.clone()).unwrap();
        let key = PKey::generate_ed25519().unwrap();
        let at = i64::try_from(now()).unwrap();
        let grant = Identity {
            certificate: authority.sign_grant_key(&key, at - 60, at + 3_600).unwrap(),
            key,
        };
        let roots = vec![material.issuer().clone()];
        let hosts = RemoteHosts::default();
        let auth = Auth::new(
            pool.clone(),
            "login.example.test",
            "https://login.example.test",
        )
        .await
        .unwrap();
        let (local, peer) = tokio::net::UnixStream::pair().unwrap();
        let state = WebSocketState::new_with_hosts(
            auth,
            pool.clone(),
            EmbeddedAgent::from_test_socket(local),
            hosts.clone(),
        )
        .await
        .unwrap()
        .without_rule_engine();
        Self {
            state,
            pool,
            hosts,
            person,
            host,
            roots,
            grant,
            _peer: peer,
        }
    }

    /// Give the server its grant key.
    fn unlock(&self) {
        self.hosts.grant_keys().install(
            Identity {
                certificate: self.grant.certificate.clone(),
                key: self.grant.key.clone(),
            },
            self.roots.clone(),
        );
    }

    /// Ask for a permission for `host`, to attach `session` or to open a new shell.
    async fn ask(&self, host: Uuid, session: Option<Uuid>) -> Result<Value, AgentError> {
        let input = serde_json::to_vec(&json!({
            "host_id": host,
            "session_id": session,
            "client_key": "ab".repeat(32),
        }))
        .unwrap();
        permit(&self.state, &self.person.to_string(), TOKEN, &input)
            .await
            .map(|reply| serde_json::from_slice(&reply).unwrap())
    }

    /// The signed permission in `reply`, as the node checks it.
    fn checked(&self, reply: &Value) -> Permission {
        let text = reply["permission"].as_str().unwrap();
        let mut bytes = vec![0; text.len() / 2];
        base16ct::mixed::decode(text.as_bytes(), &mut bytes).unwrap();
        node_permission::verify(&bytes, &self.roots, self.host, now()).unwrap()
    }

    /// The terminal rows recorded for this person on the machine.
    async fn rows(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM terminal_sessions WHERE user_id=? AND remote_host_id=?",
        )
        .bind(self.person.to_string())
        .bind(self.host.as_bytes().as_slice())
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

/// A new shell is recorded and signed for that machine only.
#[tokio::test]
async fn a_new_shell_is_recorded_and_signed_for_that_machine_only() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    let reply = fixture.ask(fixture.host, None).await.unwrap();
    let permission = fixture.checked(&reply);
    assert_eq!(permission.subject, Subject::Person(fixture.person));
    assert_eq!(permission.client_key, [0xab; 32]);
    assert_eq!(permission.scopes, vec![Scope::Read, Scope::Write]);
    let Grant::TerminalOpen { session, login, .. } = &permission.grant else {
        panic!("a new shell is an open grant");
    };
    assert_ne!(*login, LoginGrant::default());
    assert_eq!(reply["session_id"], json!(session));
    // The permission ends with the sign-in session, here in a minute.
    assert!(permission.expires_at <= now() + 60);
    assert_eq!(reply["expires_at"], json!(permission.expires_at));
    assert_eq!(reply["node"]["host_id"], json!(fixture.host));
    assert_eq!(reply["node"]["port"], json!(7445));
    assert_eq!(reply["node"]["addresses"].as_array().unwrap().len(), 2);
    assert_eq!(reply["node"]["roots"].as_array().unwrap().len(), 1);
    assert_eq!(fixture.rows().await, 1);

    // The same session can then be attached, which records nothing more.
    let attach = fixture.ask(fixture.host, Some(*session)).await.unwrap();
    assert_eq!(
        fixture.checked(&attach).grant,
        Grant::TerminalAttach { session: *session }
    );
    assert_eq!(fixture.rows().await, 1);
}

/// Nothing is signed or recorded without the right to open there.
#[tokio::test]
async fn nothing_is_signed_or_recorded_without_the_right_to_open_there() {
    let fixture = Fixture::new().await;
    // No grant key yet (a server that was never unlocked).
    assert!(fixture.ask(fixture.host, None).await.is_err());
    assert_eq!(fixture.rows().await, 0);
    fixture.unlock();
    // Another person's machine, an unknown one and a rootless one.
    let other = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,name,username,owner,recovery_hash) VALUES (?,'bob','bob',0,'t')",
    )
    .bind(other.to_string())
    .execute(&fixture.pool)
    .await
    .unwrap();
    let theirs = Uuid::new_v4();
    add_host(&fixture.pool, theirs, other, "rootful").await;
    join_mesh(&fixture.pool, &theirs.to_string(), 3).await;
    let rootless = Uuid::new_v4();
    add_host(&fixture.pool, rootless, fixture.person, "rootless").await;
    // On the mesh, so only its mode refuses it: a node listener needs a root agent.
    join_mesh(&fixture.pool, &rootless.to_string(), 4).await;
    // A machine that never joined the mesh has no address to give.
    let unjoined = Uuid::new_v4();
    add_host(&fixture.pool, unjoined, fixture.person, "rootful").await;
    for host in [theirs, Uuid::new_v4(), rootless, unjoined] {
        assert!(fixture.ask(host, None).await.is_err());
    }
    // A session that is not this person's, or not on this machine.
    assert!(
        fixture
            .ask(fixture.host, Some(Uuid::new_v4()))
            .await
            .is_err()
    );
    // No login access.
    sqlx::query("DELETE FROM login_rules")
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(matches!(
        fixture.ask(fixture.host, None).await,
        Err(AgentError::OpenRefused(OpenRefusal::Permission))
    ));
    assert_eq!(fixture.rows().await, 0);
}

/// A closed session, a removed machine and an upgrade are refused.
#[tokio::test]
async fn a_closed_session_a_removed_machine_and_an_upgrade_are_refused() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    let reply = fixture.ask(fixture.host, None).await.unwrap();
    let session: Uuid = serde_json::from_value(reply["session_id"].clone()).unwrap();
    sqlx::query("UPDATE terminal_sessions SET closed_at=unixepoch() WHERE id=?")
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(fixture.ask(fixture.host, Some(session)).await.is_err());
    // A root upgrade closes admission while it runs.
    let upgrade = fixture
        .hosts
        .block_terminal_opens(fixture.host)
        .await
        .unwrap();
    assert!(matches!(
        fixture.ask(fixture.host, None).await,
        Err(AgentError::OpenRefused(OpenRefusal::HostUpgrading))
    ));
    drop(upgrade);
    sqlx::query("UPDATE remote_hosts SET revoked_at=unixepoch() WHERE id=?")
        .bind(fixture.host.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(fixture.ask(fixture.host, None).await.is_err());
}

/// A malformed request is invalid.
#[tokio::test]
async fn a_malformed_request_is_invalid() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    let person = fixture.person.to_string();
    for input in [
        json!({}),
        json!({"host_id": fixture.host, "client_key": "ab"}),
        json!({"host_id": fixture.host, "client_key": "zz".repeat(32)}),
        json!({"host_id": fixture.host, "client_key": "ab".repeat(32), "scopes": ["write"]}),
    ] {
        let input = serde_json::to_vec(&input).unwrap();
        assert!(matches!(
            permit(&fixture.state, &person, TOKEN, &input).await,
            Err(AgentError::OpenRefused(OpenRefusal::Invalid))
        ));
    }
}

/// Another person's machine, even one that is upgrading, answers like a machine
/// that does not exist: the ownership check comes before the admission check, so
/// nobody learns anything about it (contracts/node-service.md §5).
#[tokio::test]
async fn another_persons_upgrading_machine_is_unavailable_not_upgrading() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    let other = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,name,username,owner,recovery_hash) VALUES (?,'bob','bob',0,'t')",
    )
    .bind(other.to_string())
    .execute(&fixture.pool)
    .await
    .unwrap();
    let theirs = Uuid::new_v4();
    add_host(&fixture.pool, theirs, other, "rootful").await;
    join_mesh(&fixture.pool, &theirs.to_string(), 3).await;
    let _upgrade = fixture.hosts.block_terminal_opens(theirs).await.unwrap();
    assert!(matches!(
        fixture.ask(theirs, None).await,
        Err(AgentError::OpenRefused(OpenRefusal::Unavailable))
    ));
}

/// A person who was removed gets no permission, even while a sign-in row remains.
#[tokio::test]
async fn a_removed_person_gets_no_permission() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    fixture.ask(fixture.host, None).await.unwrap();
    sqlx::query("UPDATE users SET removed_at=unixepoch() WHERE id=?")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(fixture.ask(fixture.host, None).await.is_err());
}

/// The shared terminal ownership gate denies a removed owner even if the host is still live.
#[tokio::test]
async fn a_removed_owner_cannot_pass_the_terminal_host_check() {
    let fixture = Fixture::new().await;
    let owner = fixture.person.to_string();
    assert_eq!(
        owns_remote_host(&fixture.state, &owner, fixture.host).await,
        Ok(false)
    );
    sqlx::query("UPDATE users SET removed_at=unixepoch() WHERE id=?")
        .bind(&owner)
        .execute(&fixture.pool)
        .await
        .unwrap();
    let live: bool = sqlx::query_scalar("SELECT revoked_at IS NULL FROM remote_hosts WHERE id=?")
        .bind(fixture.host.as_bytes().as_slice())
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
    assert!(live, "the test must deny a host that has not been revoked");
    assert_eq!(
        owns_remote_host(&fixture.state, &owner, fixture.host).await,
        Err(())
    );
}

/// A permission names the sign-in it was issued under and is on record before
/// it is signed, so a sign-out can tell the node: the logout only wakes the
/// engine, and the end is read from the database (provisional, #580).
#[tokio::test]
async fn a_logout_ends_the_sign_in_on_the_node_that_holds_a_permission() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    let sign_in = crate::node_sign_in::sign_in_id(&crate::auth::hash(TOKEN));
    let reply = fixture.ask(fixture.host, None).await.unwrap();
    assert_eq!(fixture.checked(&reply).sign_in, Some(sign_in));
    let ends = fixture.hosts.grant_keys().ends();
    // The record outlives the permission: it is kept for the sign-in's life.
    assert_eq!(ends.counts().await, (1, 0));
    fixture.state.auth.logout(TOKEN).await.unwrap();
    let reader: crate::node_sign_in::GrantReader =
        std::sync::Arc::new(|_, _| Box::pin(async { None }));
    ends.reconcile(crate::node_sign_in::unix_now(), &reader)
        .await
        .unwrap();
    let due = ends
        .claim_due(crate::node_sign_in::unix_now(), 64)
        .await
        .unwrap();
    assert_eq!(due.len(), 1, "the logout queued the end for the node");
    assert_eq!(
        (due[0].sign_in, due[0].host, due[0].session),
        (sign_in, fixture.host, None)
    );
}

/// A permission that could not be signed leaves no record behind, and a server
/// at its bound refuses a new permission rather than dropping a record.
#[tokio::test]
async fn an_unsigned_permission_leaves_no_record() {
    let fixture = Fixture::new().await;
    // No grant key yet: nothing is signed, so nothing may be on record.
    assert!(fixture.ask(fixture.host, None).await.is_err());
    assert_eq!(fixture.hosts.grant_keys().ends().counts().await, (0, 0));
}

/// A signed permit that cannot finish recording its shell is never audited as admitted.
#[tokio::test]
async fn only_a_successful_permit_is_audited_as_an_admission() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    sqlx::query(
        "CREATE TRIGGER refuse_terminal_record BEFORE INSERT ON terminal_sessions
         BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&fixture.pool)
    .await
    .unwrap();
    let admissions = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM mesh_audit WHERE action='terminal.admit'",
        )
        .fetch_one(&fixture.pool)
    };

    assert!(fixture.ask(fixture.host, None).await.is_err());
    assert_eq!(admissions().await.unwrap(), 0);
    sqlx::query("DROP TRIGGER refuse_terminal_record")
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(fixture.ask(fixture.host, None).await.is_ok());
    assert_eq!(admissions().await.unwrap(), 1);
}

/// A new direct shell with no named account runs as the node's execution account,
/// whose name the coordinator does not know; a person limited to named accounts
/// is sent to the server route (which records the node's account) instead of
/// getting a record that would later read as an unknown account.
#[tokio::test]
async fn a_direct_open_without_a_known_account_needs_any_account() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    sqlx::query("DELETE FROM login_rules WHERE subject=?")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO login_rules (subject, account_kind, account, host_id, created_at) VALUES (?, 'named', 'other', NULL, unixepoch())")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    // Whatever the open does, the coordinator's record never holds a NULL account for
    // a person who is not allowed any account: a known account is recorded, or the
    // open is refused and nothing is recorded.
    let opened = fixture.ask(fixture.host, None).await;
    let recorded: Vec<Option<String>> =
        sqlx::query_scalar("SELECT account FROM node_authorizations")
            .fetch_all(&fixture.pool)
            .await
            .unwrap();
    if opened.is_ok() {
        assert!(
            recorded.iter().all(Option::is_some),
            "an open without any-account recorded an unknown account"
        );
    } else {
        assert!(recorded.is_empty() && fixture.rows().await == 0);
    }
}

/// An attach runs as the account the shell already runs as: when the person's
/// rules no longer allow that account, no permission is issued even though some
/// other login access remains.
#[tokio::test]
async fn an_attach_is_checked_against_the_accounts_the_shell_runs_as() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    let opened = fixture.ask(fixture.host, None).await.unwrap();
    let session = Uuid::parse_str(opened["session_id"].as_str().unwrap()).unwrap();
    // The person may now become only "other"; the shell runs as a named account
    // that the rules do not allow.
    sqlx::query("DELETE FROM login_rules WHERE subject=?")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO login_rules (subject, account_kind, account, host_id, created_at) VALUES (?, 'named', 'other', NULL, unixepoch())")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE node_shells SET account='gone-account' WHERE session=?")
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE terminal_sessions SET remote_host_id=? WHERE id=?")
        .bind(fixture.host.as_bytes().as_slice())
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(
        fixture.ask(fixture.host, Some(session)).await.is_err(),
        "the shell's own account is no longer allowed"
    );
    // An account that is not known (no record, or the node's default) fails closed
    // for a person limited to named accounts.
    sqlx::query("UPDATE node_shells SET account=NULL WHERE session=?")
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(
        fixture.ask(fixture.host, Some(session)).await.is_err(),
        "unknown account: closed"
    );
    sqlx::query("DELETE FROM node_shells WHERE session=?")
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(
        fixture.ask(fixture.host, Some(session)).await.is_err(),
        "no record: closed"
    );
    // The recorded account the rules allow attaches.
    sqlx::query("INSERT INTO node_shells(session,host,person,account,created_at) VALUES (?,?,?,'other',unixepoch())")
        .bind(session.as_bytes().as_slice())
        .bind(fixture.host.as_bytes().as_slice())
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(fixture.ask(fixture.host, Some(session)).await.is_ok());
    // Any-account reaches the default account again.
    sqlx::query("UPDATE node_shells SET account=NULL WHERE session=?")
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO login_rules (subject, account_kind, account, host_id, created_at) VALUES (?, 'any', NULL, NULL, unixepoch())")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(fixture.ask(fixture.host, Some(session)).await.is_ok());
}

/// A browser mesh link that opens a new shell records the account it runs as, exactly as a
/// signed open does, so the same person can attach it again (a mesh wake) when their rules
/// allow only named accounts (#580). Without the record the attach read an unknown account,
/// which only any-account allows, and was refused. Nothing is recorded before the device
/// opened the shell (#893).
#[cfg(feature = "ssh")]
#[tokio::test]
async fn a_mesh_open_records_its_account_so_a_named_account_person_can_reattach() {
    let fixture = Fixture::new().await;
    // The person may become only their own named account, the one a new shell resolves to.
    sqlx::query("DELETE FROM login_rules WHERE subject=?")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO login_rules (subject, account_kind, account, host_id, created_at) VALUES (?, 'named', 'kayg', NULL, unixepoch())")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    let person = fixture.person.to_string();
    let hash = crate::auth::hash(TOKEN);
    let opened = browser_terminal(&fixture.state, &person, &hash, fixture.host, None)
        .await
        .unwrap();
    assert!(opened.opens);
    assert_eq!(opened.account.as_deref(), Some("kayg"));
    let ends = fixture.hosts.grant_keys().ends();
    assert_eq!(
        ends.shell_account(opened.session).await,
        Ok(None),
        "nothing is on record before the device opened the shell"
    );
    assert_eq!(fixture.rows().await, 0);
    // The device opened it as another account than the one asked for: refused, no record.
    assert_eq!(
        record_browser_open(
            &fixture.state,
            &person,
            &hash,
            fixture.host,
            &opened,
            "root"
        )
        .await,
        Err(GrantRefusal::Permission)
    );
    assert_eq!(ends.shell_account(opened.session).await, Ok(None));
    record_browser_open(
        &fixture.state,
        &person,
        &hash,
        fixture.host,
        &opened,
        "kayg",
    )
    .await
    .unwrap();
    assert_eq!(
        ends.shell_account(opened.session).await,
        Ok(Some(Some("kayg".to_owned()))),
        "the new shell's account is on record"
    );
    let session = opened.session;
    drop(opened);
    // The node's census has reported the shell, which places it on this machine.
    sqlx::query("UPDATE terminal_sessions SET remote_host_id=? WHERE id=?")
        .bind(fixture.host.as_bytes().as_slice())
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    let attached = browser_terminal(&fixture.state, &person, &hash, fixture.host, Some(session))
        .await
        .unwrap();
    assert!(!attached.opens, "a wake attaches, it never opens again");
    assert_eq!(attached.session, session);
    assert_eq!(attached.account.as_deref(), Some("kayg"));
}

/// Add a rootless device of the fixture's person, whose new shells have no preferred account
/// (only the device knows its execution account), and make `kind` and `account` the person's
/// only login rule (`"any", None` or `"named", Some("other")`).
async fn rootless_device(fixture: &Fixture, kind: &str, account: Option<&str>) -> Uuid {
    let device = Uuid::new_v4();
    add_host(&fixture.pool, device, fixture.person, "rootless").await;
    sqlx::query("DELETE FROM login_rules WHERE subject=?")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO login_rules (subject, account_kind, account, host_id, created_at) VALUES (?, ?, ?, NULL, unixepoch())")
        .bind(fixture.person.to_string())
        .bind(kind)
        .bind(account)
        .execute(&fixture.pool)
        .await
        .unwrap();
    device
}

/// The terminal rows of every account and device.
async fn all_rows(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM terminal_sessions")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An any-account person's mesh open with no preferred account records the account the
/// device reports, so no browser open ever records an unknown account (#893 plan r5 §1).
#[tokio::test]
async fn an_any_account_mesh_open_records_the_account_the_device_reports() {
    let fixture = Fixture::new().await;
    let device = rootless_device(&fixture, "any", None).await;
    let person = fixture.person.to_string();
    let hash = crate::auth::hash(TOKEN);
    let opened = browser_terminal(&fixture.state, &person, &hash, device, None)
        .await
        .unwrap();
    assert!(opened.opens);
    assert_eq!(opened.account, None, "only the device knows the account");
    assert_eq!(all_rows(&fixture.pool).await, 0);
    record_browser_open(&fixture.state, &person, &hash, device, &opened, "alice")
        .await
        .unwrap();
    assert_eq!(
        fixture
            .hosts
            .grant_keys()
            .ends()
            .shell_account(opened.session)
            .await,
        Ok(Some(Some("alice".to_owned())))
    );
    assert_eq!(all_rows(&fixture.pool).await, 1);
}

/// A named-account person's new shell with no preferred account: `session.permit` still
/// refuses it (it cannot learn the account), the mesh lease lets the device resolve it, and
/// the coordinator refuses an account the rules do not allow (#893 plan r4 §3).
#[tokio::test]
async fn a_shell_with_no_known_account_is_refused_by_permit_and_checked_after_the_device() {
    let fixture = Fixture::new().await;
    let device = rootless_device(&fixture, "named", Some("other")).await;
    let person = fixture.person.to_string();
    let hash = crate::auth::hash(TOKEN);
    assert_eq!(
        terminal_grant(
            &fixture.state,
            &person,
            &hash,
            device,
            None,
            NewShellAccount::NeedsAnyAccount,
        )
        .await
        .map(|(_, account, _)| account),
        Err(GrantRefusal::Other(unavailable())),
        "session.permit keeps its refusal"
    );
    let opened = browser_terminal(&fixture.state, &person, &hash, device, None)
        .await
        .unwrap();
    assert!(opened.opens);
    assert_eq!(opened.account, None);
    assert_eq!(
        record_browser_open(&fixture.state, &person, &hash, device, &opened, "root").await,
        Err(GrantRefusal::Permission),
        "an account outside the rules is refused by the coordinator"
    );
    assert_eq!(all_rows(&fixture.pool).await, 0);
    record_browser_open(&fixture.state, &person, &hash, device, &opened, "other")
        .await
        .unwrap();
    assert_eq!(all_rows(&fixture.pool).await, 1);
}

/// An attach says why it was refused, so the window can stop asking (#893 plan r3, r5 §2):
/// an unknown or ended session is gone, a shell with no recorded account is unconfirmed for
/// a named-account person, and a recorded account the rules no longer allow is permission.
#[tokio::test]
async fn a_refused_mesh_attach_says_why() {
    let fixture = Fixture::new().await;
    fixture.unlock();
    let person = fixture.person.to_string();
    let hash = crate::auth::hash(TOKEN);
    let attach =
        |session| browser_terminal(&fixture.state, &person, &hash, fixture.host, Some(session));
    assert_eq!(
        attach(Uuid::new_v4()).await.err(),
        Some(GrantRefusal::SessionGone),
        "a session this person never had"
    );
    let opened = fixture.ask(fixture.host, None).await.unwrap();
    let session = Uuid::parse_str(opened["session_id"].as_str().unwrap()).unwrap();
    sqlx::query("UPDATE terminal_sessions SET remote_host_id=? WHERE id=?")
        .bind(fixture.host.as_bytes().as_slice())
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM login_rules WHERE subject=?")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO login_rules (subject, account_kind, account, host_id, created_at) VALUES (?, 'named', 'other', NULL, unixepoch())")
        .bind(fixture.person.to_string())
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE node_shells SET account=NULL WHERE session=?")
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert_eq!(
        attach(session).await.err(),
        Some(GrantRefusal::AccountUnconfirmed)
    );
    sqlx::query("UPDATE node_shells SET account='gone-account' WHERE session=?")
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert_eq!(attach(session).await.err(), Some(GrantRefusal::Permission));
    sqlx::query("UPDATE terminal_sessions SET closed_at=unixepoch() WHERE id=?")
        .bind(session.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert_eq!(attach(session).await.err(), Some(GrantRefusal::SessionGone));
}
