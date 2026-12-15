//! Checks normal shipping route registration without injecting a test signer, #78.

use super::super::*;
use tower::ServiceExt;

/// The default server, built by the production router without a test signer, mounts the
/// remote enrollment endpoint: it answers rather than returning 404 (#78).
#[tokio::test]
async fn review_default_server_must_register_remote_join() {
    let data = PathBuf::from(std::env::var_os("HOME").unwrap())
        .join(".cache/codex-scratch/remote-agents/shipping-route-tests")
        .join(format!("router-{}", uuid::Uuid::new_v4()));
    let config = ServerConfig {
        listen: "127.0.0.1:4748".parse().unwrap(),
        data_dir: data.clone(),
        public_origin: "https://localhost:4748".into(),
        passkey_domain: None,
        web_root: None,
        tls: Some(TlsFiles {
            certificate: "unused.crt".into(),
            private_key: "unused.key".into(),
        }),
        behind_proxy: false,
        trusted_proxies: Vec::new(),
        inherited: crate::InheritedListeners::default(),
    };
    let (app, _, _, auth) = build_router_core(
        config,
        Some(EmbeddedAgent::unavailable()),
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/remote/join")
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    assert_eq!(status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    for (path, expected) in [
        (
            "/remote/invitations",
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
        ),
        ("/remote/revocations", axum::http::StatusCode::FORBIDDEN),
    ] {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/remote/join")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        axum::http::StatusCode::METHOD_NOT_ALLOWED
    );
    // Cleanup is best effort, as in the other router fixtures: the router's
    // detached background tasks keep running until the test runtime ends, and
    // on a loaded host one can still create a file here while the directory
    // is being removed ("Directory not empty", #525). Close the database pool
    // first so its threads are done with the files.
    auth.close_database().await;
    let _ = std::fs::remove_dir_all(data);
    assert_ne!(
        status,
        axum::http::StatusCode::NOT_FOUND,
        "shipping server has no remote enrollment endpoint"
    );
}

/// Independent D168 route assembly evidence uses the production router and cold
/// source; it never mounts the CA router directly or injects an unlocked signer.
#[tokio::test]
async fn independent_review_configured_server_mounts_ca_unlock_routes() {
    let data = PathBuf::from(std::env::var_os("HOME").unwrap())
        .join(".cache/codex-scratch/remote-agents-review")
        .join(format!("ca-router-{}", uuid::Uuid::new_v4()));
    let config = ServerConfig {
        listen: "127.0.0.1:4786".parse().unwrap(),
        data_dir: data.clone(),
        public_origin: "https://localhost:4786".into(),
        passkey_domain: None,
        web_root: None,
        tls: Some(TlsFiles {
            certificate: "unused.crt".into(),
            private_key: "unused.key".into(),
        }),
        behind_proxy: false,
        trusted_proxies: Vec::new(),
        inherited: crate::InheritedListeners::default(),
    };
    let (identity, material) = crate::remote_runtime::tests::server_material_for_name("localhost");
    let issuer = material.issuer().clone();
    let source = Arc::new(crate::ca_memory::MemoryCaSource::cold_start(issuer.clone()));
    let remote = crate::remote_runtime::RemoteService {
        ca_administration: Some(crate::ca_administration::CaAdministrationConfig::new(
            source.clone(),
            data.clone(),
        )),
        enrollment: crate::remote_http::EnrollmentService {
            source,
            endpoint: crate::remote_http::EnrollmentEndpoint {
                ca_der: issuer.to_der().unwrap(),
                endpoint: Some("127.0.0.1:0".parse().unwrap()),
                server_name: "localhost".into(),
            },
        },
        identity: Some(identity),
        roots: vec![issuer],
        clock_health: Arc::new(crate::clock_health::ClockHealth::default()),
    };
    let (app, listeners, _, auth) = build_router_core(
        config,
        Some(EmbeddedAgent::unavailable()),
        Some(remote.enrollment.clone()),
        Some(remote),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let mut statuses = Vec::new();
    for path in [
        "/remote/ca/status",
        "/remote/ca/unlock/start",
        "/remote/ca/unlock/finish",
    ] {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("origin", "https://localhost:4786")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        statuses.push(response.status());
    }
    drop(app);
    drop(listeners);
    // Cleanup is best effort, as in the other router fixtures: the router's
    // detached background tasks keep running until the test runtime ends, and
    // on a loaded host one can still create a file here while the directory
    // is being removed ("Directory not empty", #525). Close the database pool
    // first so its threads are done with the files.
    auth.close_database().await;
    let _ = std::fs::remove_dir_all(data);
    assert_eq!(
        statuses,
        vec![axum::http::StatusCode::UNAUTHORIZED; 3],
        "configured server must expose all three cold-CA routes with cookie admission"
    );
}

/// A server without `--remote-listen` (Q15, #1053), built by the production router: its
/// leg-B listener runs, on loopback only, and the acceptor that `/remote/agent` runs its
/// inner TLS with is ready, so devices link through the web port and no second public port
/// opens.
#[tokio::test]
async fn without_a_remote_listener_the_server_serves_devices_on_loopback() {
    let data = PathBuf::from(std::env::var_os("HOME").unwrap())
        .join(".cache/codex-scratch/remote-agents/shipping-route-tests")
        .join(format!("web-port-{}", uuid::Uuid::new_v4()));
    let config = ServerConfig {
        listen: "127.0.0.1:4749".parse().unwrap(),
        data_dir: data.clone(),
        public_origin: "https://localhost:4749".into(),
        passkey_domain: None,
        web_root: None,
        tls: Some(TlsFiles {
            certificate: "unused.crt".into(),
            private_key: "unused.key".into(),
        }),
        behind_proxy: false,
        trusted_proxies: Vec::new(),
        inherited: crate::InheritedListeners::default(),
    };
    let (identity, material) = crate::remote_runtime::tests::server_material_for_name("localhost");
    let issuer = material.issuer().clone();
    let source = Arc::new(crate::ca_memory::MemoryCaSource::cold_start(issuer.clone()));
    let remote = crate::remote_runtime::RemoteService {
        ca_administration: Some(crate::ca_administration::CaAdministrationConfig::new(
            source.clone(),
            data.clone(),
        )),
        enrollment: crate::remote_http::EnrollmentService {
            source,
            endpoint: crate::remote_http::EnrollmentEndpoint {
                ca_der: issuer.to_der().unwrap(),
                endpoint: None,
                server_name: "localhost".into(),
            },
        },
        identity: Some(identity),
        roots: vec![issuer],
        clock_health: Arc::new(crate::clock_health::ClockHealth::default()),
    };
    let (app, listeners, _, auth) = build_router_core(
        config,
        Some(EmbeddedAgent::unavailable()),
        Some(remote.enrollment.clone()),
        Some(remote),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let listeners = listeners.expect("the leg-B listener runs without --remote-listen");
    let bound = listeners.local_addr().unwrap();
    let ready = listeners
        .diagnostic_hosts
        .current_acceptor()
        .unwrap()
        .is_some();
    drop(app);
    drop(listeners);
    auth.close_database().await;
    let _ = std::fs::remove_dir_all(data);
    assert!(
        bound.ip().is_loopback(),
        "without --remote-listen the leg-B listener binds loopback only, not {bound}"
    );
    assert!(ready, "/remote/agent has its inner TLS acceptor");
}

/// The remote half of a server exactly as `build_router_core` assembles it
/// (`remote_router`), for a server whose `--remote-listen` is `listen`: the
/// remote router, the listeners and the production invitation issuer, which
/// carry the endpoint the runtime advertises after its listener binds (Q15,
/// Q16, #1053). The CA is unlocked, as after its administrator unlocks it, so
/// device-code joins can be approved. `data` holds the CA administration and
/// trust folders. The CA administration folder is created owner-only (0700),
/// as a real server creates its CA folder: `CaCopies` refuses a folder that
/// others can read, and `data` itself is made with the process umask.
pub(crate) async fn production_remote(
    auth: crate::auth::Auth,
    pool: SqlitePool,
    data: &std::path::Path,
    listen: Option<std::net::SocketAddr>,
) -> (
    Router,
    Option<RemoteListeners>,
    crate::remote_http::InvitationIssuer,
) {
    let (identity, material) = crate::remote_runtime::tests::server_material_for_name("localhost");
    let issuer = material.issuer().clone();
    let source = Arc::new(crate::ca_memory::MemoryCaSource::cold_start(issuer.clone()));
    source.unlock_from(&Unlock(material)).unwrap();
    let ca = data.join("ca");
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&ca)
        .unwrap();
    let remote = crate::remote_runtime::RemoteService {
        ca_administration: Some(crate::ca_administration::CaAdministrationConfig::new(
            source.clone(),
            ca,
        )),
        enrollment: crate::remote_http::EnrollmentService {
            source,
            endpoint: crate::remote_http::EnrollmentEndpoint {
                ca_der: issuer.to_der().unwrap(),
                endpoint: listen,
                server_name: "localhost".into(),
            },
        },
        identity: Some(identity),
        roots: vec![issuer],
        clock_health: Arc::new(crate::clock_health::ClockHealth::default()),
    };
    let (_, remote_api, _, listeners, invitations, _, _) = remote_router(
        auth,
        pool,
        Some(remote.enrollment.clone()),
        Some(remote),
        data.join("ssh-trust"),
        &crate::InheritedListeners::default(),
        #[cfg(all(feature = "mesh", target_os = "linux"))]
        None,
    )
    .await
    .unwrap();
    (
        remote_api,
        listeners,
        invitations.expect("a server with enrollment issues invitations"),
    )
}

/// Unlocks a memory CA source with fixed material, as its administrator would.
struct Unlock(crate::ca::CaMaterial);

impl crate::ca_memory::AdministratorCaUnlock for Unlock {
    fn unlock(&self) -> Result<crate::ca::CaMaterial, crate::ca::CaError> {
        Ok(self.0.clone())
    }
}
