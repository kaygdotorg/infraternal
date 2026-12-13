//! Percent-encoded `/auth/` paths stop at source admission on the production router (#932).
//!
//! Source admission picks the stricter `/auth/` limits by matching the raw path, and the
//! generic `/auth/{action}` route decodes escapes afterwards. These tests boot the same router
//! the server serves ([`build_router`]: every route plus the real admission layer) and check
//! that each encoded spelling of a strict route is refused before any handler or budget, while
//! the plain paths, and a `%` in the query string, still pass.

use super::{AUTH_PATH_ENCODED, ServerConfig, TlsFiles, build_router, encoded_auth_path};
use crate::embedded::EmbeddedAgent;
use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
};
use infraternal_test_support::SocketTempDir;
use serde_json::{Value, json};
use std::{net::SocketAddr, path::PathBuf};
use tower::ServiceExt;

/// One strict route of each family the exact-path rules cover: the machine-join source
/// charge, the device lane, the join-link lane and the first-anchor routes (#897).
const STRICT_ACTIONS: [&str; 4] = ["machine-join", "device-start", "link-wait", "anchor-answer"];

/// The public Browser lane's budget per source and minute: the literal `30` that
/// `source_admission` gives `AuthSourceLane::Browser`. Kept in step by hand; if the lane grows
/// past it, the burst test below stops proving its point and must follow.
const BROWSER_LANE_PER_MINUTE: usize = 30;

/// A sign-in `device-start` body the handler accepts with 200, so a request that reached it
/// would be told apart from the admission refusal.
fn sign_in_start() -> Value {
    json!({"device": "laptop", "scopes": ["hosts:read"]})
}

/// Every encoded spelling the tests try for `action`: the hyphen as `%2D`, `%2d`, double
/// encoded `%252D` and as an encoded slash `%2F`, and the first `a` as `%61`.
fn spellings(action: &str) -> Vec<String> {
    let mut paths: Vec<String> = ["%2D", "%2d", "%252D", "%2F"]
        .into_iter()
        .map(|escape| format!("/auth/{}", action.replacen('-', escape, 1)))
        .collect();
    paths.push(format!("/auth/{}", action.replacen('a', "%61", 1)));
    paths
}

/// The production server router over a fresh data folder.
///
/// The returned folder and socket peer must outlive the router: the first holds its
/// database, the second keeps the embedded infraternal agent connection open.
async fn server() -> (Router, SocketTempDir, tokio::net::UnixStream) {
    let directory = SocketTempDir::new("setup-token.sock").expect("private server test directory");
    let config = ServerConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 47361)),
        data_dir: directory.to_path_buf(),
        public_origin: "https://localhost:47361".to_owned(),
        passkey_domain: None,
        web_root: None,
        tls: Some(TlsFiles {
            certificate: PathBuf::from("unused.crt"),
            private_key: PathBuf::from("unused.key"),
        }),
        behind_proxy: false,
        trusted_proxies: Vec::new(),
        inherited: crate::InheritedListeners::default(),
    };
    let (socket, peer) = tokio::net::UnixStream::pair().expect("infraternal agent socketpair");
    // Boxed: the whole server's startup future is large, and each test awaits it once.
    let (app, _auth) = Box::pin(build_router(
        config,
        Some(EmbeddedAgent::from_test_socket(socket)),
    ))
    .await
    .expect("server router startup");
    (app, directory, peer)
}

/// POST `body` to `uri` from `source` and return the status and the JSON body (or null).
///
/// Every admission refusal it sees must also say `Cache-Control: no-store`: that answer is
/// written outside the auth router, whose own no-store layer never runs on it.
async fn post(app: &Router, uri: &str, source: [u8; 4], body: &Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .extension(ConnectInfo(SocketAddr::from((source, 5000))))
                .body(Body::from(body.to_string()))
                .expect("auth request"),
        )
        .await
        .expect("auth response");
    let status = response.status();
    let cache = response.headers().get(header::CACHE_CONTROL).cloned();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("auth response body");
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if body["code"] == AUTH_PATH_ENCODED {
        assert_eq!(
            cache.as_ref().and_then(|value| value.to_str().ok()),
            Some("no-store"),
            "{uri}"
        );
    }
    (status, body)
}

/// The rule reads only `/auth/` paths, any escape counts, and the query is not part of it.
#[test]
fn only_escapes_in_auth_paths_count() {
    for path in [
        "/auth/machine%2Djoin",
        "/auth/%",
        "/auth/device-start%",
        "/auth/link%252Dwait",
    ] {
        assert!(encoded_auth_path(path), "{path}");
    }
    for path in [
        "/auth/machine-join",
        "/auth/logout",
        "/authx/%2D",
        "/%61uth/machine-join",
        "/v1/mesh/browser-extension/re%64eem",
        "/assets/a%20b.js",
    ] {
        assert!(!encoded_auth_path(path), "{path}");
    }
}

/// Each encoded spelling of machine-join, device-start, link-wait and anchor-answer is
/// refused with the admission's own code, before any budget is charged.
///
/// Before the fix an encoded spelling missed the exact-path lanes and was charged to the
/// public Browser lane. So the proof that the refusal comes first is on that lane: one source
/// sends more encoded requests than the Browser lane holds, every one is still the 400 refusal
/// (a charged request would turn 429 once the lane is spent), and a plain Browser-lane action
/// from the same source is then still admitted.
#[tokio::test]
async fn encoded_strict_auth_paths_are_refused_before_any_handler() {
    let (app, _directory, _peer) = server().await;
    let source = [203, 0, 113, 50];
    let mut refused = 0_usize;
    for action in STRICT_ACTIONS {
        for path in spellings(action) {
            let (status, body) = post(&app, &path, source, &sign_in_start()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(body["code"], AUTH_PATH_ENCODED, "{path}: {body}");
            assert_eq!(body["error"], "invalid request", "{path}: {body}");
            refused += 1;
        }
    }
    // Top the burst up past the Browser lane's budget, whatever the spelling loop sent: one more
    // than the lane holds. A `while` on the counter itself, because a range built from it would
    // be fixed at the loop's start while the body still counts.
    while refused <= BROWSER_LANE_PER_MINUTE {
        let (status, body) = post(&app, "/auth/device%2Dstart", source, &sign_in_start()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], AUTH_PATH_ENCODED);
        refused += 1;
    }
    assert!(refused > BROWSER_LANE_PER_MINUTE, "{refused}");
    // Without an Origin and cookie, `status` is charged to the Browser lane the encoded
    // requests would have spent. Its handler refuses an anonymous caller in its own way; a
    // 429 would mean the lane was spent.
    let (status_seen, body) = post(&app, "/auth/status", source, &json!({})).await;
    assert_ne!(
        status_seen,
        StatusCode::TOO_MANY_REQUESTS,
        "plain status: {body}"
    );
    assert_ne!(body["code"], AUTH_PATH_ENCODED, "plain status: {body}");
    // The plain device-start, on its own lane, still reaches its handler and starts a sign-in.
    let (status, started) = post(&app, "/auth/device-start", source, &sign_in_start()).await;
    assert_eq!(status, StatusCode::OK, "plain device-start: {started}");
    assert!(started["poll_token"].is_string(), "{started}");
    println!(
        "JPCT encoded /auth/ paths: {refused} refused with {AUTH_PATH_ENCODED} from one source (Browser lane holds {BROWSER_LANE_PER_MINUTE}) across {} actions x 5 spellings; plain status then answered {status_seen}, plain device-start 200",
        STRICT_ACTIONS.len()
    );
}

/// The plain paths still reach their handlers: whatever each answers to an empty or sign-in
/// body, it is never the admission's refusal. A `%` in the query string passes too.
#[tokio::test]
async fn plain_auth_paths_and_encoded_queries_still_pass() {
    let (app, _directory, _peer) = server().await;
    let source = [203, 0, 113, 51];
    for action in STRICT_ACTIONS {
        let path = format!("/auth/{action}");
        let (status, body) = post(&app, &path, source, &json!({})).await;
        assert_ne!(body["code"], AUTH_PATH_ENCODED, "{path}: {status} {body}");
    }
    let (status, started) = post(
        &app,
        "/auth/device-start?next=%2Fdone&dash=%2D",
        source,
        &sign_in_start(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "encoded query: {started}");
    assert!(started["poll_token"].is_string(), "{started}");
    let (status, body) = post(&app, "/auth/link-wait?x=%25", source, &json!({})).await;
    assert_ne!(
        body["code"], AUTH_PATH_ENCODED,
        "link-wait query: {status} {body}"
    );
}
