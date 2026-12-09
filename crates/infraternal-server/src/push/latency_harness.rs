//! Measures the time from an event to the service worker's `push` event, through a real push service (#770).
//!
//! This is a measurement tool, not a gate test: it is `#[ignore]`d and needs a
//! browser and the internet. Run it by hand:
//!
//! ```text
//! PUSH_HARNESS_SW=/path/offline.worker.js PUSH_HARNESS_REPORT=/path/report.json \
//!   cargo test -p infraternal-server --lib push::latency_harness -- --ignored --nocapture
//! ```
//!
//! It serves a small page on `127.0.0.1:$PUSH_HARNESS_PORT` (default 8790).
//! The page registers a service worker that loads the product's own
//! `offline.worker.js` and adds one listener that reports each push back to
//! the harness. A browser opens the page and subscribes (a tap on "Enable"
//! where the browser asks for one). The harness then sends
//! `$PUSH_HARNESS_ROUNDS` approval events through [`Push`] with real HTTPS
//! delivery, one at a time, and times on its own clock:
//!
//! - `accepted_ms`: the event until the push service accepted the message;
//! - `arrived_ms`: the event until the service worker's report arrived
//!   (includes one HTTP request from the browser back to the harness).
//!
//! Both clocks are the harness's, so no clock sync is needed between hosts.
use super::{NewSubscription, Outcome, Push};
use axum::{
    Router,
    extract::State,
    http::header,
    response::{Html, IntoResponse},
    routing::{get, post},
};
use std::{sync::Arc, time::Instant};
use tokio::sync::{Mutex, mpsc};

/// The page: register the worker, subscribe on a tap (or at once when
/// notifications are already allowed), and hand the subscription over.
const PAGE: &str = r#"<!doctype html><meta name=viewport content="width=device-width">
<title>push harness</title><link rel=manifest href=/manifest.webmanifest>
<button id=go style="font-size:2em;padding:1em">Enable</button><pre id=log></pre>
<script>
const log = (m) => { document.getElementById("log").textContent += m + "\n"; };
const key = async () => { const k = await (await fetch("/key")).text();
  const b = atob(k.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(k.length/4)*4,"="));
  return Uint8Array.from(b, (c) => c.charCodeAt(0)); };
async function enable() {
  try {
    if ((await Notification.requestPermission()) !== "granted") { log("permission refused"); return; }
    const reg = await navigator.serviceWorker.register("/sw.js"); await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: await key() });
    const j = sub.toJSON();
    await fetch("/subscribe", { method: "POST", body: JSON.stringify({ endpoint: j.endpoint, p256dh: j.keys.p256dh, auth: j.keys.auth }) });
    log("subscribed " + new URL(j.endpoint).host);
  } catch (e) { log("error " + e); }
}
document.getElementById("go").onclick = enable;
if (typeof Notification !== "undefined" && Notification.permission === "granted") enable();
log("ready " + (typeof PushManager !== "undefined" ? "push" : "no push"));
</script>"#;

/// The worker: the product's worker, plus a report of each push to the harness.
const WORKER: &str = r#"importScripts("/offline.worker.js");
self.addEventListener("push", (event) => {
  let id = ""; try { id = event.data.json().id; } catch {}
  event.waitUntil(fetch("/arrived", { method: "POST", body: id }));
});"#;

/// A manifest, so the page can be added to an iPhone Home Screen (Safari
/// offers push only to a Home Screen web app).
const MANIFEST: &str = r#"{"name":"push harness","start_url":"/","display":"standalone"}"#;

/// What the page handlers share with the measuring loop.
struct Shared {
    public_key: String,
    worker_script: String,
    subscriptions: mpsc::Sender<NewSubscription>,
    arrivals: mpsc::Sender<(String, Instant)>,
}

/// The product worker without the release file list the build writes as its
/// first statement (`self.__infraternalPrecache=…;`, see `apps/tracer/precache.ts`).
///
/// With the list, the worker's install fetches every release file and fails
/// when one is missing, and this page serves none of them, so the worker never
/// activates and the browser never subscribes. Without it, the worker keeps no
/// files (its "unlisted" case) and only its push and tap handlers matter.
fn without_precache(script: &str) -> &str {
    match script.strip_prefix("self.__infraternalPrecache=") {
        Some(rest) => rest.split_once('\n').map_or("", |(_, body)| body),
        None => script,
    }
}

/// Read an environment variable, or a default.
fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

/// Serve the page, wait for one browser subscription, then time each round
/// and write the JSON report (see the module doc for how to run it).
#[tokio::test]
#[ignore = "measurement: needs a browser, the internet and PUSH_HARNESS_SW"]
async fn latency_harness() {
    let port: u16 = env_or("PUSH_HARNESS_PORT", "8790").parse().unwrap();
    let rounds: usize = env_or("PUSH_HARNESS_ROUNDS", "20").parse().unwrap();
    let report = env_or("PUSH_HARNESS_REPORT", "push-latency.json");
    let worker_script = std::fs::read_to_string(std::env::var("PUSH_HARNESS_SW").unwrap()).unwrap();
    let worker_script = without_precache(&worker_script).to_owned();
    // The VAPID subject: push services want a reachable contact URL, not localhost.
    let origin = env_or("PUSH_HARNESS_SUBJECT", "https://infraternal.com");

    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .test_before_acquire(false)
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let auth = crate::auth::Auth::new(pool.clone(), "infraternal.com", &origin)
        .await
        .unwrap();
    let push: Push = auth.push.clone();
    let now = crate::websocket::now_seconds().unwrap();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('u','u',1,'x','u','U')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES ('s','u','harness',?,0,1)")
        .bind(now + 86_400)
        .execute(&pool)
        .await
        .unwrap();

    let (subscriptions, mut subscribed) = mpsc::channel(4);
    let (arrivals, mut arrived) = mpsc::channel(64);
    let shared = Arc::new(Shared {
        public_key: push.public_key().await.unwrap(),
        worker_script,
        subscriptions,
        arrivals,
    });
    let app = Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route(
            "/manifest.webmanifest",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/manifest+json")],
                    MANIFEST,
                )
            }),
        )
        .route(
            "/sw.js",
            get(|| async { ([(header::CONTENT_TYPE, "text/javascript")], WORKER) }),
        )
        .route(
            "/offline.worker.js",
            get(|State(s): State<Arc<Shared>>| async move {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    s.worker_script.clone(),
                )
            }),
        )
        .route(
            "/key",
            get(|State(s): State<Arc<Shared>>| async move { s.public_key.clone() }),
        )
        .route(
            "/subscribe",
            post(|State(s): State<Arc<Shared>>, body: String| async move {
                if let Ok(subscription) = serde_json::from_str::<NewSubscription>(&body) {
                    let _ = s.subscriptions.send(subscription).await;
                }
                "ok".into_response()
            }),
        )
        .route(
            "/arrived",
            post(|State(s): State<Arc<Shared>>, body: String| async move {
                let _ = s.arrivals.send((body, Instant::now())).await;
                "ok".into_response()
            }),
        )
        .with_state(shared);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap();
    println!("PUSH_HARNESS listening on http://127.0.0.1:{port}/");
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let subscription = tokio::time::timeout(std::time::Duration::from_secs(600), subscribed.recv())
        .await
        .expect("no browser subscribed within 10 minutes")
        .unwrap();
    let host = url::Url::parse(&subscription.endpoint)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default();
    println!("PUSH_HARNESS subscribed through {host}");
    push.subscribe("s", "u", &subscription, now)
        .await
        .unwrap()
        .expect("the push service endpoint is on the allow-list");

    let results = Arc::new(Mutex::new(Vec::new()));
    for round in 0..rounds {
        // Let the previous notification settle, as separate events would.
        // sleep: pace the rounds one second apart; a burst would measure queueing, not latency.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        while arrived.try_recv().is_ok() {}
        let start = Instant::now();
        let outcomes = push
            .send_for_test("u", true, crate::websocket::now_seconds().unwrap())
            .await;
        let accepted = start.elapsed();
        let arrival =
            tokio::time::timeout(std::time::Duration::from_secs(30), arrived.recv()).await;
        let arrived_ms = match arrival {
            Ok(Some((_, at))) => Some(at.duration_since(start).as_secs_f64() * 1000.0),
            _ => None,
        };
        let sent = matches!(outcomes.as_slice(), [Outcome::Sent { .. }]);
        println!(
            "PUSH_HARNESS round {round}: sent={sent} accepted_ms={:.1} arrived_ms={arrived_ms:?}",
            accepted.as_secs_f64() * 1000.0
        );
        results.lock().await.push(serde_json::json!({
            "round": round,
            "outcome": format!("{outcomes:?}"),
            "accepted_ms": accepted.as_secs_f64() * 1000.0,
            "arrived_ms": arrived_ms,
        }));
    }
    let results = results.lock().await.clone();
    let summary = |key: &str| {
        let mut values: Vec<f64> = results.iter().filter_map(|row| row[key].as_f64()).collect();
        values.sort_by(f64::total_cmp);
        // Nearest-rank percentile, in whole percent.
        let at = |percent: usize| {
            values
                .get(values.len().saturating_sub(1) * percent / 100)
                .copied()
        };
        serde_json::json!({"n": values.len(), "p50": at(50), "p95": at(95), "max": values.last()})
    };
    let summary = serde_json::json!({
        "push_service": host,
        "rounds": rounds,
        "accepted_ms": summary("accepted_ms"),
        "arrived_ms": summary("arrived_ms"),
        "results": results,
    });
    std::fs::write(&report, serde_json::to_vec_pretty(&summary).unwrap()).unwrap();
    println!("PUSH_HARNESS summary {}", summary["accepted_ms"]);
    println!("PUSH_HARNESS summary {}", summary["arrived_ms"]);
}
