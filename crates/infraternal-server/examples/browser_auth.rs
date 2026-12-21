//! Pipe-only real HTTP router fixture for browser `WebAuthn` tests; binds no network port.
//! Capabilities travel only over the parent's private IPC pipe, never diagnostic logs.
//!
//! The server has a keeper folder in a temporary directory and a stand-in for its own host
//! (`Auth::with_fixture_genesis_host`, feature `test-support`), so a browser can run the real
//! owner setup to its end: registration, signer wrap, roster genesis and the promotion to owner
//! (D26 as amended on 2026-12-12, #1171). Build it with `--features test-support`.
use axum::{
    body::{Body, to_bytes},
    http::{Request, header},
};
use infraternal_server::auth::{Auth, router};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use tower::ServiceExt;

/// Serve a browser auth fixture over private stdio with an explicitly issued setup token.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Removed when the fixture exits; the keeper folder the genesis creates lives inside it.
    let storage = infraternal_test_support::SocketTempDir::new("keeper")?;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await?;
    let auth = Auth::new(
        pool.clone(),
        "auth.example.test",
        "https://auth.example.test",
    )
    .await?
    .with_fixture_genesis_host(storage.path().join("keeper"))
    .await?;
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?;
    let token = auth.issue_setup_token(now).await?;
    let app = router(auth);
    let stdout = io::stdout();
    let mut output = stdout.lock();
    writeln!(output, "{}", json!({"setup_token":token.as_str()}))?;
    output.flush()?;
    for line in io::stdin().lock().lines() {
        let message: Value = serde_json::from_str(&line?)?;
        if message["path"] == "/__test/recovery-elapse" {
            // IPC-only fixture control: no production route or clock bypass exists.
            sqlx::query("UPDATE recovery SET ready=0")
                .execute(&pool)
                .await?;
            writeln!(
                output,
                "{}",
                json!({"status":200,"headers":[],"body":{"ok":true}})
            )?;
            output.flush()?;
            continue;
        }
        let mut request = Request::builder()
            .method("POST")
            .uri(message["path"].as_str().ok_or("missing path")?)
            .header(header::CONTENT_TYPE, "application/json");
        for name in ["origin", "cookie"] {
            if let Some(value) = message["headers"][name].as_str() {
                request = request.header(name, value);
            }
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(serde_json::to_vec(&message["body"])?))?)
            .await?;
        let status = response.status().as_u16();
        let headers: Vec<_> = response
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap_or_default()))
            .collect();
        let headers = serde_json::to_value(headers)?;
        let body = to_bytes(response.into_body(), 64 * 1024).await?;
        // The IPC envelope is JSON even when HTTP deliberately has no response body.
        // Keep 204 intact so the production browser exercises its normal empty-success path.
        let body: Value = if status == 204 && body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body)?
        };
        writeln!(
            output,
            "{}",
            json!({"status":status,"headers":headers,"body":body})
        )?;
        output.flush()?;
    }
    Ok(())
}
