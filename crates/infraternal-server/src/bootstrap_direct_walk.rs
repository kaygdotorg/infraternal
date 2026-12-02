//! Runs the real CLI against the existing disposable SSH and enrollment fixture.

use std::{
    ffi::OsStr,
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::Path,
    time::Instant,
};

/// Admit a scoped fixture key, then require one final CLI result from the live target.
pub(super) async fn run(
    pool: &sqlx::SqlitePool,
    scratch: &Path,
    cli: &OsStr,
    origin: &str,
    address: &str,
    ca: &Path,
) {
    if let Some(hook) = std::env::var_os("BREAKIT2_INSTALL_CA") {
        let installed = tokio::process::Command::new(hook)
            .arg(ca)
            .status()
            .await
            .unwrap();
        assert!(
            installed.success(),
            "the fixture must trust its own coordinator CA"
        );
    }
    let endpoint = url::Url::parse(origin).unwrap();
    let host = endpoint.host_str().unwrap();
    let port = endpoint.port_or_known_default().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while tokio::net::TcpStream::connect((host, port)).await.is_err() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let key = uuid::Uuid::new_v4().simple().to_string();
    let now = super::unix_now().unwrap();
    sqlx::query("UPDATE users SET owner=1 WHERE id='owner'")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,'owner','disposable-cli','[\"hosts:write\"]',?,?,0)")
        .bind(crate::auth::hash(&key))
        .bind(now).bind(now + 3600).execute(pool).await.unwrap();
    let config = scratch.join("direct-cli");
    let credentials = config.join("infraternal");
    std::fs::create_dir_all(&credentials).unwrap();
    std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = credentials.join("credentials.json");
    let mut options = std::fs::OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    serde_json::to_writer(
        &mut file,
        &serde_json::json!({
            "version":1,
            "credentials":[{"server":origin,"device":"disposable-cli",
                "scopes":["hosts:write"],"api_key":key}],
        }),
    )
    .unwrap();
    let started = Instant::now();
    let output = tokio::process::Command::new(cli)
        .args(["--server", origin, "--json", "hosts", "add", address])
        .env("XDG_CONFIG_HOME", config)
        .env("INFRATERNAL_TEST_TRUST_ANCHOR", ca)
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let ok = result["ok"] == true && output.status.success();
    if !ok {
        // Print only the public CLI message. The fixture keeps its scoped key,
        // target traffic and passkey material out of its transcript.
        println!("DIRECT_CLI_MESSAGE={}", result["message"]);
    }
    println!(
        "DIRECT_CLI_OK={ok} CLI_TO_COMMIT_MS={:.3} JSON_RECORDS={}",
        started.elapsed().as_secs_f64() * 1000.0,
        output
            .stdout
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .count(),
    );
    assert!(ok, "the live target did not finish direct CLI setup");
}
