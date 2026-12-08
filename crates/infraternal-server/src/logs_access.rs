//! Exposes the local logs role through the existing own-machine authority.

use crate::logs_role::Role;
use axum::http::StatusCode;
use infraternal_plugin_api::{ActionDef, DryRun, Effect, Permission, SchemaRef, Target};
use infraternal_plugin_logs::Store;
use serde::Deserialize;
use serde_json::Value;
use sqlx::SqlitePool;
use uuid::Uuid;

/// One API action reads a single explicitly granted machine.
pub(crate) const SEARCH: ActionDef = ActionDef {
    id: infraternal_plugin_logs::SEARCH_ACTION,
    summary: "Search recent machine logs",
    instructions: &["Search one machine you have permission to read."],
    input: SchemaRef("logs.search"),
    output: SchemaRef("logs.groups"),
    permission: Permission::One("authenticated"),
    effect: Effect::Read,
    target: Target::Global,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: Some("logs:read"),
    fresh_passkey: false,
};

/// Read one machine, using its stable host ID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    /// Machine ID, or the nil UUID for the server machine.
    host_id: Uuid,
    /// Literal query terms, bounded again on the logs node.
    query: String,
}

/// Read one machine from the local collector through the bearer action API.
/// The action adapter audits an invalid query and returns its limit message as HTTP 400.
pub(crate) async fn search(
    role: Option<&Role>,
    pool: &SqlitePool,
    user: &str,
    input: Value,
    now: i64,
) -> Result<(Value, bool), StatusCode> {
    let request: Search = serde_json::from_value(input).map_err(|_| StatusCode::BAD_REQUEST)?;
    if let Err(error) = Store::validate_query(&request.query) {
        return Ok((serde_json::json!({"error": error.to_string()}), false));
    }
    read_while_owned(pool, user, request.host_id, async {
        let role = role.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        role.search(request.host_id, &request.query, now)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await
    .map(|value| (value, true))
}

/// Fence the reply after auditing it. Check the live bearer and the machine
/// in one transaction so an authority change cannot fall between the checks.
pub(crate) async fn authorize_reply(
    pool: &SqlitePool,
    auth: &crate::auth::Auth,
    identity: &crate::api_actions::AuthorizedKey,
    machine: Uuid,
) -> Result<(), StatusCode> {
    let unavailable = |_| StatusCode::SERVICE_UNAVAILABLE;
    let mut tx = infraternal_plugin_api::storage::begin_immediate(pool)
        .await
        .map_err(unavailable)?;
    let person = auth
        .api_authorize_key_hash_tx(&mut tx, &identity.key_id, "logs:read", None)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let allowed = person.as_deref() == Some(identity.person_id.as_str())
        && may_read(&mut *tx, &identity.person_id, machine).await?;
    // J90 commits the timestamp and any key expiry tombstone on refusal too.
    tx.commit().await.map_err(unavailable)?;
    allowed.then_some(()).ok_or(StatusCode::FORBIDDEN)
}

/// Check ownership before starting a read and again before releasing its reply.
async fn read_while_owned(
    pool: &SqlitePool,
    user: &str,
    machine: Uuid,
    read: impl std::future::Future<Output = Result<Value, StatusCode>>,
) -> Result<Value, StatusCode> {
    if !may_read(pool, user, machine).await? {
        return Err(StatusCode::FORBIDDEN);
    }
    let result = read.await?;
    if !may_read(pool, user, machine).await? {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(result)
}

/// Apply the shared own-machine rule. A non-owner learns nothing about the
/// remote machine or whether that machine is still enrolled.
async fn may_read<'e>(
    db: impl sqlx::SqliteExecutor<'e>,
    user: &str,
    machine: Uuid,
) -> Result<bool, StatusCode> {
    if machine.is_nil() {
        return sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND owner=1 AND removed_at IS NULL)",
        )
        .bind(user)
        .fetch_one(db)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE);
    }
    crate::websocket::remote_host_access::remote_host_belongs_to(db, user, machine)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

/// Withdrawing the person while a local read is in flight withholds its result.
#[cfg(test)]
#[tokio::test]
async fn withdrawing_a_person_fences_an_admitted_log_read() {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::raw_sql(
        "CREATE TABLE users(id TEXT, owner INTEGER, removed_at INTEGER);
         INSERT INTO users VALUES ('owner', 1, NULL);",
    )
    .execute(&pool)
    .await
    .unwrap();
    let result = read_while_owned(&pool, "owner", Uuid::nil(), async {
        sqlx::query("UPDATE users SET removed_at=1 WHERE id='owner'")
            .execute(&pool)
            .await
            .unwrap();
        Ok(serde_json::json!({"groups": ["fixture result"]}))
    })
    .await;
    assert_eq!(result, Err(StatusCode::FORBIDDEN));
}
