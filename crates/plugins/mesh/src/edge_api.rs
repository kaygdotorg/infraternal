//! Manages coordinator-owned edge assignments over the private server control socket (#640).
//!
//! Assignment records operator intent for a stable node. It never authorizes a
//! publication or reports that an ingress listener is ready.

use crate::{
    api::MeshApiError,
    diagnostics::storage_sql_error,
    route_api::{self, Actor},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Sqlite, SqlitePool, Transaction};

/// List the mesh nodes assigned the edge role.
pub const LIST: &str = "mesh.edge.list";
/// Assign the edge role to a mesh node.
pub const MARK: &str = "mesh.edge.mark";
/// Remove the edge role assignment from a mesh node.
pub const UNMARK: &str = "mesh.edge.unmark";

/// Keep every edge page well below the private control socket's reply limit.
const PAGE_SIZE: usize = 256;

/// The first list call has no cursor. Continuations skip stable IDs already returned.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    /// Last returned node ID, carried as an exact integer by the CLI.
    #[serde(default)]
    after: i64,
}

/// Identify an existing node by its mesh name or decimal node number.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    /// The canonical mesh name or decimal node number.
    node: String,
}

/// A stable identity returned by edge assignment commands.
#[derive(Serialize, sqlx::FromRow)]
struct Edge {
    /// The unchanged identity even if the display name is later renamed.
    node_id: i64,
    /// Current mesh name.
    name: String,
}

/// Run a validated edge command for root or the server account (D400).
///
/// # Errors
/// Refuses unknown actions, invalid selectors, unknown nodes and servers without an owner.
pub(crate) async fn execute_local(
    pool: &SqlitePool,
    action: &str,
    input: &[u8],
    now: i64,
) -> Result<Value, MeshApiError> {
    if input.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(MeshApiError::InvalidInput);
    }
    if action == LIST {
        let input = serde_json::from_slice(input).map_err(|_| MeshApiError::InvalidInput)?;
        return list(pool, input).await;
    }
    let assigned = match action {
        MARK => true,
        UNMARK => false,
        _ => return Err(MeshApiError::InvalidInput),
    };
    let Target { node } = serde_json::from_slice(input).map_err(|_| MeshApiError::InvalidInput)?;
    if node.is_empty() || node.len() > 253 || node.trim() != node {
        return Err(MeshApiError::InvalidInput);
    }
    let mut tx = infraternal_plugin_api::storage::begin_immediate(pool)
        .await
        .map_err(storage_sql_error)?;
    let auditor = route_api::authorize(&mut tx, Actor::Local, now).await?;
    let edge = resolve(&mut tx, &node).await?;
    let changed =
        sqlx::query("UPDATE mesh_nodes SET edge_assigned=? WHERE id=? AND edge_assigned<>?")
            .bind(assigned)
            .bind(edge.node_id)
            .bind(assigned)
            .execute(&mut *tx)
            .await
            .map_err(storage_sql_error)?
            .rows_affected()
            != 0;
    let mut reply = json!({"edge": edge, "assigned": assigned, "changed": changed});
    if changed {
        let revision = route_api::bump(
            &mut tx,
            &auditor,
            action,
            &edge.node_id.to_string(),
            now,
            json!({"node_id": edge.node_id, "assigned": assigned, "via": "local"}),
        )
        .await?;
        reply["revision"] = json!(revision);
    }
    tx.commit().await.map_err(storage_sql_error)?;
    Ok(reply)
}

/// Page by stable node ID so renames and retries cannot duplicate a node.
async fn list(pool: &SqlitePool, input: List) -> Result<Value, MeshApiError> {
    if input.after < 0 {
        return Err(MeshApiError::InvalidInput);
    }
    let mut edges: Vec<Edge> = sqlx::query_as(
        "SELECT id AS node_id,name FROM mesh_nodes WHERE edge_assigned=1 AND id>? ORDER BY id LIMIT ?",
    )
    .bind(input.after)
    .bind(u32::try_from(PAGE_SIZE + 1).map_err(|_| MeshApiError::Storage)?)
    .fetch_all(pool)
    .await
    .map_err(storage_sql_error)?;
    if edges.len() > PAGE_SIZE {
        edges.truncate(PAGE_SIZE);
        let after = edges.last().ok_or(MeshApiError::Storage)?.node_id;
        Ok(json!({"edges": edges, "next_after": after}))
    } else {
        Ok(json!({"edges": edges}))
    }
}

/// Resolve under the writer lock so a concurrent rename or removal cannot change the target.
async fn resolve(tx: &mut Transaction<'_, Sqlite>, node: &str) -> Result<Edge, MeshApiError> {
    let number = node.parse::<i64>().ok();
    let edge = if let Some(number) = number {
        sqlx::query_as("SELECT id AS node_id,name FROM mesh_nodes WHERE id=?")
            .bind(number)
            .fetch_optional(&mut **tx)
            .await
    } else {
        sqlx::query_as("SELECT id AS node_id,name FROM mesh_nodes WHERE name=?")
            .bind(node)
            .fetch_optional(&mut **tx)
            .await
    };
    edge.map_err(storage_sql_error)?
        .ok_or(MeshApiError::NotFound)
}
