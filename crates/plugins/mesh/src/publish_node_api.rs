//! Manages coordinator-owned publish node assignments over the private server control socket (#640).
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

/// List the mesh nodes assigned the Publish role.
pub const LIST: &str = "publish.node.list";
/// Assign the Publish role to a mesh node.
pub const MARK: &str = "publish.node.mark";
/// Remove the Publish role assignment from a mesh node.
pub const UNMARK: &str = "publish.node.unmark";

/// Keep every node page well below the private control socket's reply limit.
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

/// A stable identity returned by publish node assignment commands.
#[derive(Serialize, sqlx::FromRow)]
struct PublishNode {
    /// The unchanged identity even if the display name is later renamed.
    node_id: i64,
    /// Current mesh name.
    name: String,
    /// Whether the server verified Linux or received a Linux report from the node.
    #[serde(skip_serializing_if = "Option::is_none")]
    linux_source: Option<String>,
}

/// Use the same eligibility and OS evidence for assignment and inventory (D408).
/// Only rootful, active enrollments can contribute evidence. A node report is
/// acceptable for local assignment when the server has no Linux enrollment check.
macro_rules! node_details_sql {
    ($suffix:literal) => {
        concat!(
            "SELECT n.id AS node_id,n.name,
                CASE WHEN (n.dataplane_host='server' AND ?) OR b.linux_at_enrollment=1 THEN 'verified'
                     WHEN h.reported_os='Linux' THEN 'reported'
                END AS linux_source
            FROM mesh_nodes n
            LEFT JOIN remote_hosts h
              ON h.id=unhex(n.dataplane_host,'-')
              AND h.mode='rootful' AND h.execution_uid=0 AND h.revoked_at IS NULL
            LEFT JOIN remote_host_bootstrap b ON b.host_id=h.id ",
            $suffix
        )
    };
}

/// Check the same byte limit and whitespace rules at the CLI and on the server.
#[must_use]
pub fn valid_selector(node: &str) -> bool {
    !node.is_empty() && node.len() <= 253 && node.trim() == node
}

/// Run a validated publish node command for root or the server account (D400).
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
    if !valid_selector(&node) {
        return Err(MeshApiError::InvalidInput);
    }
    let mut tx = infraternal_plugin_api::storage::begin_immediate(pool)
        .await
        .map_err(storage_sql_error)?;
    let auditor = route_api::authorize(&mut tx, Actor::Local, now).await?;
    let node = resolve(&mut tx, &node).await?;
    if assigned && node.linux_source.is_none() {
        return Err(MeshApiError::PublishIneligible);
    }
    let changed =
        sqlx::query("UPDATE mesh_nodes SET publish_assigned=? WHERE id=? AND publish_assigned<>?")
            .bind(assigned)
            .bind(node.node_id)
            .bind(assigned)
            .execute(&mut *tx)
            .await
            .map_err(storage_sql_error)?
            .rows_affected()
            != 0;
    let mut reply = json!({"publish_node": node, "assigned": assigned, "changed": changed});
    if changed {
        let revision = route_api::bump(
            &mut tx,
            &auditor,
            action,
            &node.node_id.to_string(),
            now,
            json!({"node_id": node.node_id, "assigned": assigned, "via": "local"}),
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
    let sql = node_details_sql!("WHERE n.publish_assigned=1 AND n.id>? ORDER BY n.id LIMIT ?");
    let mut publish_nodes: Vec<PublishNode> = sqlx::query_as(sql)
        .bind(server_is_rootful_linux())
        .bind(input.after)
        .bind(u32::try_from(PAGE_SIZE + 1).map_err(|_| MeshApiError::Storage)?)
        .fetch_all(pool)
        .await
        .map_err(storage_sql_error)?;
    if publish_nodes.len() > PAGE_SIZE {
        publish_nodes.truncate(PAGE_SIZE);
        let after = publish_nodes.last().ok_or(MeshApiError::Storage)?.node_id;
        Ok(json!({"publish_nodes": publish_nodes, "next_after": after}))
    } else {
        Ok(json!({"publish_nodes": publish_nodes}))
    }
}

/// Resolve under the writer lock so a concurrent rename or removal cannot change the target.
async fn resolve(
    tx: &mut Transaction<'_, Sqlite>,
    node: &str,
) -> Result<PublishNode, MeshApiError> {
    // Only canonical positive decimal selectors can address an ID. A spelling
    // such as "02" can still match a literal mesh name.
    let number = node
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == node);
    let sql = node_details_sql!("WHERE n.name=? OR n.id=? LIMIT 2");
    let mut matches = sqlx::query_as(sql)
        .bind(server_is_rootful_linux())
        .bind(node)
        .bind(number)
        .fetch_all(&mut **tx)
        .await
        .map_err(storage_sql_error)?;
    match matches.len() {
        0 => Err(MeshApiError::NotFound),
        1 => matches.pop().ok_or(MeshApiError::NotFound),
        _ => Err(MeshApiError::InvalidInput),
    }
}

/// Check the server's own Linux installation directly, without remote host evidence.
fn server_is_rootful_linux() -> bool {
    #[cfg(target_os = "linux")]
    {
        nix::unistd::Uid::effective().is_root()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}
