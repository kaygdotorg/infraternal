//! Manages coordinator-owned publish node assignments for every surface (#640, D410, #686).
//!
//! The three actions are declared once in the Mesh descriptor and reach this module from the web
//! canvas, an API key (the remote command, the HTTP API and MCP) and the server machine's control
//! socket. Each call passes the single authority check (D318). Who may act is the rule for other
//! node edits (D29, applied under D410): the owner, an administrator, or a Mesh role with
//! `mesh.manage_nodes` that covers every tag of the node; an untagged node needs a role that is
//! not scoped to a tag. A list names only covered nodes. The local operator needs no grant (D400).
//!
//! Assignment records operator intent for a stable node. It never authorizes a
//! publication or reports that an ingress listener is ready.

use crate::{
    api::{MeshApiError, authorize_node_manager, manages_any_node, manages_every_node},
    descriptor::{PUBLISH_ACTIONS, PUBLISH_LIST, PUBLISH_MARK, PUBLISH_UNMARK},
    diagnostics::storage_sql_error,
    route_api::{self, Auditor},
};
use infraternal_plugin_api::{
    Operation, SocketHost,
    authority::{self, ActionCall, Admission, Grant, Refusal, Surface},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Sqlite, SqlitePool, Transaction};
use std::sync::Arc;

/// List the mesh nodes assigned the Publish role.
pub const LIST: &str = PUBLISH_LIST.id;
/// Assign the Publish role to a mesh node.
pub const MARK: &str = PUBLISH_MARK.id;
/// Remove the Publish role assignment from a mesh node.
pub const UNMARK: &str = PUBLISH_UNMARK.id;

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
///
/// Linux is `verified` only for the server's own device (the host the server agent mark names,
/// #1116) while the server itself runs as root on Linux: the first bound parameter is
/// [`server_is_rootful_linux`]. Any other node counts as Linux only by the OS its infraternal
/// agent `reported`, and only for a rootful, active host. A node with neither is ineligible.
macro_rules! node_details_sql {
    ($suffix:literal) => {
        concat!(
            "SELECT n.id AS node_id,n.name,
                CASE WHEN COALESCE(unhex(n.dataplane_host,'-')=",
            infraternal_plugin_api::marked_server_device_sql!(),
            ",0) AND ? THEN 'verified'
                     WHEN h.reported_os='Linux' THEN 'reported'
                END AS linux_source
            FROM mesh_nodes n
            LEFT JOIN remote_hosts h
              ON h.id=unhex(n.dataplane_host,'-')
              AND h.mode='rootful' AND h.execution_uid=0 AND h.revoked_at IS NULL ",
            $suffix
        )
    };
}

/// Check the same byte limit and whitespace rules at the CLI and on the server.
#[must_use]
pub fn valid_selector(node: &str) -> bool {
    !node.is_empty() && node.len() <= 253 && node.trim() == node
}

/// The grant to be admitted at all: the owner, an administrator, or any Mesh role with
/// `mesh.manage_nodes`. The
/// handler then asks [`NodeManager`] about the node it resolved.
struct AnyNodeManager;

impl Grant for AnyNodeManager {
    fn held<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        person: &'a str,
    ) -> Operation<'a, Result<bool, Refusal>> {
        Box::pin(async move {
            manages_any_node(tx, person)
                .await
                .map_err(|_| Refusal::Unavailable)
        })
    }
}

/// The grant on one node: the rule of every other node edit, read from the node's tags as they are
/// inside the check's transaction.
struct NodeManager {
    /// The resolved node.
    node: i64,
}

impl Grant for NodeManager {
    fn held<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        person: &'a str,
    ) -> Operation<'a, Result<bool, Refusal>> {
        Box::pin(async move {
            match authorize_node_manager(tx, person, self.node).await {
                Ok(()) => Ok(true),
                Err(MeshApiError::Denied) => Ok(false),
                Err(_) => Err(Refusal::Unavailable),
            }
        })
    }
}

/// The grant to be told that a name matches no node: the caller could see every node anyway.
struct EveryNode;

impl Grant for EveryNode {
    fn held<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        person: &'a str,
    ) -> Operation<'a, Result<bool, Refusal>> {
        Box::pin(async move {
            manages_every_node(tx, person)
                .await
                .map_err(|_| Refusal::Unavailable)
        })
    }
}

/// The node a request names, for the audit: only a bounded mesh name or node number, never other
/// caller text. The handler replaces it with the resolved node number.
fn named_node(input: &[u8]) -> Option<String> {
    let Target { node } = serde_json::from_slice(input).ok()?;
    (node.len() <= 63
        && node
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_')))
    .then_some(node)
    .filter(|node| !node.is_empty())
}

/// Run one publish node action for the caller `host` admits.
///
/// # Errors
/// Refuses unknown actions, a caller who does not pass the check or does not cover the node,
/// invalid selectors, unknown or ineligible nodes, a server without an owner, and failed storage.
pub(crate) async fn run(
    pool: &SqlitePool,
    host: &dyn SocketHost,
    action: &str,
    input: &[u8],
    now: i64,
) -> Result<Value, MeshApiError> {
    let definition = PUBLISH_ACTIONS
        .into_iter()
        .find(|definition| definition.id == action)
        .ok_or(MeshApiError::InvalidInput)?;
    authority::dispatch(
        host,
        ActionCall {
            action: definition,
            target: named_node(input),
            grant: &AnyNodeManager,
        },
        |admission| execute(pool, admission, definition.id, input, now),
    )
    .await
}

/// The effect of one admitted publish node action.
async fn execute(
    pool: &SqlitePool,
    admission: Arc<dyn Admission>,
    action: &str,
    input: &[u8],
    now: i64,
) -> Result<Value, MeshApiError> {
    if input.len() > 1024 || input.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(MeshApiError::InvalidInput);
    }
    if action == LIST {
        let input = serde_json::from_slice(input).map_err(|_| MeshApiError::InvalidInput)?;
        return list(pool, admission.as_ref(), input).await;
    }
    let assigned = action == MARK;
    let Target { node } = serde_json::from_slice(input).map_err(|_| MeshApiError::InvalidInput)?;
    if !valid_selector(&node) {
        return Err(MeshApiError::InvalidInput);
    }
    let mut tx = infraternal_plugin_api::storage::begin_immediate(pool)
        .await
        .map_err(storage_sql_error)?;
    let person = match admission.person() {
        Some(person) => person.to_owned(),
        // The local operator's call runs even when the database could not record it (D400), and
        // then carries no account. The change is recorded for the owner, read here; only a server
        // without an owner has nobody to name.
        None => sqlx::query_scalar("SELECT id FROM users WHERE owner=1 ORDER BY id LIMIT 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_sql_error)?
            .ok_or(MeshApiError::NotPermitted)?,
    };
    let node = match resolve(&mut tx, &node).await {
        Ok(node) => node,
        // A role limited to some tags must not learn which names exist: for such a caller an
        // unknown or ambiguous name is refused exactly like a node outside the role.
        Err(error @ (MeshApiError::NotFound | MeshApiError::InvalidInput)) => {
            admission.check(&mut tx, &EveryNode).await?;
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    admission.name_target(node.node_id.to_string());
    let grant = NodeManager { node: node.node_id };
    admission.check(&mut tx, &grant).await?;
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
        let surface = admission.surface();
        let auditor = Auditor::admitted(person, surface == Surface::Local);
        let revision = route_api::bump(
            &mut tx,
            &auditor,
            action,
            &node.node_id.to_string(),
            now,
            json!({"node_id": node.node_id, "assigned": assigned, "via": surface.label()}),
        )
        .await?;
        reply["revision"] = json!(revision);
    }
    // Asked again at the end of the writer transaction, after every wait (D28).
    admission.check(&mut tx, &grant).await?;
    tx.commit().await.map_err(storage_sql_error)?;
    Ok(reply)
}

/// Page by stable node ID so renames and retries cannot duplicate a node. A caller who is not the
/// local operator, the owner or a holder of an unscoped role sees only the nodes whose every tag
/// their role covers.
async fn list(
    pool: &SqlitePool,
    admission: &dyn Admission,
    input: List,
) -> Result<Value, MeshApiError> {
    if input.after < 0 {
        return Err(MeshApiError::InvalidInput);
    }
    let mut tx = infraternal_plugin_api::storage::begin_immediate(pool)
        .await
        .map_err(storage_sql_error)?;
    let person = admission.person().unwrap_or_default();
    let every =
        admission.surface() == Surface::Local || manages_every_node(&mut tx, person).await?;
    let sql = node_details_sql!(
        "WHERE n.publish_assigned=1 AND n.id>? AND (? OR (EXISTS(SELECT 1 FROM mesh_tag_members AS t WHERE t.node_id=n.id) AND NOT EXISTS(SELECT 1 FROM mesh_tag_members AS t WHERE t.node_id=n.id AND t.tag_name NOT IN (SELECT ra.scope_tag FROM mesh_user_roles AS ur JOIN mesh_role_actions AS ra ON ra.role_name=ur.role_name WHERE ur.user_id=? AND ra.action='mesh.manage_nodes' AND ra.scope_tag IS NOT NULL)))) ORDER BY n.id LIMIT ?"
    );
    let mut publish_nodes: Vec<PublishNode> = sqlx::query_as(sql)
        .bind(server_is_rootful_linux())
        .bind(input.after)
        .bind(every)
        .bind(person)
        .bind(u32::try_from(PAGE_SIZE + 1).map_err(|_| MeshApiError::Storage)?)
        .fetch_all(&mut *tx)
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

/// Check the server's own Linux installation directly, without remote host evidence. Tests read it
/// to know which answer the server's own device gets on the machine they run on.
pub(crate) fn server_is_rootful_linux() -> bool {
    #[cfg(target_os = "linux")]
    {
        nix::unistd::Uid::effective().is_root()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}
