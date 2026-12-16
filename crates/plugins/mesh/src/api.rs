//! SQLite-backed Mesh inventory, named grants, action authorization, and change revisions [154,163,164,166,187].

use crate::diagnostics::{ActionDiagnostics, StorageDiagnostics, storage_error, storage_sql_error};
use infraternal_mesh::{
    model::{Node, NodeId, PublicKey},
    rules::{Arrow, Endpoint, RuleId, TrafficPolicy},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use tokio::sync::broadcast;

/// Groups equivalent endpoints for the full removal impact digest.
mod removal_classes;
/// Read-only changes to login and role access.
mod rule_impact;
/// Versioned Markdown attached to existing rules.
mod rule_notes;
/// Shared rule explanation, visibility and change review.
mod rule_review;
pub use rule_impact::LoginDraft as LoginRuleDraft;
pub use rule_notes::EditNote as RuleNoteEdit;
pub use rule_review::{Preview as RulePreview, RuleChange, RuleRef, validate_login_removal_review};

/// Pair count above which access actions summarize the review instead of printing an exact count.
const REVIEW_SUMMARY_PAIRS: usize = 1_000;

const MANAGE_NODES: &str = "mesh.manage_nodes";
const MANAGE_TAGS: &str = "mesh.manage_tags";
const MANAGE_GRANTS: &str = "mesh.manage_grants";
const MANAGE_ROLES: &str = "mesh.manage_roles";
const ROLE_ACTIONS: [&str; 4] = [MANAGE_NODES, MANAGE_TAGS, MANAGE_GRANTS, MANAGE_ROLES];
const NODE_LIVE_SECONDS: i64 = 30;
const CHANGE_BUFFER: usize = 256;
// Reserve room for snapshot keys, cursor, event envelope and mux/frame headers.
// Mesh frames share a socket with latency-sensitive terminal traffic [D11].
// Exact per-item JSON counting leaves 1 KiB for fixed snapshot/event/cursor and
// mux/frame envelopes, including maximum-width numeric identifiers.
/// Mesh work never occupies more than one 64 KiB shared-socket frame [11].
pub const MAX_MESH_FRAME_LEN: usize = 64 * 1024;
const PAGE_ITEM_BYTES: usize = MAX_MESH_FRAME_LEN - 1024;

/// A committed inventory change with the tag scopes needed to filter live invalidations.
#[derive(Clone, Debug)]
pub struct MeshChange {
    /// Monotonic database revision.
    pub revision: i64,
    /// `None` means instance-wide; an empty set is visible only to unscoped roles.
    pub scopes: Option<BTreeSet<String>>,
    /// Observation deadline hint; it re-arms a watch with no previously live nodes.
    pub liveness_deadline: Option<i64>,
}

/// A node combines mesh-core identity with control-plane liveness observations.
// The flags are independent facts that older viewers already read by name.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MeshNode {
    /// Policy and key identity shared with mesh-core.
    pub node: Node,
    /// Whether the last attached infraternal agent can safely rotate its mesh key.
    pub key_rotation_supported: bool,
    /// Whether the attached node can retire stale peers after a server authority restore.
    /// Unknown or unsupported epoch capability is reported as unsafe.
    pub restore_safe: bool,
    /// True when the last heartbeat is within the fixed live window.
    pub live: bool,
    /// Unix seconds of the last successful observation.
    pub last_seen: Option<i64>,
    /// Last measured round-trip time in microseconds.
    pub last_rtt_us: Option<u64>,
    /// How packets reach the node from the server while it is online, when the server's device shows it (#236).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<crate::presence::NodePath>,
    /// IPv6 is off on the node's mesh link, so it runs IPv4-only (#578, J1142): the mesh publishes no
    /// AAAA name for it and its peers install no IPv6 route to it. Absent while IPv6 works, and for a node
    /// that does not report its IPv6 state.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ipv4_only: bool,
    /// The node is a phone or tablet (a `device` host, #580): it takes part in the mesh but never
    /// runs the infraternal agent, so no screen offers a terminal on it. Absent for every other node.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub device: bool,
    /// The operator assigned the Publish role to this node. Runtime readiness is reported separately.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub publish_assigned: bool,
    /// Outside reachability of the node's own listeners (#705, J1856): one entry per checked
    /// listener, with its port, protocol and what an outside machine saw. Absent when none of the
    /// node's listeners is checked.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ingress: Vec<crate::ingress_check::Result>,
}

/// A tag and its stable node membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MeshTag {
    /// Canonical tag name used by mesh-core endpoints.
    pub name: String,
    /// Members sorted by stable mesh node ID.
    pub members: Vec<NodeId>,
}

/// A readable grant name attached to mesh-core's validated directional policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MeshGrant {
    /// Stable human-readable grant name, referenced by layout edges [180].
    pub name: String,
    /// Shared mesh-core arrow and traffic policy.
    pub arrow: Arrow,
}

/// The visible rule that grants reach between a person's own machines (D421/D425).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StarterRule {
    /// Reserved identity in the starter namespace.
    pub kind: &'static str,
    /// Whether both directions between a person's own machines are open.
    pub open: bool,
    /// Stable selector for the starter's owned machines.
    pub scope: &'static str,
}

/// The starter's write scope is the instance administrator, including notes.
pub(crate) async fn require_starter_admin(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
) -> Result<(), MeshApiError> {
    let admin: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL AND (owner=1 OR admin=1))",
    )
    .bind(actor)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sql_error)?;
    if admin {
        Ok(())
    } else {
        Err(MeshApiError::Denied)
    }
}

/// Bind a starter continuation to the replacement and listener policy.
pub(crate) fn starter_review_stamp(
    revision: u64,
    before: crate::configuration::AccessPolicy,
    next: crate::configuration::AccessPolicy,
    control: &TrafficPolicy,
) -> u64 {
    rule_impact::snapshot_stamp(&format!("{revision}:{before:?}:{next:?}:{control:?}"))
}

/// Read the starter from its existing persisted setting, in the rule snapshot.
async fn read_starter_rule(tx: &mut Transaction<'_, Sqlite>) -> Result<StarterRule, MeshApiError> {
    let policy = crate::settings::mesh_policy(tx).await?;
    Ok(StarterRule {
        kind: "starter",
        open: policy.default == crate::dataplane::DefaultPolicy::Allow,
        scope: "own_machines",
    })
}

/// Permission-filtered inventory returned by `mesh.list` and the first Mesh event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MeshSnapshot {
    /// Monotonic revision incremented atomically with each audited edit.
    pub revision: u64,
    /// The mesh-wide starter rule, visible without exposing member identities.
    pub starter_rule: StarterRule,
    /// Visible enrolled nodes.
    pub nodes: Vec<MeshNode>,
    /// Visible tags and members.
    pub tags: Vec<MeshTag>,
    /// Visible grants, keyed by stable readable name.
    pub grants: Vec<MeshGrant>,
    /// Continue a bounded wire snapshot; absent for a complete snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<MeshCursor>,
}

/// Position in a revision's permission-filtered nodes, tags, then grants.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MeshCursor {
    /// Revision whose ordered inventory is being paged.
    pub revision: u64,
    /// Number of previously delivered objects across the three arrays.
    pub offset: usize,
}

/// Optional filter accepted by `mesh.list` and Mesh subscriptions.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MeshFilter {
    /// Restrict the view to one authorized tag and its directly visible endpoints.
    pub tag: Option<String>,
    /// Continue a `mesh.list` page; subscriptions always begin without a cursor.
    pub cursor: Option<MeshCursor>,
}

/// Validated action request. Parsing is pure so fuzz targets exercise the same boundary as WebSocket calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshRequest {
    /// Owner-only edition fallback and reach-loss preview.
    Default(crate::settings::Request),
    /// Owner-only subnet route list, approval and revocation (D197 M3).
    Route(crate::route_api::Request),
    /// List the caller's permitted Mesh inventory.
    List(MeshFilter),
    /// Explain one visible rule.
    ExplainRule(RuleRef),
    /// Compare effective access under a proposed change.
    PreviewRule(RulePreview),
    /// Edit Markdown under the rule's current write scope.
    EditRuleNote(RuleNoteEdit),
    /// Enroll a host using its public key.
    EnrollNode(NodeEnroll),
    /// Update a node's last heartbeat and optional measured RTT.
    ObserveNode(NodeObservation),
    /// Change a stable node's readable hostname.
    RenameNode(NodeRename),
    /// Remove a node and grants that reference it.
    DeleteNode,
    /// Create an empty tag.
    CreateTag(NamedInput),
    /// Rename a tag and its endpoint and role-scope references atomically.
    RenameTag(RenameInput),
    /// Delete an unreferenced tag.
    DeleteTag(NamedInput),
    /// Add a node to a tag.
    AddMember(MembershipInput),
    /// Remove a node from a tag.
    RemoveMember(MembershipInput),
    /// Create a named, directional grant.
    CreateGrant(GrantCreate),
    /// Move one endpoint of an existing grant.
    MoveGrant(GrantMove),
    /// Delete a named grant.
    DeleteGrant(RuleRemoval),
    /// Rename a grant without changing its stable numeric identity.
    RenameGrant(RenameInput),
    /// Define or replace a custom action role.
    DefineRole(RoleDefinition),
    /// Assign an existing action role to an instance user.
    AssignRole(RoleAssignment),
}

/// Public node enrollment input. Private key material has no field or serialization path.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NodeEnroll {
    /// Canonical single-label host name.
    pub name: String,
    /// Public `WireGuard` key only.
    pub public_key: [u8; 32],
    /// The remote host this key belongs to, explicitly authorized by node management. Required:
    /// a key that belongs to no host would be a peer nobody can name or remove with its
    /// machine (#722).
    pub host_id: String,
}

/// Node liveness observation supplied by the control-plane integration.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NodeObservation {
    /// Stable mesh node identity.
    pub node_id: u64,
    /// Last measured round-trip time, when available.
    pub last_rtt_us: Option<u64>,
}

/// Stable node rename input.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NodeRename {
    /// Stable mesh node identity.
    pub node_id: u64,
    /// New canonical single-label hostname.
    pub name: String,
}

/// A canonical name input used by tag creation and grant deletion.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NamedInput {
    /// Canonical object name.
    pub name: String,
}

/// Delete a network rule using the completed impact review.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleRemoval {
    /// Current name of the rule selected for removal.
    pub name: String,
    /// Opaque browser review receipt.
    pub review: Option<String>,
}

/// Rename an existing tag or grant.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RenameInput {
    /// Existing canonical name.
    pub name: String,
    /// New canonical name.
    pub new_name: String,
}

/// Stable node ID used by deletion requests.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NodeIdInput {
    /// Stable mesh node identity.
    pub node_id: u64,
}

/// Keeps the host runtime's Mesh generation alive through commit and publication.
pub type MeshDeletionCommit<'a> = infraternal_plugin_api::Operation<
    'a,
    Result<Option<tokio::sync::RwLockReadGuard<'a, ()>>, MeshApiError>,
>;

/// Rechecks the exact tap in the transaction that removes a Mesh member.
pub trait MeshDeletionApproval: Send + Sync {
    /// Return the immutable target and account named by the approval.
    fn target(&self) -> (&str, &MeshDeletionTarget);
    /// Fence retirement at commit. Deployments without a switchable runtime need no fence.
    fn commit_guard(&self) -> MeshDeletionCommit<'_> {
        Box::pin(async { Ok(None) })
    }
    /// Recheck live authority and write the approval receipt under the writer lock.
    fn authorize<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        now: i64,
    ) -> infraternal_plugin_api::Operation<'a, Result<(), MeshApiError>>;
}

/// Resolved deletion target. The fingerprint prevents ID reuse from changing the target.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct MeshDeletionTarget {
    /// Mesh registry ID.
    pub node: u64,
    /// Reviewed member label.
    pub name: String,
    /// Number of rules that this removal will delete.
    pub dependent_grants: i64,
    /// The member's public identity at review time.
    pub public_key: Vec<u8>,
}

/// The node-management grant applied to this exact member.
pub struct ManageMeshMember(pub u64);

impl infraternal_plugin_api::authority::Grant for ManageMeshMember {
    /// Read current Mesh management roles and the member's tag scopes.
    fn held<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        person: &'a str,
    ) -> infraternal_plugin_api::Operation<
        'a,
        Result<bool, infraternal_plugin_api::authority::Refusal>,
    > {
        use infraternal_plugin_api::authority::Refusal;
        Box::pin(async move {
            match mesh_deletion_target(tx, person, self.0).await {
                Ok(_) => Ok(true),
                Err(MeshApiError::Denied | MeshApiError::NotFound | MeshApiError::InvalidInput) => {
                    Ok(false)
                }
                Err(_) => Err(Refusal::Unavailable),
            }
        })
    }
}

/// Read the exact member label and check the tag scopes under the caller's transaction.
async fn mesh_deletion_target(
    tx: &mut Transaction<'static, Sqlite>,
    actor: &str,
    node: u64,
) -> Result<(i64, MeshDeletionTarget, Vec<String>), MeshApiError> {
    let id = node_id(node)?;
    let scopes = endpoint_scopes(tx, &Endpoint::Node(NodeId(node))).await?;
    authorize(tx, actor, MANAGE_NODES, &require_each_scope(&scopes)).await?;
    // The server node is the server's own device, by the server agent mark (#1116).
    let row: Option<(String, bool, Vec<u8>, i64)> = sqlx::query_as(concat!(
        "SELECT name,COALESCE(unhex(dataplane_host,'-')=",
        infraternal_plugin_api::marked_server_device_sql!(),
        ",0),public_key,
            (SELECT count(*) FROM mesh_grants
             WHERE (from_kind='node' AND from_value=CAST(mesh_nodes.id AS TEXT))
                OR (to_kind='node' AND to_value=CAST(mesh_nodes.id AS TEXT)))
         FROM mesh_nodes WHERE id=?"
    ))
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sql_error)?;
    let (name, server, public_key, dependent_grants) = row.ok_or(MeshApiError::NotFound)?;
    if server {
        return Err(MeshApiError::Denied);
    }
    Ok((
        id,
        MeshDeletionTarget {
            node,
            name,
            dependent_grants,
            public_key,
        },
        scopes,
    ))
}

/// Tag membership edit input.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MembershipInput {
    /// Tag name.
    pub tag: String,
    /// Stable mesh node identity.
    pub node_id: u64,
}

/// New grant input. Missing `ports` means unrestricted traffic as specified by D164.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantCreate {
    /// Stable readable name referenced by the canvas document.
    pub name: String,
    /// Initiating endpoint.
    pub from: Endpoint,
    /// Destination endpoint.
    pub to: Endpoint,
    /// Permit initiation in both directions when true.
    pub both_ways: bool,
    /// Optional narrowed TCP/UDP policy; omission grants all ports, explicit null is refused.
    #[serde(default, deserialize_with = "deserialize_provided")]
    pub ports: Option<TrafficPolicy>,
}

/// A provided policy or scope must be typed. Only field absence uses Serde's
/// default; explicit null cannot acquire omission's unrestricted authority.
fn deserialize_provided<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Which end of a named grant should move.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EndpointSide {
    /// Change the initiating endpoint.
    From,
    /// Change the destination endpoint.
    To,
}

/// Move one endpoint while keeping the grant's identity and traffic policy.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantMove {
    /// Existing grant name.
    pub name: String,
    /// Endpoint side to change.
    pub side: EndpointSide,
    /// New node or tag endpoint.
    pub endpoint: Endpoint,
}

/// Replace a role's allowed actions and optional tag scope.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoleDefinition {
    /// Canonical role name.
    pub name: String,
    /// Granular actions granted by this role.
    pub actions: BTreeSet<String>,
    /// Omitted means instance-wide; provided names restrict every action. Null is refused.
    #[serde(default, deserialize_with = "deserialize_provided")]
    pub scopes: Option<BTreeSet<String>>,
}

/// Assign an existing custom role to a user account.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoleAssignment {
    /// Existing instance user ID.
    pub user_id: String,
    /// Existing role name.
    pub role: String,
}

/// Sanitized failures shared by the WebSocket and direct service API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshApiError {
    /// Unknown action, malformed JSON, or invalid field values.
    InvalidInput,
    /// The caller lacks the required role action or scope.
    Denied,
    /// A governed action was refused: the one sentence every surface says for that (#686).
    NotPermitted,
    /// Destructive browser authority expired before commit [28].
    FreshRequired,
    /// A governed call needs a sign-in step from the action route.
    Challenge(infraternal_plugin_api::authority::Challenge),
    /// A referenced object is absent or hidden from this caller.
    NotFound,
    /// A unique name, key, or nonempty-tag invariant would be violated.
    Conflict,
    /// The name belongs to the server's node: `server`, or the server's own name (#236).
    Reserved,
    /// The selected node does not meet the current Publish role rules.
    PublishIneligible,
    /// SQLite or serialization failed; details are intentionally not exposed.
    Storage,
}

impl From<infraternal_plugin_api::authority::Refusal> for MeshApiError {
    /// Translate the governed refusal to the Mesh action reply.
    fn from(refusal: infraternal_plugin_api::authority::Refusal) -> Self {
        use infraternal_plugin_api::authority::Refusal;
        match refusal {
            Refusal::Challenge(challenge) => Self::Challenge(challenge),
            Refusal::NotPermitted => Self::NotPermitted,
            Refusal::Unavailable => Self::Storage,
        }
    }
}

impl infraternal_plugin_api::authority::AuditReason for MeshApiError {
    fn reason(&self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid input",
            Self::Denied => "forbidden",
            Self::NotPermitted => "not permitted",
            Self::FreshRequired => infraternal_plugin_api::CONFIRM_AGAIN,
            Self::Challenge(challenge) => challenge.message(),
            Self::NotFound => "not found",
            Self::Conflict => "conflict",
            Self::Reserved => "reserved for the server",
            Self::PublishIneligible => "publish node ineligible",
            Self::Storage => "mesh unavailable",
        }
    }
}

impl MeshApiError {
    /// Return a stable generic wire error without including inputs, SQL, or secret state.
    #[must_use]
    pub const fn wire_error(self) -> &'static [u8] {
        match self {
            Self::InvalidInput => br#"{"error":"invalid input"}"#,
            Self::FreshRequired
            | Self::Challenge(infraternal_plugin_api::authority::Challenge::RENEW_ADMIN_WINDOW) => {
                br#"{"error":"confirm with your passkey again"}"#
            }
            Self::Challenge(_) => br#"{"error":"approval needed"}"#,
            Self::Denied => br#"{"error":"forbidden"}"#,
            Self::NotPermitted => br#"{"error":"not permitted"}"#,
            Self::NotFound => br#"{"error":"not found"}"#,
            Self::Conflict => br#"{"error":"conflict"}"#,
            Self::Reserved => br#"{"error":"reserved for the server"}"#,
            Self::PublishIneligible => br#"{"error":"publish node ineligible"}"#,
            Self::Storage => br#"{"error":"mesh unavailable"}"#,
        }
    }
}

/// Parse a public mesh action and reject unknown fields before any database work.
///
/// # Errors
/// Returns `InvalidInput` for unknown actions, malformed JSON, or an invalid mesh policy.
pub fn parse_action(action: &str, input: &[u8]) -> Result<MeshRequest, MeshApiError> {
    let request = match action {
        "mesh.default.get"
        | "mesh.default.preview"
        | "mesh.default.set"
        | "mesh.rotation.get"
        | "mesh.rotation.interval.set" => {
            MeshRequest::Default(crate::settings::parse_action(action, input)?)
        }
        crate::route_api::LIST
        | crate::route_api::APPROVE
        | crate::route_api::REVOKE
        | crate::route_api::DECLINE => {
            MeshRequest::Route(crate::route_api::parse_action(action, input)?)
        }
        "mesh.rule.explain" => MeshRequest::ExplainRule(parse(input)?),
        "mesh.rule.note.edit" => MeshRequest::EditRuleNote(parse(input)?),
        "mesh.rule.preview" => MeshRequest::PreviewRule(parse(input)?),
        "mesh.list" => MeshRequest::List(parse(input)?),
        "mesh.node.enroll" => MeshRequest::EnrollNode(parse(input)?),
        "mesh.node.observe" => MeshRequest::ObserveNode(parse(input)?),
        "mesh.node.rename" => MeshRequest::RenameNode(parse(input)?),
        "mesh.node.delete" => {
            let input: NodeIdInput = parse(input)?;
            node_id(input.node_id)?;
            MeshRequest::DeleteNode
        }
        "mesh.tag.create" => MeshRequest::CreateTag(parse(input)?),
        "mesh.tag.rename" => MeshRequest::RenameTag(parse(input)?),
        "mesh.tag.delete" => MeshRequest::DeleteTag(parse(input)?),
        "mesh.tag.member.add" => MeshRequest::AddMember(parse(input)?),
        "mesh.tag.member.remove" => MeshRequest::RemoveMember(parse(input)?),
        "mesh.grant.create" => MeshRequest::CreateGrant(parse(input)?),
        "mesh.grant.move" => MeshRequest::MoveGrant(parse(input)?),
        "mesh.grant.delete" => MeshRequest::DeleteGrant(parse(input)?),
        "mesh.grant.rename" => MeshRequest::RenameGrant(parse(input)?),
        "mesh.role.define" => MeshRequest::DefineRole(parse(input)?),
        "mesh.role.assign" => MeshRequest::AssignRole(parse(input)?),
        _ => return Err(MeshApiError::InvalidInput),
    };
    match &request {
        MeshRequest::Default(_) | MeshRequest::Route(_) | MeshRequest::DeleteNode => {}
        MeshRequest::ExplainRule(rule) => rule.validate()?,
        MeshRequest::PreviewRule(preview) => preview.validate()?,
        MeshRequest::EditRuleNote(note) => note.validate()?,
        MeshRequest::List(filter) => {
            if filter
                .cursor
                .is_some_and(|cursor| cursor.offset == 0 || i64::try_from(cursor.revision).is_err())
            {
                return Err(MeshApiError::InvalidInput);
            }
            if let Some(tag) = &filter.tag {
                validate_name(tag)?;
            }
        }
        MeshRequest::EnrollNode(input) => {
            validate_host(&input.name)?;
            if input.public_key == [0; 32] {
                return Err(MeshApiError::InvalidInput);
            }
            let host = &input.host_id;
            let id = uuid::Uuid::parse_str(host).map_err(|_| MeshApiError::InvalidInput)?;
            if id.to_string() != *host {
                return Err(MeshApiError::InvalidInput);
            }
        }
        MeshRequest::ObserveNode(input) => {
            node_id(input.node_id)?;
            if input
                .last_rtt_us
                .is_some_and(|rtt| i64::try_from(rtt).is_err())
            {
                return Err(MeshApiError::InvalidInput);
            }
        }
        MeshRequest::RenameNode(input) => {
            node_id(input.node_id)?;
            validate_host(&input.name)?;
        }
        MeshRequest::CreateTag(input) | MeshRequest::DeleteTag(input) => {
            validate_name(&input.name)?;
        }
        MeshRequest::DeleteGrant(input) => {
            validate_name(&input.name)?;
            if input
                .review
                .as_ref()
                .is_some_and(|review| review.len() > 36)
            {
                return Err(MeshApiError::InvalidInput);
            }
        }
        MeshRequest::RenameTag(input) | MeshRequest::RenameGrant(input) => {
            validate_name(&input.name)?;
            validate_name(&input.new_name)?;
        }
        MeshRequest::AddMember(input) | MeshRequest::RemoveMember(input) => {
            validate_name(&input.tag)?;
            node_id(input.node_id)?;
        }
        MeshRequest::CreateGrant(input) => {
            validate_name(&input.name)?;
            let arrow = rule_review::draft_arrow(input);
            arrow.validate().map_err(|_| MeshApiError::InvalidInput)?;
            validate_endpoint_shape(&arrow.from)?;
            validate_endpoint_shape(&arrow.to)?;
        }
        MeshRequest::MoveGrant(input) => {
            validate_name(&input.name)?;
            validate_endpoint_shape(&input.endpoint)?;
        }
        MeshRequest::DefineRole(input) => {
            validate_name(&input.name)?;
            if input.actions.is_empty()
                || input
                    .actions
                    .iter()
                    .any(|action| !ROLE_ACTIONS.contains(&action.as_str()))
                || input.scopes.as_ref().is_some_and(BTreeSet::is_empty)
                || (input.actions.contains(MANAGE_ROLES) && input.scopes.is_some())
            {
                return Err(MeshApiError::InvalidInput);
            }
            if let Some(scopes) = &input.scopes {
                for scope in scopes {
                    validate_name(scope)?;
                }
            }
        }
        MeshRequest::AssignRole(input) => {
            validate_name(&input.role)?;
            if input.user_id.is_empty()
                || input.user_id.len() > 128
                || input.user_id.chars().any(char::is_control)
            {
                return Err(MeshApiError::InvalidInput);
            }
        }
    }
    Ok(request)
}

fn parse<T: for<'de> Deserialize<'de>>(input: &[u8]) -> Result<T, MeshApiError> {
    serde_json::from_slice(input).map_err(|_| MeshApiError::InvalidInput)
}

/// Refuse an endpoint that cannot be stored: a node or network id that is not a positive database id, an invalid tag name, or a user (stage 2).
fn validate_endpoint_shape(endpoint: &Endpoint) -> Result<(), MeshApiError> {
    match endpoint {
        Endpoint::Node(id) => i64::try_from(id.0)
            .ok()
            .filter(|id| *id > 0)
            .map(|_| ())
            .ok_or(MeshApiError::InvalidInput),
        Endpoint::Tag(name) => validate_name(name),
        Endpoint::Network(id) => i64::try_from(id.0)
            .ok()
            .filter(|id| *id > 0)
            .map(|_| ())
            .ok_or(MeshApiError::InvalidInput),
        Endpoint::User(_) => Err(MeshApiError::InvalidInput),
    }
}

fn validate_name(name: &str) -> Result<(), MeshApiError> {
    if name.is_empty()
        || name.len() > 63
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || name.starts_with('-')
        || name.ends_with('-')
    {
        return Err(MeshApiError::InvalidInput);
    }
    Ok(())
}

pub(crate) fn validate_host(name: &str) -> Result<(), MeshApiError> {
    validate_name(name)
}

fn node_id(id: u64) -> Result<i64, MeshApiError> {
    i64::try_from(id)
        .ok()
        .filter(|id| *id > 0)
        .ok_or(MeshApiError::InvalidInput)
}

/// Shared server service. Change notifications carry only a revision, so authorization is reapplied per viewer.
#[derive(Clone)]
pub struct MeshService {
    pool: SqlitePool,
    updates: broadcast::Sender<MeshChange>,
    // Runtime liveness from the server's own device; never persisted (presence.rs, #236).
    presence: std::sync::Arc<crate::presence::Presence>,
    // The channel of the server node while it holds a delivered mesh configuration; presence polls
    // that channel only then (#562). The server node is the server's own device (#1116).
    server_configured: std::sync::Arc<tokio::sync::watch::Sender<Option<String>>>,
    /// The address devices reach the server's computer at, as the server is configured to be
    /// reached (its enrollment endpoint), when the server knows one (#1116).
    server_address: std::sync::Arc<tokio::sync::watch::Sender<Option<std::net::IpAddr>>>,
    // Rotation drivers sleep until a deadline and wake only when a peer applies a view.
    rotation_updates: tokio::sync::watch::Sender<u64>,
    // The relay the server's own node serves, once it reported a bound port (D402 Q2, Q4).
    server_relay: std::sync::Arc<tokio::sync::watch::Sender<Option<crate::relay_list::RelayEntry>>>,
    /// One admitted receipt finalizer per service; waiting workers remain cancelable.
    receipt_finalizer: std::sync::Arc<tokio::sync::Semaphore>,
    /// Request-local socket session that owns review receipts, including actions without a fresh tap.
    review_session: Option<String>,
    /// Request-local socket session and shared admin window for actions that require a fresh tap.
    fresh_authority: Option<(String, infraternal_plugin_api::AdminWindow)>,
    store: crate::store::Store,
    /// Outside reachability checks of infraternal's own listeners; runtime only (#705, J1856).
    ingress: crate::ingress_check::IngressChecks,
    invalid_hosts: crate::diagnostics::InvalidHosts,
    list_diagnostics: StorageDiagnostics,
    action_diagnostics: ActionDiagnostics,
    change_diagnostics: StorageDiagnostics,
    deadline_diagnostics: StorageDiagnostics,
}

/// The local control action that reads which device is the server's own (#1116); see
/// [`MeshService::server_device_status`].
pub const SERVER_DEVICE_ACTION: &str = "mesh.server_device";

impl MeshService {
    /// Bind the API to the server's migrated SQLite pool.
    #[must_use]
    pub fn new(pool: SqlitePool) -> Self {
        Self::with_store(pool.clone(), crate::store::Store::new(pool))
    }

    /// Bind the API and coordinator snapshots to the server's configured public origin.
    #[must_use]
    pub fn with_public_origin(pool: SqlitePool, public_origin: &str) -> Self {
        let mut service = Self::with_store(
            pool.clone(),
            crate::store::Store::with_public_origin(pool, public_origin),
        );
        service.ingress = crate::ingress_check::IngressChecks::new(public_origin);
        service
    }

    /// Build a service with a different authority epoch to model another server process in tests.
    #[cfg(test)]
    pub(crate) fn with_authority_epoch_for_test(
        pool: SqlitePool,
        authority_epoch: std::sync::Arc<str>,
    ) -> Self {
        let store =
            crate::store::Store::with_authority_epoch_for_test(pool.clone(), authority_epoch);
        Self::with_store(pool, store)
    }

    /// Build the service around an already opened store, with a fresh change broadcast.
    fn with_store(pool: SqlitePool, store: crate::store::Store) -> Self {
        let (updates, _) = broadcast::channel(CHANGE_BUFFER);
        Self {
            store,
            pool,
            updates,
            ingress: crate::ingress_check::IngressChecks::default(),
            presence: std::sync::Arc::default(),
            server_configured: std::sync::Arc::new(tokio::sync::watch::Sender::new(None)),
            server_address: std::sync::Arc::new(tokio::sync::watch::Sender::new(None)),
            rotation_updates: tokio::sync::watch::Sender::new(0),
            server_relay: std::sync::Arc::new(tokio::sync::watch::Sender::new(None)),
            receipt_finalizer: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            review_session: None,
            fresh_authority: None,
            invalid_hosts: crate::diagnostics::InvalidHosts::default(),
            list_diagnostics: StorageDiagnostics::new("mesh.list"),
            action_diagnostics: ActionDiagnostics::default(),
            change_diagnostics: StorageDiagnostics::new("mesh.watch.access"),
            deadline_diagnostics: StorageDiagnostics::new("mesh.watch.deadline"),
        }
    }

    /// Reuse one revision cache for previews and all node workers.
    #[must_use]
    pub fn dataplane(&self) -> crate::store::Store {
        self.store.clone()
    }

    /// Run a subnet-route action for root or the server's account on the server machine (D400):
    /// owner authority without a passkey, for `infraternal server mesh routes`. Every other caller
    /// goes through [`Self::execute`] with a signed-in owner and a fresh passkey.
    /// # Errors
    /// The same sanitized errors as [`Self::execute`].
    pub async fn execute_local_route(
        &self,
        action: &str,
        input: &[u8],
        now: i64,
    ) -> Result<Value, MeshApiError> {
        let request = crate::route_api::parse_action(action, input)?;
        let settings = self.store.mesh_settings().await?;
        let value = crate::route_api::execute(
            &self.pool,
            &settings,
            crate::route_api::Actor::Local,
            request,
            now,
        )
        .await?;
        if value.get("revision").is_some() {
            self.invalidate_dataplane().await;
        }
        Ok(value)
    }

    /// Which device is the server's own, for `infraternal server mesh status` on the server
    /// computer (#1116), read from the coordinator's store under every
    /// [`infraternal_plugin_api::marked_server_device_sql!`] condition: `{"state":"added",
    /// "name", "public_key_fingerprint"}` once that device's node is in the mesh, or
    /// `{"state":"waiting"}` until then. Read-only, local callers only ([`SERVER_DEVICE_ACTION`]).
    /// # Errors
    /// Storage failures, sanitized.
    pub async fn server_device_status(&self) -> Result<Value, MeshApiError> {
        use base64::Engine as _;
        use sha2::Digest as _;
        let node: Option<(String, Vec<u8>)> = sqlx::query_as(concat!(
            "SELECT name,public_key FROM mesh_nodes WHERE unhex(dataplane_host,'-')=",
            infraternal_plugin_api::marked_server_device_sql!()
        ))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sql_error)?;
        Ok(node.map_or_else(
            || serde_json::json!({"state":"waiting"}),
            |(name, key)| {
                let fingerprint = base64::engine::general_purpose::STANDARD_NO_PAD
                    .encode(sha2::Sha256::digest(&key));
                serde_json::json!({
                    "state": "added",
                    "name": name,
                    "public_key_fingerprint": format!("SHA256:{fingerprint}"),
                })
            },
        ))
    }

    /// Run a publish node assignment action for the caller `host` admits, from any surface
    /// (D318, D410), and notify readers after commit.
    ///
    /// # Errors
    /// Refuses a caller the check does not admit or who does not cover the node, invalid inputs,
    /// unknown or ineligible nodes, and failed storage.
    pub async fn publish_assignment(
        &self,
        host: &dyn infraternal_plugin_api::SocketHost,
        action: &str,
        input: &[u8],
        now: i64,
    ) -> Result<Value, MeshApiError> {
        let value = crate::publish_node_api::run(&self.pool, host, action, input, now).await?;
        if value.get("revision").is_some() {
            self.invalidate_dataplane().await;
        }
        Ok(value)
    }

    /// Publish a committed configuration change to its live mesh consumers.
    pub async fn invalidate_dataplane(&self) {
        if let Ok(revision) =
            sqlx::query_scalar::<_, i64>("SELECT revision FROM mesh_state WHERE singleton=1")
                .fetch_one(&self.pool)
                .await
        {
            let _ = self.updates.send(MeshChange {
                revision,
                scopes: None,
                liveness_deadline: None,
            });
        }
    }

    /// Rename an attached node from newly retained host inventory and notify live Mesh viewers after commit.
    pub async fn refresh_host_name(&self, host: &str) -> bool {
        if self.store.refresh_host_name(host).await != Ok(true) {
            return false;
        }
        self.invalidate_dataplane().await;
        true
    }

    /// Bind access previews and write checks to the same authenticated socket session.
    #[must_use]
    pub fn with_review_session(&self, token_hash: String) -> Self {
        let mut service = self.clone();
        service.review_session = Some(token_hash);
        service
    }

    /// Bind the browser's admin-window authority to the transaction that commits the edit.
    /// Direct service callers remain responsible for authenticating their adapter.
    #[must_use]
    pub fn with_fresh_authority(
        &self,
        token_hash: String,
        window: infraternal_plugin_api::AdminWindow,
    ) -> Self {
        let mut request = self.clone();
        request.fresh_authority = Some((token_hash, window));
        request
    }

    #[cfg(test)]
    pub(crate) fn pool_for_tests(&self) -> SqlitePool {
        self.pool.clone()
    }

    /// Install the server's current reading of who is online; watchers wake only when it changed (#236).
    pub fn set_presence(&self, live: crate::presence::Live) {
        self.presence.replace(live);
    }

    /// Say whether the node on `channel` is the server node and holds a delivered mesh configuration.
    /// Every node worker calls this, so presence polls the server node's channel only while the mesh
    /// has something to report (#562). The server node is the server computer's own device, by the
    /// server agent mark (#1116); `false` clears the state only if `channel` held it, so a worker that
    /// lost the role never clears the new server's. Watchers wake only on a change.
    pub fn set_server_configured(&self, channel: &str, configured: bool) {
        self.server_configured.send_if_modified(|current| {
            if configured {
                if current.as_deref() == Some(channel) {
                    return false;
                }
                *current = Some(channel.to_owned());
                true
            } else if current.as_deref() == Some(channel) {
                *current = None;
                true
            } else {
                false
            }
        });
    }

    /// Record the address devices reach the server's computer at (#1116): the server's configured
    /// enrollment endpoint, which the relay host's channel carries. An unspecified address clears
    /// it. The server node's worker falls back to it when the server's own device connects from
    /// an address no other device can reach (see `node_coordination`).
    pub fn set_server_address(&self, address: std::net::IpAddr) {
        let address = (!address.is_unspecified()).then_some(address);
        self.server_address.send_if_modified(|current| {
            let changed = *current != address;
            *current = address;
            changed
        });
    }

    /// The address devices reach the server's computer at, if the server has one configured.
    #[must_use]
    pub fn server_address(&self) -> Option<std::net::IpAddr> {
        *self.server_address.borrow()
    }

    /// Record the relay the server's own node serves (`None` once it stopped), so every other
    /// node's worker pushes it in that node's relay list (D402 Q2). Watchers wake only on a change.
    pub fn set_server_relay(&self, relay: Option<crate::relay_list::RelayEntry>) {
        self.server_relay.send_if_modified(|current| {
            let changed = *current != relay;
            if changed {
                *current = relay;
            }
            changed
        });
    }

    /// The relay the server's own node serves now, if any.
    #[must_use]
    pub fn server_relay(&self) -> Option<crate::relay_list::RelayEntry> {
        self.server_relay.borrow().clone()
    }

    /// Watch the relay the server's own node serves.
    #[must_use]
    pub fn subscribe_server_relay(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<crate::relay_list::RelayEntry>> {
        self.server_relay.subscribe()
    }

    /// Watch which channel carries the server node while it holds a mesh configuration (#562, #1116).
    #[must_use]
    pub fn subscribe_server_configured(&self) -> tokio::sync::watch::Receiver<Option<String>> {
        self.server_configured.subscribe()
    }

    /// The coordinator's outside reachability checker (#705, J1856). Node workers report their
    /// listeners to it; `mesh.list` shows its results.
    #[must_use]
    pub fn ingress(&self) -> &crate::ingress_check::IngressChecks {
        &self.ingress
    }

    /// Watch presence transitions. They advance no revision; socket.rs resyncs only viewers who see a change.
    #[must_use]
    pub fn subscribe_presence(
        &self,
    ) -> tokio::sync::watch::Receiver<std::sync::Arc<crate::presence::Live>> {
        self.presence.subscribe()
    }

    /// Commit and publish a receipt independently of the replaceable node worker.
    /// Admission waits fairly and is cancelable. After admission, the owned task
    /// retains the service and its sole permit through commit and publication,
    /// even if the caller drops its join handle. No queued tasks are spawned.
    /// SQLite already serializes receipt writes; one task also bounds abandoned
    /// finalizers across channel replacements. Waiters stay in the node workers.
    pub(crate) async fn finalize_applied(
        &self,
        node: NodeId,
        revision: u64,
    ) -> Result<(), MeshApiError> {
        let permit = self
            .receipt_finalizer
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| MeshApiError::Storage)?;
        let service = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if service.store.acknowledge_applied(node, revision).await? {
                service.publish_rotation_progress();
            }
            Ok(())
        })
        .await
        .map_err(|_| MeshApiError::Storage)?
    }

    /// Publish only a durable advancement; unchanged receipts must never wake drivers.
    fn publish_rotation_progress(&self) {
        self.rotation_updates
            .send_modify(|version| *version = version.wrapping_add(1));
    }

    /// Model a completed publication and the publishing worker's following read.
    /// Mark the publishing worker caught up before its next driver pass, so it never
    /// wakes itself. Concurrent progress consumed here is safe: that pass reads the
    /// current durable receipts; progress arriving during the pass remains unseen.
    #[cfg(test)]
    pub(crate) fn rotation_applied(&self, own_progress: &mut tokio::sync::watch::Receiver<u64>) {
        self.publish_rotation_progress();
        own_progress.borrow_and_update();
    }

    /// Subscribe to coalesced applied-view progress without a polling timer.
    #[must_use]
    pub(crate) fn subscribe_rotation_progress(&self) -> tokio::sync::watch::Receiver<u64> {
        self.rotation_updates.subscribe()
    }

    /// Subscribe to post-commit revision invalidations; a lagging reader should reload its filtered list.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<MeshChange> {
        self.updates.subscribe()
    }

    /// Check whether a committed change intersects the caller's current Mesh view permissions.
    ///
    /// # Errors
    /// Returns an authorization or storage error if the caller can no longer hold this view.
    pub async fn can_view_change(
        &self,
        actor: &str,
        filter: &MeshFilter,
        change: &MeshChange,
    ) -> Result<bool, MeshApiError> {
        self.change_diagnostics
            .run(async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|error| map_sql_error(error))?;
                if let Some(tag) = &filter.tag {
                    validate_name(tag)?;
                    if sqlx::query("SELECT 1 FROM mesh_tags WHERE name=?")
                        .bind(tag)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|error| map_sql_error(error))?
                        .is_none()
                    {
                        return Err(MeshApiError::NotFound);
                    }
                }
                let access = view_access(&mut tx, actor).await?;
                if let Some(tag) = &filter.tag
                    && !access.all
                    && !access.tags.contains(tag)
                {
                    return Err(MeshApiError::Denied);
                }
                let Some(changed_tags) = &change.scopes else {
                    return Ok(true);
                };
                // Global permission authorizes a filter; it never widens that filter.
                // Scope every tag-specific invalidation to the requested view [D154, D187].
                if let Some(tag) = &filter.tag {
                    Ok(changed_tags.contains(tag))
                } else if access.all {
                    Ok(true)
                } else {
                    Ok(access.tags.iter().any(|tag| changed_tags.contains(tag)))
                }
            })
            .await
    }

    /// Find the next visible expiry without copying or paging inventory.
    ///
    /// # Errors
    /// Refuses lost view authority or storage failure while rearming a watch.
    pub async fn watch_deadline(
        &self,
        actor: &str,
        filter: &MeshFilter,
        now: i64,
    ) -> Result<Option<i64>, MeshApiError> {
        self.deadline_diagnostics.run(async {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|error| map_sql_error(error))?;
            let access = view_access(&mut tx, actor).await?;
            let all = access.all && filter.tag.is_none();
            let tags = if let Some(tag) = &filter.tag {
                if !access.all && !access.tags.contains(tag) {
                    return Err(MeshApiError::Denied);
                }
                BTreeSet::from([tag.clone()])
            } else {
                access.tags
            };
            let tags = serde_json::to_string(&tags)
                .map_err(|_| storage_error("watch tag serialization failed"))?;
            // Match the complete view, including nodes beyond the first wire page.
            // Inclusive liveness ends at last_seen + 31, exactly as snapshots do.
            sqlx::query_scalar("SELECT MIN(n.last_seen) FROM mesh_nodes AS n WHERE n.last_seen BETWEEN ? AND ? AND (? OR EXISTS(SELECT 1 FROM mesh_tag_members AS m WHERE m.node_id=n.id AND m.tag_name IN (SELECT value FROM json_each(?))))")
                .bind(now.saturating_sub(NODE_LIVE_SECONDS))
                .bind(now)
                .bind(all)
                .bind(tags)
                .fetch_one(&mut *tx)
                .await
                .map(|seen: Option<i64>| seen.and_then(|seen| seen.checked_add(NODE_LIVE_SECONDS + 1)))
                .map_err(|error| map_sql_error(error))
        }).await
    }

    /// Execute a validated action for an authenticated account.
    ///
    /// # Errors
    /// Returns sanitized input, authorization, absence, conflict, or storage errors.
    pub async fn execute(
        &self,
        actor: &str,
        action: &str,
        input: &[u8],
        now: i64,
    ) -> Result<Value, MeshApiError> {
        // Direct reads and action-adapted reads share one outage counter.
        let request = parse_action(action, input)?;
        let diagnostics = if action == "mesh.list" {
            self.list_diagnostics.clone()
        } else {
            self.action_diagnostics.for_action(action)
        };
        diagnostics
            .run(self.execute_request(actor, action, input, now, request))
            .await
    }

    /// Keep one parsed dispatch inside the entry point's diagnostic scope.
    async fn execute_request(
        &self,
        actor: &str,
        action: &str,
        input: &[u8],
        now: i64,
        request: MeshRequest,
    ) -> Result<Value, MeshApiError> {
        match request {
            MeshRequest::Route(request) => {
                let settings = self.store.mesh_settings().await?;
                let value = crate::route_api::execute(
                    &self.pool,
                    &settings,
                    crate::route_api::Actor::User {
                        id: actor,
                        fresh: self
                            .fresh_authority
                            .as_ref()
                            .map(|(hash, window)| (hash.as_str(), window)),
                    },
                    request,
                    now,
                )
                .await?;
                if value.get("revision").is_some() {
                    self.invalidate_dataplane().await;
                }
                Ok(value)
            }
            MeshRequest::Default(_) => {
                let value = crate::settings::execute(
                    &self.pool,
                    &self.store,
                    actor,
                    action,
                    input,
                    now,
                    self.fresh_authority
                        .as_ref()
                        .map(|(hash, window)| (hash.as_str(), window)),
                    self.review_session.as_deref(),
                )
                .await?;
                if action == "mesh.default.set" || action == "mesh.rotation.interval.set" {
                    self.invalidate_dataplane().await;
                }
                Ok(value)
            }
            MeshRequest::EditRuleNote(note) => self.edit_rule_note(actor, &note, now).await,
            MeshRequest::ExplainRule(rule) => self.explain_access_rule(actor, &rule, now).await,
            MeshRequest::PreviewRule(preview) => {
                self.preview_access_rule(actor, preview, now).await
            }
            MeshRequest::List(filter) => {
                Ok(serde_json::to_value(self.list(actor, filter, now).await?)
                    .map_err(|_| storage_error("snapshot serialization failed"))?)
            }
            MeshRequest::EnrollNode(request) => {
                let (id, revision) = self.enroll_node(actor, request, now).await?;
                Ok(json!({"node_id": id, "revision": revision}))
            }
            MeshRequest::ObserveNode(request) => {
                let revision = self.observe_node(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::RenameNode(request) => {
                let revision = self.rename_node(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::DeleteNode => Err(MeshApiError::Challenge(
                infraternal_plugin_api::authority::Challenge::APPROVE_ACTION,
            )),
            MeshRequest::CreateTag(request) => {
                let revision = self.create_tag(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::RenameTag(request) => {
                let revision = self.rename_tag(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::DeleteTag(request) => {
                let revision = self.delete_tag(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::AddMember(request) => {
                let revision = self.edit_member(actor, request, true, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::RemoveMember(request) => {
                let revision = self.edit_member(actor, request, false, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::CreateGrant(request) => {
                let (id, revision, large_review) = self.create_grant(actor, request, now).await?;
                let mut result = json!({"grant_id": id, "revision": revision});
                if large_review {
                    result["review_summary"] = json!(
                        "This rule matches more than 1,000 directed pairs. Its removal review shows the widest changes first."
                    );
                }
                Ok(result)
            }
            MeshRequest::MoveGrant(request) => {
                let revision = self.move_grant(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::DeleteGrant(request) => {
                let revision = self.delete_grant(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::RenameGrant(request) => {
                let revision = self.rename_grant(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::DefineRole(request) => {
                let revision = self.define_role(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
            MeshRequest::AssignRole(request) => {
                let revision = self.assign_role(actor, request, now).await?;
                Ok(json!({"revision": revision}))
            }
        }
    }

    /// Return a consistent permission-filtered Mesh snapshot.
    ///
    /// # Errors
    /// Returns `Denied` when no role action exposes the Mesh view or requested tag.
    pub async fn list(
        &self,
        actor: &str,
        filter: MeshFilter,
        now: i64,
    ) -> Result<MeshSnapshot, MeshApiError> {
        self.list_with_deadline(actor, filter, now)
            .await
            .map(|(page, _)| page)
    }

    /// Retain the earliest live-node expiry from the complete filtered view, before paging.
    ///
    /// # Errors
    /// Returns the same authorization, validation and storage errors as [`Self::list`].
    pub async fn list_with_deadline(
        &self,
        actor: &str,
        filter: MeshFilter,
        now: i64,
    ) -> Result<(MeshSnapshot, Option<i64>), MeshApiError> {
        self.list_diagnostics
            .run(async {
                let mut transaction = self
                    .pool
                    .begin()
                    .await
                    .map_err(|error| map_sql_error(error))?;
                let revision: i64 =
                    sqlx::query_scalar("SELECT revision FROM mesh_state WHERE singleton=1")
                        .fetch_one(&mut *transaction)
                        .await
                        .map_err(|error| map_sql_error(error))?;
                let access = view_access(&mut transaction, actor).await?;
                let restrict_to_filter = filter.tag.is_some();
                let visible_tags = if let Some(tag) = filter.tag {
                    if !access.all && !access.tags.contains(&tag) {
                        return Err(MeshApiError::Denied);
                    }
                    if sqlx::query("SELECT 1 FROM mesh_tags WHERE name=?")
                        .bind(&tag)
                        .fetch_optional(&mut *transaction)
                        .await
                        .map_err(|error| map_sql_error(error))?
                        .is_none()
                    {
                        return Err(MeshApiError::NotFound);
                    }
                    BTreeSet::from([tag])
                } else if access.all {
                    sqlx::query_scalar::<_, String>("SELECT name FROM mesh_tags ORDER BY name")
                        .fetch_all(&mut *transaction)
                        .await
                        .map_err(|error| map_sql_error(error))?
                        .into_iter()
                        .collect()
                } else {
                    access.tags
                };
                let snapshot = read_snapshot(
                    &mut transaction,
                    revision,
                    now,
                    access.all && !restrict_to_filter,
                    &visible_tags,
                    &self.invalid_hosts,
                )
                .await?;
                transaction
                    .commit()
                    .await
                    .map_err(|error| map_sql_error(error))?;
                let snapshot =
                    filter_snapshot(snapshot, access.all && !restrict_to_filter, &visible_tags);
                // A node is live through last_seen + 30 inclusive. The first offline
                // second is +31. Compute before paging so later-page nodes still expire.
                let deadline = snapshot
                    .nodes
                    .iter()
                    .filter(|node| node.live)
                    .filter_map(|node| {
                        node.last_seen
                            .and_then(|seen| seen.checked_add(NODE_LIVE_SECONDS + 1))
                    })
                    .min();
                // Presence is the device's first-hand reading; it marks nodes online without a stored
                // observation, and its transitions are pushed, so it adds no expiry deadline.
                let mut snapshot = snapshot;
                for node in &mut snapshot.nodes {
                    if let Some(path) = self.presence.get(node.node.id) {
                        node.live = true;
                        node.path = path;
                    }
                    node.ingress = self.ingress.results_for(node.node.id);
                }
                Ok((page_snapshot(snapshot, filter.cursor)?, deadline))
            })
            .await
    }

    /// `mesh.node.enroll`: an owner (with `MANAGE_NODES`) adds a remote machine's node with the public key it
    /// was given, bound to that machine's live host record (#722). The node gets a fresh id from the allocation high-water
    /// mark, never a reused one. A key that any other node already holds, as its current key or as a key it is
    /// rotating to or away from, is refused with `Conflict` (#572, D166). Returns the new node id and the
    /// state revision.
    async fn enroll_node(
        &self,
        actor: &str,
        request: NodeEnroll,
        now: i64,
    ) -> Result<(u64, u64), MeshApiError> {
        let mut tx = self.begin_change().await?;
        authorize(&mut tx, actor, MANAGE_NODES, &[]).await?;
        let host =
            uuid::Uuid::parse_str(&request.host_id).map_err(|_| MeshApiError::InvalidInput)?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM remote_hosts WHERE id=? AND revoked_at IS NULL)",
        )
        .bind(host.as_bytes().as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| map_sql_error(error))?;
        if !exists {
            return Err(MeshApiError::NotFound);
        }
        // Enrolment only ever adds a remote machine; the server's node comes from its own channel.
        crate::store::make_room(&mut tx, actor, None, &request.name).await?;
        // Persist allocation history independently of live rows. Explicitly imported
        // IDs also advance allocation; exhaustion refuses before any identity is issued.
        let id: i64 = sqlx::query_scalar(
            "UPDATE mesh_state SET node_id_high_water=MAX(node_id_high_water,COALESCE((SELECT MAX(id) FROM mesh_nodes),0))+1 WHERE singleton=1 AND MAX(node_id_high_water,COALESCE((SELECT MAX(id) FROM mesh_nodes),0))<? RETURNING node_id_high_water",
        )
        .bind(i64::MAX)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| map_sql_error(error))?
        .ok_or(MeshApiError::Conflict)?;
        // Refuse a key another node holds, also as a rotation's previous key (#572, D166).
        if crate::store::key_held_by_another_node(&mut tx, request.public_key.as_slice(), None)
            .await
            .map_err(|error| map_sql_error(error))?
        {
            return Err(MeshApiError::Conflict);
        }
        sqlx::query("INSERT INTO mesh_nodes(id,name,public_key,last_seen,last_rtt_us,dataplane_host) VALUES (?,?,?,NULL,NULL,?)")
            .bind(id)
            .bind(&request.name)
            .bind(request.public_key.as_slice())
            .bind(&request.host_id)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?;
        // Only explicit management authority clears removal, atomically with
        // binding. A later channel quoting a public key has no such authority [166].
        sqlx::query("DELETE FROM mesh_dataplane_removed WHERE host=?")
            .bind(&request.host_id)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?;
        let revision = self
            .finish_change(
                tx,
                actor,
                "mesh.node.enroll",
                &request.name,
                now,
                json!({"node_id":id,"name":request.name,"host_id":request.host_id}),
                None,
                None,
            )
            .await?;
        Ok((
            u64::try_from(id).map_err(|_| storage_error("stored node id invalid"))?,
            revision,
        ))
    }

    /// Record a node's latest observed endpoints and round-trip time.
    async fn observe_node(
        &self,
        actor: &str,
        request: NodeObservation,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let id = node_id(request.node_id)?;
        let mut tx = self.begin_change().await?;
        let scopes = endpoint_scopes(&mut tx, &Endpoint::Node(NodeId(request.node_id))).await?;
        let scope_requirements = require_each_scope(&scopes);
        authorize(&mut tx, actor, MANAGE_NODES, &scope_requirements).await?;
        // Admission time precedes the writer wait; older observations may commit
        // later. Keep liveness monotonic, including the first NULL observation.
        let changed = sqlx::query(
            "UPDATE mesh_nodes SET last_seen=MAX(COALESCE(last_seen,?),?),last_rtt_us=? WHERE id=?",
        )
        .bind(now)
        .bind(now)
        .bind(
            request
                .last_rtt_us
                .map(i64::try_from)
                .transpose()
                .map_err(|_| MeshApiError::InvalidInput)?,
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|error| map_sql_error(error))?
        .rows_affected();
        if changed != 1 {
            return Err(MeshApiError::NotFound);
        }
        self.finish_change(
            tx,
            actor,
            "mesh.node.observe",
            &id.to_string(),
            now,
            json!({"node_id":id,"last_rtt_us":request.last_rtt_us}),
            Some(scopes.into_iter().collect()),
            None,
        )
        .await
    }

    /// Rename an enrolled Mesh node and publish the new revision.
    async fn rename_node(
        &self,
        actor: &str,
        request: NodeRename,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let id = node_id(request.node_id)?;
        let mut tx = self.begin_change().await?;
        // Names share one global namespace. Check authority before any name lookup: refusing only a
        // hidden collision would let scoped managers confirm hostnames by comparing it with a free name.
        authorize(&mut tx, actor, MANAGE_NODES, &[]).await?;
        let scopes = endpoint_scopes(&mut tx, &Endpoint::Node(NodeId(request.node_id))).await?;
        let mut scopes = scopes;
        for moved in crate::store::make_room(&mut tx, actor, Some(id), &request.name).await? {
            let moved =
                u64::try_from(moved).map_err(|_| storage_error("stored node id invalid"))?;
            let theirs = endpoint_scopes(&mut tx, &Endpoint::Node(NodeId(moved))).await?;
            scopes.extend(theirs);
        }
        // A person's name is final: automatic naming never touches it again (store.rs `attach_named`, #236).
        let changed = sqlx::query("UPDATE mesh_nodes SET name=?,name_source='hand' WHERE id=?")
            .bind(&request.name)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?
            .rows_affected();
        if changed != 1 {
            return Err(MeshApiError::NotFound);
        }
        self.finish_change(
            tx,
            actor,
            "mesh.node.rename",
            &id.to_string(),
            now,
            json!({"node_id":id,"name":request.name}),
            Some(scopes.into_iter().collect()),
            None,
        )
        .await
    }

    /// Resolve the name for the exact Mesh deletion review after admission.
    ///
    /// # Errors
    /// Returns the current role refusal, missing member or storage failure.
    pub async fn preview_member_deletion(
        &self,
        actor: &str,
        node: u64,
    ) -> Result<MeshDeletionTarget, MeshApiError> {
        let mut tx = self.pool.begin().await.map_err(map_sql_error)?;
        let (_, target, _) = mesh_deletion_target(&mut tx, actor, node).await?;
        tx.commit().await.map_err(map_sql_error)?;
        Ok(target)
    }

    /// Commit one claimed deletion.
    ///
    /// # Errors
    /// Refuses expired authority, a changed member, and storage failures.
    pub async fn delete_approved_member(
        &self,
        proof: &dyn MeshDeletionApproval,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let (actor, reviewed) = proof.target();
        let mut tx = self.begin_change().await?;
        let (id, current, scopes) = mesh_deletion_target(&mut tx, actor, reviewed.node).await?;
        if &current != reviewed {
            return Err(MeshApiError::Conflict);
        }
        // Member removal and its reconnect refusal are one writer transaction.
        // Public unbound inventory has no host capability to retire.
        sqlx::query("INSERT INTO mesh_dataplane_removed(host) SELECT dataplane_host FROM mesh_nodes WHERE id=? AND dataplane_host IS NOT NULL ON CONFLICT(host) DO NOTHING").bind(id).execute(&mut *tx).await.map_err(|error| map_sql_error(error))?;
        sqlx::query("DELETE FROM mesh_grants WHERE (from_kind='node' AND from_value=?) OR (to_kind='node' AND to_value=?)")
            .bind(id.to_string()).bind(id.to_string()).execute(&mut *tx).await.map_err(|error| map_sql_error(error))?;
        let changed = sqlx::query("DELETE FROM mesh_nodes WHERE id=?")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?
            .rows_affected();
        if changed != 1 {
            return Err(MeshApiError::NotFound);
        }
        let revision = self
            .finish_change(
                tx,
                actor,
                "mesh.node.delete",
                &id.to_string(),
                now,
                json!({"node_id":id,"dependent_grants":reviewed.dependent_grants}),
                Some(scopes.into_iter().collect()),
                Some(proof),
            )
            .await?;
        Ok(revision)
    }

    /// Create a new Mesh tag for grouping nodes in grants.
    async fn create_tag(
        &self,
        actor: &str,
        request: NamedInput,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let mut tx = self.begin_change().await?;
        authorize(&mut tx, actor, MANAGE_TAGS, &[]).await?;
        sqlx::query("INSERT INTO mesh_tags(name,created_at) VALUES (?,?)")
            .bind(&request.name)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?;
        self.finish_change(
            tx,
            actor,
            "mesh.tag.create",
            &request.name,
            now,
            json!({"name":request.name}),
            None,
            None,
        )
        .await
    }

    /// Rename an existing Mesh tag and refresh affected scopes.
    async fn rename_tag(
        &self,
        actor: &str,
        request: RenameInput,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let mut tx = self.begin_change().await?;
        authorize(&mut tx, actor, MANAGE_TAGS, &[]).await?;
        // Renaming cascades through every member's tag metadata, including
        // snapshots viewed through a different tag on the same host.
        let mut changed_scopes = tag_member_scopes(&mut tx, &request.name).await?;
        changed_scopes.extend([request.name.clone(), request.new_name.clone()]);
        let changed = sqlx::query("UPDATE mesh_tags SET name=? WHERE name=?")
            .bind(&request.new_name)
            .bind(&request.name)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?
            .rows_affected();
        if changed != 1 {
            return Err(MeshApiError::NotFound);
        }
        sqlx::query("UPDATE mesh_grants SET from_value=? WHERE from_kind='tag' AND from_value=?")
            .bind(&request.new_name)
            .bind(&request.name)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?;
        sqlx::query("UPDATE mesh_grants SET to_value=? WHERE to_kind='tag' AND to_value=?")
            .bind(&request.new_name)
            .bind(&request.name)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?;
        self.finish_change(
            tx,
            actor,
            "mesh.tag.rename",
            &request.name,
            now,
            json!({"name":request.name,"new_name":request.new_name}),
            Some(changed_scopes),
            None,
        )
        .await
    }

    /// Delete an unused Mesh tag and advance the mesh revision.
    async fn delete_tag(
        &self,
        actor: &str,
        request: NamedInput,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let mut tx = self.begin_change().await?;
        authorize(&mut tx, actor, MANAGE_TAGS, &[]).await?;
        let references: i64 = sqlx::query_scalar("SELECT count(*) FROM mesh_grants WHERE (from_kind='tag' AND from_value=?) OR (to_kind='tag' AND to_value=?)")
            .bind(&request.name).bind(&request.name).fetch_one(&mut *tx).await.map_err(|error| map_sql_error(error))?;
        if references != 0 {
            return Err(MeshApiError::Conflict);
        }
        let changed = sqlx::query("DELETE FROM mesh_tags WHERE name=?")
            .bind(&request.name)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?
            .rows_affected();
        if changed != 1 {
            return Err(MeshApiError::NotFound);
        }
        self.finish_change(
            tx,
            actor,
            "mesh.tag.delete",
            &request.name,
            now,
            json!({"name":request.name}),
            None,
            None,
        )
        .await
    }

    /// Add or remove a node's membership in a Mesh tag.
    async fn edit_member(
        &self,
        actor: &str,
        request: MembershipInput,
        add: bool,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let id = node_id(request.node_id)?;
        let mut tx = self.begin_change().await?;
        let scopes = endpoint_scopes(&mut tx, &Endpoint::Node(NodeId(request.node_id))).await?;
        let mut requirements = require_each_scope(&scopes);
        // An empty host scope cannot be claimed by adding the editor's own tag.
        // Check pre-edit memberships under the writer lock, including every affected tag.
        if requirements.is_empty() {
            requirements.push(Vec::new());
        }
        requirements.push(vec![request.tag.clone()]);
        authorize(&mut tx, actor, MANAGE_TAGS, &requirements).await?;
        // Both existing viewers and viewers gaining this host must refresh.
        let mut changed_scopes: BTreeSet<_> = scopes.into_iter().collect();
        changed_scopes.insert(request.tag.clone());
        let sql = if add {
            "INSERT INTO mesh_tag_members(tag_name,node_id) VALUES (?,?)"
        } else {
            "DELETE FROM mesh_tag_members WHERE tag_name=? AND node_id=?"
        };
        let changed = sqlx::query(sql)
            .bind(&request.tag)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?
            .rows_affected();
        if changed != 1 {
            return Err(MeshApiError::NotFound);
        }
        let (action, detail) = if add {
            (
                "mesh.tag.member.add",
                json!({"tag":request.tag,"node_id":id}),
            )
        } else {
            (
                "mesh.tag.member.remove",
                json!({"tag":request.tag,"node_id":id}),
            )
        };
        self.finish_change(
            tx,
            actor,
            action,
            &request.tag,
            now,
            detail,
            Some(changed_scopes),
            None,
        )
        .await
    }

    /// Explain large rules when creating them, using only active selector sizes.
    async fn has_large_review(
        tx: &mut Transaction<'_, Sqlite>,
        arrow: &Arrow,
    ) -> Result<bool, MeshApiError> {
        if !matches!(
            (&arrow.from, &arrow.to),
            (Endpoint::Tag(_), _) | (_, Endpoint::Tag(_))
        ) {
            return Ok(false);
        }
        let from = rule_review::active_selector(tx, &arrow.from).await?;
        let to = rule_review::active_selector(tx, &arrow.to).await?;
        let router = if let Endpoint::Network(id) = arrow.to {
            let router: Option<i64> =
                sqlx::query_scalar("SELECT node_id FROM mesh_routes WHERE id=? AND advertised=1")
                    .bind(i64::try_from(id.0).map_err(|_| MeshApiError::InvalidInput)?)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(map_sql_error)?;
            router
                .map(|id| {
                    u64::try_from(id)
                        .map(NodeId)
                        .map_err(|_| MeshApiError::Storage)
                })
                .transpose()?
        } else {
            None
        };
        Ok(
            rule_review::directed_pair_count(&from, &to, router, arrow.both_ways)
                > REVIEW_SUMMARY_PAIRS,
        )
    }

    /// Save a directed rule after checking write scope on both endpoints.
    async fn create_grant(
        &self,
        actor: &str,
        request: GrantCreate,
        now: i64,
    ) -> Result<(u64, u64, bool), MeshApiError> {
        let arrow = rule_review::draft_arrow(&request);
        arrow.validate().map_err(|_| MeshApiError::InvalidInput)?;
        let mut tx = self.begin_change().await?;
        let scopes = endpoint_scopes(&mut tx, &arrow.from).await?;
        let mut endpoint_requirements = vec![scopes];
        endpoint_requirements.push(endpoint_scopes(&mut tx, &arrow.to).await?);
        let changed_scopes = endpoint_requirements.iter().flatten().cloned().collect();
        authorize(
            &mut tx,
            actor,
            MANAGE_GRANTS,
            &grant_requirements(&endpoint_requirements),
        )
        .await?;
        if duplicate_network_rule(&mut tx, &arrow, None)
            .await?
            .is_some()
        {
            return Err(MeshApiError::Conflict);
        }
        let large_review = Self::has_large_review(&mut tx, &arrow).await?;
        let (from_kind, from_value) = endpoint_fields(&arrow.from)?;
        let (to_kind, to_value) = endpoint_fields(&arrow.to)?;
        let policy = serde_json::to_string(&arrow.ports)
            .map_err(|_| storage_error("access ports serialization failed"))?;
        let row = sqlx::query("INSERT INTO mesh_grants(name,from_kind,from_value,to_kind,to_value,both_ways,ports_json) VALUES (?,?,?,?,?,?,?) RETURNING id")
            .bind(&request.name).bind(from_kind).bind(from_value).bind(to_kind).bind(to_value)
            .bind(arrow.both_ways).bind(policy).fetch_one(&mut *tx).await.map_err(|error| map_sql_error(error))?;
        let id: i64 = row.get("id");
        let revision = self
            .finish_change(
                tx,
                actor,
                "mesh.grant.create",
                &request.name,
                now,
                json!({"name":request.name,"grant_id":id}),
                Some(changed_scopes),
                None,
            )
            .await?;
        Ok((
            u64::try_from(id).map_err(|_| storage_error("stored rule id invalid"))?,
            revision,
            large_review,
        ))
    }

    /// Update one endpoint using only the two permitted column pairs.
    async fn move_grant(
        &self,
        actor: &str,
        request: GrantMove,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let mut tx = self.begin_change().await?;
        let current = read_grant_by_name(&mut tx, &request.name).await?;
        let old = match request.side {
            EndpointSide::From => &current.arrow.from,
            EndpointSide::To => &current.arrow.to,
        };
        let mut requirements = vec![endpoint_scopes(&mut tx, old).await?];
        requirements.push(endpoint_scopes(&mut tx, &request.endpoint).await?);
        let other = match request.side {
            EndpointSide::From => &current.arrow.to,
            EndpointSide::To => &current.arrow.from,
        };
        requirements.push(endpoint_scopes(&mut tx, other).await?);
        let changed_scopes = requirements.iter().flatten().cloned().collect();
        authorize(
            &mut tx,
            actor,
            MANAGE_GRANTS,
            &grant_requirements(&requirements),
        )
        .await?;
        let mut proposal = current.arrow;
        match request.side {
            EndpointSide::From => proposal.from = request.endpoint.clone(),
            EndpointSide::To => proposal.to = request.endpoint.clone(),
        }
        proposal
            .validate()
            .map_err(|_| MeshApiError::InvalidInput)?;
        if duplicate_network_rule(&mut tx, &proposal, Some(proposal.id))
            .await?
            .is_some()
        {
            return Err(MeshApiError::Conflict);
        }
        let (kind, value) = endpoint_fields(&request.endpoint)?;
        let (column, sql) = match request.side {
            EndpointSide::From => (
                "from",
                "UPDATE mesh_grants SET from_kind=?,from_value=? WHERE name=?",
            ),
            EndpointSide::To => (
                "to",
                "UPDATE mesh_grants SET to_kind=?,to_value=? WHERE name=?",
            ),
        };
        let changed = sqlx::query(sql)
            .bind(kind)
            .bind(value)
            .bind(&request.name)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?
            .rows_affected();
        if changed != 1 {
            return Err(MeshApiError::NotFound);
        }
        self.finish_change(
            tx,
            actor,
            "mesh.grant.move",
            &request.name,
            now,
            json!({"name":request.name,"side":column}),
            Some(changed_scopes),
            None,
        )
        .await
    }

    /// Remove one rule after checking scope and the session's reviewed impact.
    async fn delete_grant(
        &self,
        actor: &str,
        request: RuleRemoval,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let mut tx = self.pool.begin().await.map_err(map_sql_error)?;
        let current = read_grant_by_name(&mut tx, &request.name).await?;
        let requirements = vec![
            removal_endpoint_scopes(&mut tx, &current.arrow.from).await?,
            removal_endpoint_scopes(&mut tx, &current.arrow.to).await?,
        ];
        let changed_scopes = requirements.iter().flatten().cloned().collect();
        authorize(
            &mut tx,
            actor,
            MANAGE_GRANTS,
            &grant_requirements(&requirements),
        )
        .await?;
        let prepared = if let Some(session) = &self.review_session {
            Some(
                self.prepare_network_removal(
                    &mut tx,
                    actor,
                    session,
                    request.review.as_deref(),
                    &current,
                )
                .await?,
            )
        } else {
            None
        };
        // Promote the same read transaction. SQLite refuses to promote a
        // stale WAL snapshot, even if a direct repair kept the Mesh revision.
        promote_removal(&mut tx).await?;
        #[cfg(feature = "cutoff-measure")]
        let _writer = crate::cutoff_measure::Stage::new(NodeId(0), 0, "network_delete_writer");
        let changed = sqlx::query("DELETE FROM mesh_grants WHERE name=?")
            .bind(&request.name)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?
            .rows_affected();
        if changed != 1 {
            return Err(MeshApiError::NotFound);
        }
        self.finish_change_with_review(
            tx,
            actor,
            "mesh.grant.delete",
            &request.name,
            now,
            json!({"name":request.name}),
            Some(changed_scopes),
            None,
            prepared.map(|prepared| (request.review.as_deref(), prepared.binding, prepared.impact)),
        )
        .await
    }

    /// Rename an access grant while preserving its policy rules.
    async fn rename_grant(
        &self,
        actor: &str,
        request: RenameInput,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let mut tx = self.begin_change().await?;
        let current = read_grant_by_name(&mut tx, &request.name).await?;
        let requirements = vec![
            endpoint_scopes(&mut tx, &current.arrow.from).await?,
            endpoint_scopes(&mut tx, &current.arrow.to).await?,
        ];
        let changed_scopes = requirements.iter().flatten().cloned().collect();
        authorize(
            &mut tx,
            actor,
            MANAGE_GRANTS,
            &grant_requirements(&requirements),
        )
        .await?;
        let changed = sqlx::query("UPDATE mesh_grants SET name=? WHERE name=?")
            .bind(&request.new_name)
            .bind(&request.name)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?
            .rows_affected();
        if changed != 1 {
            return Err(MeshApiError::NotFound);
        }
        self.finish_change(
            tx,
            actor,
            "mesh.grant.rename",
            &request.name,
            now,
            json!({"name":request.name,"new_name":request.new_name}),
            Some(changed_scopes),
            None,
        )
        .await
    }

    /// Define or update a named Mesh role and its permitted actions.
    async fn define_role(
        &self,
        actor: &str,
        request: RoleDefinition,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let mut tx = self.begin_change().await?;
        authorize(&mut tx, actor, MANAGE_ROLES, &[]).await?;
        sqlx::query(
            "INSERT INTO mesh_roles(name,created_at) VALUES (?,?) ON CONFLICT(name) DO NOTHING",
        )
        .bind(&request.name)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|error| map_sql_error(error))?;
        sqlx::query("DELETE FROM mesh_role_actions WHERE role_name=?")
            .bind(&request.name)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?;
        if let Some(scopes) = &request.scopes {
            for scope in scopes {
                if sqlx::query("SELECT 1 FROM mesh_tags WHERE name=?")
                    .bind(scope)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|error| map_sql_error(error))?
                    .is_none()
                {
                    return Err(MeshApiError::NotFound);
                }
            }
        }
        for action in &request.actions {
            if let Some(scopes) = &request.scopes {
                for scope in scopes {
                    sqlx::query(
                        "INSERT INTO mesh_role_actions(role_name,action,scope_tag) VALUES (?,?,?)",
                    )
                    .bind(&request.name)
                    .bind(action)
                    .bind(scope)
                    .execute(&mut *tx)
                    .await
                    .map_err(|error| map_sql_error(error))?;
                }
            } else {
                sqlx::query(
                    "INSERT INTO mesh_role_actions(role_name,action,scope_tag) VALUES (?,?,NULL)",
                )
                .bind(&request.name)
                .bind(action)
                .execute(&mut *tx)
                .await
                .map_err(|error| map_sql_error(error))?;
            }
        }
        self.finish_change(
            tx,
            actor,
            "mesh.role.define",
            &request.name,
            now,
            json!({"name":request.name,"actions":request.actions}),
            None,
            None,
        )
        .await
    }

    /// Assign a Mesh management role to a user account.
    async fn assign_role(
        &self,
        actor: &str,
        request: RoleAssignment,
        now: i64,
    ) -> Result<u64, MeshApiError> {
        let mut tx = self.begin_change().await?;
        authorize(&mut tx, actor, MANAGE_ROLES, &[]).await?;
        sqlx::query("INSERT INTO mesh_user_roles(user_id,role_name) VALUES (?,?)")
            .bind(&request.user_id)
            .bind(&request.role)
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?;
        self.finish_change(
            tx,
            actor,
            "mesh.role.assign",
            &request.user_id,
            now,
            json!({"user_id":request.user_id,"role":request.role}),
            None,
            None,
        )
        .await
    }

    async fn begin_change(&self) -> Result<Transaction<'static, Sqlite>, MeshApiError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| map_sql_error(error))?;
        // The first write acquires SQLite's writer slot before permission and object reads.
        sqlx::query("UPDATE mesh_state SET revision=revision WHERE singleton=1")
            .execute(&mut *tx)
            .await
            .map_err(|error| map_sql_error(error))?;
        Ok(tx)
    }

    /// Recheck browser authority and fence approved member deletion against plugin retirement
    /// before committing the mutation and publishing its change.
    async fn finish_change(
        &self,
        tx: Transaction<'static, Sqlite>,
        actor: &str,
        action: &str,
        resource: &str,
        now: i64,
        detail: Value,
        scopes: Option<BTreeSet<String>>,
        deletion: Option<&dyn MeshDeletionApproval>,
    ) -> Result<u64, MeshApiError> {
        self.finish_change_with_review(
            tx, actor, action, resource, now, detail, scopes, deletion, None,
        )
        .await
    }

    /// Commit a change and its audit after checking the live session and any required proof.
    async fn finish_change_with_review(
        &self,
        mut tx: Transaction<'static, Sqlite>,
        actor: &str,
        action: &str,
        resource: &str,
        now: i64,
        detail: Value,
        scopes: Option<BTreeSet<String>>,
        deletion: Option<&dyn MeshDeletionApproval>,
        review: Option<(
            Option<&str>,
            crate::review_receipt::NetworkBinding,
            crate::review_receipt::NetworkImpact,
        )>,
    ) -> Result<u64, MeshApiError> {
        let revision: i64 = sqlx::query_scalar(
            "UPDATE mesh_state SET revision=revision+1 WHERE singleton=1 RETURNING revision",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| map_sql_error(error))?;
        let detail = serde_json::to_string(&detail)
            .map_err(|_| storage_error("audit serialization failed"))?;
        sqlx::query("INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) VALUES (?,?,?,?,?,?)")
            .bind(actor).bind(action).bind(resource).bind(revision).bind(now).bind(detail)
            .execute(&mut *tx).await.map_err(|error| map_sql_error(error))?;
        if action == "mesh.rule.note.edit"
            && let Some(session) = &self.review_session
            && crate::review_receipt::live_session(&mut tx, actor, session)
                .await?
                .is_none()
        {
            return Err(MeshApiError::Denied);
        }
        if let Some((token, binding, impact)) = review {
            let session = self.review_session.as_deref().ok_or(MeshApiError::Denied)?;
            if self.store.current_control_plane() != binding.control {
                return Err(MeshApiError::Conflict);
            }
            crate::review_receipt::verify(
                &mut tx,
                actor,
                session,
                token,
                &crate::review_receipt::Subject::Network(binding, impact),
            )
            .await?;
        }
        // A queued deletion must see a retired generation. Once the SQLite
        // worker accepts COMMIT, keep the result and publication owned here.
        let _commit = if let Some(proof) = deletion {
            let guard = proof.commit_guard().await?;
            proof.authorize(&mut tx, now).await?;
            guard
        } else {
            None
        };
        // Re-read inside the writer transaction after all waits, immediately before
        // commit. Denial rolls back inventory, revision and audit together [28].
        if let Some((token_hash, window)) = &self.fresh_authority
            && !infraternal_plugin_api::fresh_session_tx(
                &mut tx,
                token_hash,
                actor,
                now,
                window.seconds(),
            )
            .await
            .map_err(|error| map_sql_error(error))?
        {
            return Err(MeshApiError::FreshRequired);
        }
        tx.commit().await.map_err(|error| map_sql_error(error))?;
        let _ = self.updates.send(MeshChange {
            revision,
            scopes,
            liveness_deadline: (action == "mesh.node.observe")
                .then(|| now.saturating_add(NODE_LIVE_SECONDS + 1)),
        });
        u64::try_from(revision).map_err(|_| storage_error("stored revision invalid"))
    }
}

#[derive(Default)]
struct ViewAccess {
    all: bool,
    tags: BTreeSet<String>,
}

/// Whether `person` is an account that has not been removed. A removed account holds no role,
/// whatever rows it left behind (#643, #686).
async fn account_active(
    tx: &mut Transaction<'_, Sqlite>,
    person: &str,
) -> Result<bool, MeshApiError> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL)")
        .bind(person)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| map_sql_error(error))
}

/// Derive view visibility from the current server or mesh role.
async fn view_access(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
) -> Result<ViewAccess, MeshApiError> {
    if !account_active(tx, actor).await? {
        return Err(MeshApiError::Denied);
    }
    let owner: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL AND (owner=1 OR admin=1))",
    )
    .bind(actor)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| map_sql_error(error))?;
    if owner {
        return Ok(ViewAccess {
            all: true,
            tags: BTreeSet::new(),
        });
    }
    let rows = sqlx::query("SELECT DISTINCT ra.action,ra.scope_tag FROM mesh_user_roles AS ur JOIN mesh_role_actions AS ra ON ra.role_name=ur.role_name JOIN users u ON u.id=ur.user_id AND u.removed_at IS NULL WHERE ur.user_id=?")
        .bind(actor)
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| map_sql_error(error))?;
    let mut access = ViewAccess::default();
    for row in rows {
        let action: String = row.get("action");
        if !ROLE_ACTIONS.contains(&action.as_str()) {
            continue;
        }
        if let Some(tag) = row.get::<Option<String>, _>("scope_tag") {
            access.tags.insert(tag);
        } else {
            access.all = true;
        }
    }
    if !access.all && access.tags.is_empty() {
        return Err(MeshApiError::Denied);
    }
    Ok(access)
}

/// Check the current administrator authority or the relevant mesh grant.
async fn authorize(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    action: &str,
    required_scopes: &[Vec<String>],
) -> Result<(), MeshApiError> {
    if !account_active(tx, actor).await? {
        return Err(MeshApiError::Denied);
    }
    let owner: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL AND (owner=1 OR admin=1))",
    )
    .bind(actor)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| map_sql_error(error))?;
    if owner {
        return Ok(());
    }
    let rows = sqlx::query("SELECT DISTINCT ra.scope_tag FROM mesh_user_roles AS ur JOIN mesh_role_actions AS ra ON ra.role_name=ur.role_name JOIN users u ON u.id=ur.user_id AND u.removed_at IS NULL WHERE ur.user_id=? AND ra.action=?")
        .bind(actor)
        .bind(action)
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| map_sql_error(error))?;
    let mut global = false;
    let mut scopes = BTreeSet::new();
    for row in rows {
        if let Some(scope) = row.get::<Option<String>, _>("scope_tag") {
            scopes.insert(scope);
        } else {
            global = true;
        }
    }
    if role_allows(global, &scopes, required_scopes) {
        Ok(())
    } else {
        Err(MeshApiError::Denied)
    }
}

/// Whether `person` may manage some node: the owner, an administrator (D410, #643), or any role
/// holding `mesh.manage_nodes`.
pub(crate) async fn manages_any_node(
    tx: &mut Transaction<'_, Sqlite>,
    person: &str,
) -> Result<bool, MeshApiError> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=?1 AND removed_at IS NULL AND (owner=1 OR admin=1 OR EXISTS(SELECT 1 FROM mesh_user_roles AS ur JOIN mesh_role_actions AS ra ON ra.role_name=ur.role_name WHERE ur.user_id=?1 AND ra.action=?2)))")
        .bind(person)
        .bind(MANAGE_NODES)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| map_sql_error(error))
}

/// Whether `person` may manage every node, tagged or not.
pub(crate) async fn manages_every_node(
    tx: &mut Transaction<'_, Sqlite>,
    person: &str,
) -> Result<bool, MeshApiError> {
    match authorize(tx, person, MANAGE_NODES, &[]).await {
        Ok(()) => Ok(true),
        Err(MeshApiError::Denied) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The rule of a node edit on the node `node` as it is now: the owner or an administrator, a role with
/// `mesh.manage_nodes` over every one of its tags, or an unscoped one (the only kind that covers an
/// untagged node).
///
/// # Errors
/// `Denied` when `person` does not cover the node, and sanitized storage errors.
pub(crate) async fn authorize_node_manager(
    tx: &mut Transaction<'_, Sqlite>,
    person: &str,
    node: i64,
) -> Result<(), MeshApiError> {
    let tags: Vec<String> = sqlx::query_scalar(
        "SELECT tag_name FROM mesh_tag_members WHERE node_id=? ORDER BY tag_name",
    )
    .bind(node)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| map_sql_error(error))?;
    authorize(tx, person, MANAGE_NODES, &require_each_scope(&tags)).await
}

/// Decide whether an explicit role's scope covers the whole requested operation.
fn role_allows(global: bool, scopes: &BTreeSet<String>, required_scopes: &[Vec<String>]) -> bool {
    global
        || (!required_scopes.is_empty()
            && required_scopes
                .iter()
                .all(|set| set.iter().any(|scope| scopes.contains(scope))))
}

/// Require a scoped node editor to hold access to every tag the edit can affect.
fn require_each_scope(scopes: &[String]) -> Vec<Vec<String>> {
    scopes.iter().map(|scope| vec![scope.clone()]).collect()
}

/// Every machine membership is required [211]; an empty endpoint stays
/// an unsatisfiable scoped group, preserving global-only untagged access.
fn grant_requirements(endpoints: &[Vec<String>]) -> Vec<Vec<String>> {
    endpoints
        .iter()
        .flat_map(|scopes| {
            if scopes.is_empty() {
                vec![Vec::new()]
            } else {
                require_each_scope(scopes)
            }
        })
        .collect()
}

/// Collect every tag whose viewers see metadata changed by a cascading tag rename.
async fn tag_member_scopes(
    tx: &mut Transaction<'_, Sqlite>,
    name: &str,
) -> Result<BTreeSet<String>, MeshApiError> {
    let tags: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT peer.tag_name FROM mesh_tag_members AS changed JOIN mesh_tag_members AS peer ON peer.node_id=changed.node_id WHERE changed.tag_name=? ORDER BY peer.tag_name",
    )
    .bind(name)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| map_sql_error(error))?;
    Ok(tags.into_iter().collect())
}

/// The management scopes (tags) an endpoint falls under, refusing an endpoint that does not exist: a node's tags, the tag itself, or an approved network's router's tags.
/// A deleted endpoint has no live scopes; an empty requirement needs global authority.
async fn removal_endpoint_scopes(
    tx: &mut Transaction<'_, Sqlite>,
    endpoint: &Endpoint,
) -> Result<Vec<String>, MeshApiError> {
    match endpoint_scopes(tx, endpoint).await {
        Err(MeshApiError::NotFound) => Ok(Vec::new()),
        result => result,
    }
}

async fn endpoint_scopes(
    tx: &mut Transaction<'_, Sqlite>,
    endpoint: &Endpoint,
) -> Result<Vec<String>, MeshApiError> {
    match endpoint {
        Endpoint::Tag(name) => {
            if sqlx::query("SELECT 1 FROM mesh_tags WHERE name=?")
                .bind(name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|error| map_sql_error(error))?
                .is_some()
            {
                Ok(vec![name.clone()])
            } else {
                Err(MeshApiError::NotFound)
            }
        }
        Endpoint::Node(id) => {
            let id = node_id(id.0)?;
            let node_exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mesh_nodes WHERE id=?)")
                    .bind(id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(|error| map_sql_error(error))?;
            if !node_exists {
                return Err(MeshApiError::NotFound);
            }
            sqlx::query_scalar(
                "SELECT tag_name FROM mesh_tag_members WHERE node_id=? ORDER BY tag_name",
            )
            .bind(id)
            .fetch_all(&mut **tx)
            .await
            .map_err(|error| map_sql_error(error))
        }
        // An arrow may only target an approved network (D197 M3). Managing it needs the same
        // scope as managing its router: the router's tags.
        Endpoint::Network(id) => {
            let id = i64::try_from(id.0).map_err(|_| MeshApiError::InvalidInput)?;
            let router: Option<i64> = sqlx::query_scalar(
                "SELECT node_id FROM mesh_routes WHERE id=? AND approved_at IS NOT NULL",
            )
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| map_sql_error(error))?;
            let router = router.ok_or(MeshApiError::NotFound)?;
            sqlx::query_scalar(
                "SELECT tag_name FROM mesh_tag_members WHERE node_id=? ORDER BY tag_name",
            )
            .bind(router)
            .fetch_all(&mut **tx)
            .await
            .map_err(|error| map_sql_error(error))
        }
        Endpoint::User(_) => Err(MeshApiError::InvalidInput),
    }
}

/// Read the server's scoped mesh view, including each node's key-rotation capability.
///
/// Viewer scopes are applied before host rows are decoded, so a mesh node outside the viewer's
/// scope contributes neither a visible entry nor a projected machine name.
/// # Errors
/// Returns a database or validation error when the snapshot cannot be read safely.
async fn read_snapshot(
    tx: &mut Transaction<'_, Sqlite>,
    revision: i64,
    now: i64,
    all: bool,
    scopes: &BTreeSet<String>,
    invalid_hosts: &crate::diagnostics::InvalidHosts,
) -> Result<MeshSnapshot, MeshApiError> {
    let node_rows = sqlx::query(
        "SELECT id,name,name_source,public_key,key_rotation_supported,authority_epoch_supported,last_seen,last_rtt_us,ipv6_supported,ipv4_only,dataplane_host,publish_assigned FROM mesh_nodes ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| map_sql_error(error))?;
    // The hosts that are devices, by the hex a node's `dataplane_host` reduces to. A database
    // without the host ledger (a Mesh-only test schema) has none.
    let devices: BTreeSet<String> =
        sqlx::query_scalar("SELECT lower(hex(id)) FROM remote_hosts WHERE mode='device'")
            .fetch_all(&mut **tx)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
    let mut memberships = BTreeMap::<i64, Vec<String>>::new();
    let mut tag_members = BTreeMap::<String, Vec<NodeId>>::new();
    for row in
        sqlx::query("SELECT tag_name,node_id FROM mesh_tag_members ORDER BY tag_name,node_id")
            .fetch_all(&mut **tx)
            .await
            .map_err(|error| map_sql_error(error))?
    {
        let tag: String = row
            .try_get("tag_name")
            .map_err(|error| map_sql_error(error))?;
        let id: i64 = row
            .try_get("node_id")
            .map_err(|error| map_sql_error(error))?;
        memberships.entry(id).or_default().push(tag.clone());
        if let Ok(id) = u64::try_from(id) {
            tag_members.entry(tag).or_default().push(NodeId(id));
        }
    }
    let mut nodes = Vec::with_capacity(node_rows.len());
    let mut omitted = BTreeSet::new();
    for row in node_rows {
        let id: i64 = row.try_get("id").map_err(|error| map_sql_error(error))?;
        let tags = memberships.remove(&id).unwrap_or_default();
        // Scope before decoding any host fields: unrelated persisted damage
        // cannot withdraw a member's inventory or produce a diagnostic for it.
        if !all && !tags.iter().any(|tag| scopes.contains(tag)) {
            continue;
        }
        if let Some(node) = decode_host(&row, id, tags, now, &devices) {
            nodes.push(node);
        } else {
            invalid_hosts.report(id);
            if let Ok(id) = u64::try_from(id) {
                omitted.insert(NodeId(id));
            }
        }
    }
    let tag_names = sqlx::query_scalar::<_, String>("SELECT name FROM mesh_tags ORDER BY name")
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| map_sql_error(error))?;
    let mut tags: Vec<MeshTag> = tag_names
        .into_iter()
        .map(|name| MeshTag {
            members: tag_members.remove(&name).unwrap_or_default(),
            name,
        })
        .collect();
    let rows = sqlx::query("SELECT id,name,from_kind,from_value,to_kind,to_value,both_ways,ports_json FROM mesh_grants ORDER BY name")
        .fetch_all(&mut **tx).await.map_err(|error| map_sql_error(error))?;
    let mut grants = Vec::with_capacity(rows.len());
    for row in rows {
        grants.push(decode_grant(&row)?);
    }
    // Healthy owner reads retain their allocation-free filtering path. Only
    // damaged rows require pruning dangling references from the public view.
    if !omitted.is_empty() {
        for tag in &mut tags {
            tag.members.retain(|id| !omitted.contains(id));
        }
        grants.retain(|rule| {
            [&rule.arrow.from, &rule.arrow.to]
                .iter()
                .all(|endpoint| !matches!(endpoint, Endpoint::Node(id) if omitted.contains(id)))
        });
    }
    Ok(MeshSnapshot {
        starter_rule: read_starter_rule(tx).await?,
        revision: u64::try_from(revision).map_err(|_| storage_error("stored revision invalid"))?,
        nodes,
        tags,
        grants,
        next_cursor: None,
    })
}

/// Isolate malformed inventory rows without logging their stored contents.
fn decode_host(
    row: &sqlx::sqlite::SqliteRow,
    id: i64,
    tags: Vec<String>,
    now: i64,
    devices: &BTreeSet<String>,
) -> Option<MeshNode> {
    let host: String = row.try_get("name").ok()?;
    validate_host(&host).ok()?;
    // The name is the machine's real name, the one DNS answers to, for every viewer that gets the row at all.
    // Who may see a machine is decided by scope before decoding (`read_snapshot`): a machine outside the
    // viewer's scope has no row, so no name is projected for it and no placeholder stands in (D327, D329).
    let key: Vec<u8> = row.try_get("public_key").ok()?;
    let key_rotation_supported: bool = row.try_get("key_rotation_supported").ok()?;
    let authority_epoch_supported: Option<bool> = row.try_get("authority_epoch_supported").ok()?;
    let last_seen: Option<i64> = row.try_get("last_seen").ok()?;
    let last_rtt: Option<i64> = row.try_get("last_rtt_us").ok()?;
    let ipv6_supported: bool = row.try_get("ipv6_supported").ok()?;
    let ipv4_only: bool = row.try_get("ipv4_only").ok()?;
    let dataplane_host: Option<String> = row.try_get("dataplane_host").ok()?;
    let device = dataplane_host
        .is_some_and(|host| devices.contains(&host.replace('-', "").to_ascii_lowercase()));
    Some(MeshNode {
        node: Node {
            // Browser IDs must remain exact JSON integers.
            id: NodeId(
                u64::try_from(id)
                    .ok()
                    .filter(|id| *id > 0 && *id < (1 << 53))?,
            ),
            public_key: PublicKey(key.try_into().ok()?),
            host,
            tags: tags.into_iter().collect(),
        },
        key_rotation_supported,
        restore_safe: authority_epoch_supported == Some(true),
        live: last_seen
            .is_some_and(|seen| seen <= now && seen >= now.saturating_sub(NODE_LIVE_SECONDS)),
        last_seen,
        last_rtt_us: last_rtt.map(u64::try_from).transpose().ok()?,
        path: None,
        ipv4_only: ipv6_supported && ipv4_only,
        device,
        publish_assigned: row.try_get("publish_assigned").ok()?,
        ingress: Vec::new(),
    })
}

/// Bound list replies and subscription snapshots to the Mesh scheduling limit.
///
/// # Errors
/// Refuses invalid cursors and objects that cannot fit the bounded frame budget.
pub fn page_snapshot(
    mut snapshot: MeshSnapshot,
    cursor: Option<MeshCursor>,
) -> Result<MeshSnapshot, MeshApiError> {
    let total = snapshot.nodes.len() + snapshot.tags.len() + snapshot.grants.len();
    let start = match cursor {
        Some(cursor) if cursor.revision > snapshot.revision => {
            return Err(MeshApiError::InvalidInput);
        }
        Some(cursor) if cursor.revision == snapshot.revision => {
            if cursor.offset == 0 || cursor.offset >= total {
                return Err(MeshApiError::InvalidInput);
            }
            cursor.offset
        }
        // Changed permissions or membership invalidate the old ordering. Start a
        // fresh page; clients discard their previous revision before appending it.
        _ => 0,
    };
    let mut skip = start;
    let mut used = 0;
    let (nodes, complete) = page_items(snapshot.nodes, &mut skip, &mut used)?;
    snapshot.nodes = nodes;
    let (tags, complete) = if complete {
        page_items(snapshot.tags, &mut skip, &mut used)?
    } else {
        (Vec::new(), false)
    };
    snapshot.tags = tags;
    snapshot.grants = if complete {
        page_items(snapshot.grants, &mut skip, &mut used)?.0
    } else {
        Vec::new()
    };
    let end = start + snapshot.nodes.len() + snapshot.tags.len() + snapshot.grants.len();
    snapshot.next_cursor = (end < total).then_some(MeshCursor {
        revision: snapshot.revision,
        offset: end,
    });
    Ok(snapshot)
}

/// Take a prefix in canonical order; never skip an object that did not fit.
fn page_items<T: Serialize>(
    items: Vec<T>,
    skip: &mut usize,
    used: &mut usize,
) -> Result<(Vec<T>, bool), MeshApiError> {
    let skipped = (*skip).min(items.len());
    *skip -= skipped;
    let mut page = Vec::with_capacity(items.len() - skipped);
    for item in items.into_iter().skip(skipped) {
        let mut counter = JsonByteCount(0);
        serde_json::to_writer(&mut counter, &item).map_err(|error| {
            // The counting writer's only I/O failure is its byte limit.
            storage_error(if error.is_io() {
                "stored item exceeds frame budget"
            } else {
                "page item serialization failed"
            })
        })?;
        let size = counter.0 + 1;
        if size > PAGE_ITEM_BYTES {
            // A single unrepresentable object is a sanitized service failure,
            // never an encoder error that disconnects sibling terminal streams.
            return Err(storage_error("stored item exceeds frame budget"));
        }
        if *used + size > PAGE_ITEM_BYTES {
            return Ok((page, false));
        }
        *used += size;
        page.push(item);
    }
    Ok((page, true))
}

/// Count the serializer's exact escaping and numeric output without allocating
/// a second JSON buffer for every object. Refuse an oversized object early.
struct JsonByteCount(usize);

impl std::io::Write for JsonByteCount {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let remaining = PAGE_ITEM_BYTES - self.0;
        if bytes.len() > remaining {
            return Err(std::io::Error::other("mesh object exceeds frame budget"));
        }
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn filter_snapshot(
    mut snapshot: MeshSnapshot,
    all: bool,
    scopes: &BTreeSet<String>,
) -> MeshSnapshot {
    if all {
        return snapshot;
    }
    // Host rows were scoped before decoding; finish filtering their references.
    let visible_nodes: BTreeSet<NodeId> = snapshot.nodes.iter().map(|node| node.node.id).collect();
    snapshot
        .tags
        .retain(|tag| all || scopes.contains(&tag.name));
    for tag in &mut snapshot.tags {
        tag.members.retain(|node| visible_nodes.contains(node));
    }
    snapshot.grants.retain(|grant| {
        endpoint_visible(&grant.arrow.from, &visible_nodes, scopes)
            && endpoint_visible(&grant.arrow.to, &visible_nodes, scopes)
    });
    snapshot
}

/// Whether a scoped viewer may see a grant endpoint: nodes it sees and tags in its scope; users and networks stay hidden from scoped viewers.
fn endpoint_visible(
    endpoint: &Endpoint,
    nodes: &BTreeSet<NodeId>,
    scopes: &BTreeSet<String>,
) -> bool {
    match endpoint {
        Endpoint::Node(id) => nodes.contains(id),
        Endpoint::Tag(name) => scopes.contains(name),
        // A scoped viewer sees no subnet-route arrows yet; owners and global readers see all.
        Endpoint::User(_) | Endpoint::Network(_) => false,
    }
}

/// Decode a stored grant endpoint of kind `node`, `tag` or `network`.
fn parse_endpoint(kind: &str, value: &str) -> Result<Endpoint, MeshApiError> {
    match kind {
        "node" => value
            .parse::<u64>()
            .map(NodeId)
            .map(Endpoint::Node)
            .map_err(|_| storage_error("stored endpoint id invalid")),
        "tag" => Ok(Endpoint::Tag(value.to_owned())),
        "network" => value
            .parse::<u64>()
            .map(crate::policy::networks::NetworkId)
            .map(Endpoint::Network)
            .map_err(|_| storage_error("stored endpoint id invalid")),
        _ => Err(storage_error("stored endpoint kind invalid")),
    }
}

/// Encode an endpoint as its stored kind and value; a user cannot be stored.
fn endpoint_fields(endpoint: &Endpoint) -> Result<(&'static str, String), MeshApiError> {
    match endpoint {
        Endpoint::Node(id) => Ok(("node", id.0.to_string())),
        Endpoint::Tag(name) => Ok(("tag", name.clone())),
        Endpoint::Network(id) => Ok(("network", id.0.to_string())),
        Endpoint::User(_) => Err(MeshApiError::InvalidInput),
    }
}

/// Find the existing rule with the same selectors, direction and typed ports
/// (D427). A symmetric arrow has the same meaning with its endpoints swapped.
async fn duplicate_network_rule(
    tx: &mut Transaction<'_, Sqlite>,
    arrow: &Arrow,
    exclude: Option<RuleId>,
) -> Result<Option<String>, MeshApiError> {
    let (from_kind, from_value) = endpoint_fields(&arrow.from)?;
    let (to_kind, to_value) = endpoint_fields(&arrow.to)?;
    let exclude = exclude
        .map(|id| i64::try_from(id.0))
        .transpose()
        .map_err(|_| MeshApiError::Storage)?;
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT name,ports_json FROM mesh_grants
         WHERE both_ways=?5 AND (?6 IS NULL OR id<>?6) AND
         ((from_kind=?1 AND from_value=?2 AND to_kind=?3 AND to_value=?4) OR
          (?5 AND from_kind=?3 AND from_value=?4 AND to_kind=?1 AND to_value=?2))
         ORDER BY id",
    )
    .bind(from_kind)
    .bind(from_value)
    .bind(to_kind)
    .bind(to_value)
    .bind(arrow.both_ways)
    .bind(exclude)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sql_error)?;
    for (name, json) in rows {
        let ports: TrafficPolicy = serde_json::from_str(&json)
            .map_err(|_| storage_error("stored access ports JSON invalid"))?;
        if ports == arrow.ports {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// Read one stored rule by its current name.
async fn read_grant_by_name(
    tx: &mut Transaction<'_, Sqlite>,
    name: &str,
) -> Result<MeshGrant, MeshApiError> {
    let row = sqlx::query("SELECT id,name,from_kind,from_value,to_kind,to_value,both_ways,ports_json FROM mesh_grants WHERE name=?")
        .bind(name).fetch_optional(&mut **tx).await.map_err(|error| map_sql_error(error))?.ok_or(MeshApiError::NotFound)?;
    decode_grant(&row)
}

/// Decode the exact same stored arrow for list, review, and write.
fn decode_grant(row: &sqlx::sqlite::SqliteRow) -> Result<MeshGrant, MeshApiError> {
    let id: i64 = row.try_get("id").map_err(|error| map_sql_error(error))?;
    let from_kind: String = row
        .try_get("from_kind")
        .map_err(|error| map_sql_error(error))?;
    let from_value: String = row
        .try_get("from_value")
        .map_err(|error| map_sql_error(error))?;
    let to_kind: String = row
        .try_get("to_kind")
        .map_err(|error| map_sql_error(error))?;
    let to_value: String = row
        .try_get("to_value")
        .map_err(|error| map_sql_error(error))?;
    let arrow = Arrow {
        id: RuleId(u64::try_from(id).map_err(|_| storage_error("stored rule id invalid"))?),
        from: parse_endpoint(&from_kind, &from_value)?,
        to: parse_endpoint(&to_kind, &to_value)?,
        both_ways: row
            .try_get("both_ways")
            .map_err(|error| map_sql_error(error))?,
        ports: serde_json::from_str(
            &row.try_get::<String, _>("ports_json")
                .map_err(|error| map_sql_error(error))?,
        )
        .map_err(|_| storage_error("stored access ports JSON invalid"))?,
    };
    arrow
        .validate()
        .map_err(|_| storage_error("stored access rule invalid"))?;
    Ok(MeshGrant {
        name: row.try_get("name").map_err(|error| map_sql_error(error))?,
        arrow,
    })
}

/// Acquire the writer only if the snapshot read by the removal is still current.
async fn promote_removal(tx: &mut Transaction<'_, Sqlite>) -> Result<(), MeshApiError> {
    sqlx::query("UPDATE mesh_state SET revision=revision WHERE singleton=1")
        .execute(&mut **tx)
        .await
        .map_err(|error| {
            if error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .is_some_and(|code| matches!(code.as_ref(), "5" | "517"))
            {
                MeshApiError::Conflict
            } else {
                map_sql_error(error)
            }
        })?;
    Ok(())
}

#[cold]
#[inline(never)]
#[track_caller]
fn map_sql_error(error: sqlx::Error) -> MeshApiError {
    if let sqlx::Error::Database(database) = &error {
        if database.is_unique_violation() {
            return MeshApiError::Conflict;
        }
        if database.is_foreign_key_violation() {
            return MeshApiError::NotFound;
        }
    }
    storage_sql_error(error)
}

#[cfg(test)]
/// Verify that a writer cannot promote a stale read transaction.
mod removal_snapshot_tests {
    use super::*;

    /// A direct repair can change an impact without incrementing the Mesh revision.
    #[tokio::test]
    async fn removal_cannot_promote_a_read_snapshot_after_a_direct_repair()
    -> Result<(), sqlx::Error> {
        use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
        let path =
            std::env::temp_dir().join(format!("mesh-promotion-{}.sqlite", uuid::Uuid::new_v4()));
        let pool = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal),
            )
            .await?;
        sqlx::raw_sql(
            "CREATE TABLE mesh_state(singleton INTEGER, revision INTEGER);
            INSERT INTO mesh_state VALUES(1,9);
            CREATE TABLE mesh_grants(ports TEXT);
            INSERT INTO mesh_grants VALUES('All');",
        )
        .execute(&pool)
        .await?;
        let mut reader = pool.begin().await?;
        let ports: String = sqlx::query_scalar("SELECT ports FROM mesh_grants")
            .fetch_one(&mut *reader)
            .await?;
        assert_eq!(ports, "All");
        sqlx::query("UPDATE mesh_grants SET ports='TCP 443'")
            .execute(&pool)
            .await?;
        assert_eq!(
            promote_removal(&mut reader).await,
            Err(MeshApiError::Conflict)
        );
        reader.rollback().await?;
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state")
            .fetch_one(&pool)
            .await?;
        assert_eq!(revision, 9);
        pool.close().await;
        assert!(std::fs::remove_file(path).is_ok());
        Ok(())
    }
}
