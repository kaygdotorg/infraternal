//! Access rule actions. Authorization and inventory reads share one SQLite view.
use super::{
    GrantCreate, MANAGE_GRANTS, MeshApiError, MeshCursor, MeshGrant, MeshService, MeshSnapshot,
    PAGE_ITEM_BYTES, ViewAccess, authorize, duplicate_network_rule, endpoint_scopes,
    filter_snapshot, grant_requirements, map_sql_error, node_id, read_grant_by_name, read_snapshot,
    removal_classes::RemovalRules,
    rule_impact::{existing_rule, preview_login},
    rule_notes::{NoteKey, read_note},
    validate_endpoint_shape, validate_host, validate_name, view_access,
};
use crate::{
    configuration::{AccessPolicy, effective_reach},
    dataplane::DefaultPolicy,
    review_receipt::{NetworkBinding, NetworkImpact},
};
use infraternal_mesh::{
    coordinator::Coordinator,
    model::NodeId,
    networks::ApprovedNetwork,
    rule_explanation::{Entity, EntityKind, Point, RuleFacts, Scope, explain_reach, explain_rule},
    rules::{Arrow, Endpoint, Protocol, RuleId, TrafficPolicy},
};
use infraternal_plugin_api::login_access::Account;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Sqlite, Transaction};
use std::collections::{BTreeMap, BTreeSet};

/// Look up one rule by its existing list identity.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleRef {
    /// The visible mesh-wide starter.
    Starter,
    /// Mesh network rule.
    Network {
        /// The canonical name from the Mesh list.
        name: String,
    },
    /// Login access rule.
    Login {
        /// The numeric ID from the login access list.
        id: i64,
    },
}

/// A proposed rule change evaluated without writing it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleChange {
    /// Review replacing the own-machines starter through the existing owner action.
    ReplaceStarter {
        /// Whether the starter will allow new connections between mesh members.
        default_policy: DefaultPolicy,
    },
    /// Review an unsaved rule.
    Add {
        /// The same input as the actual rule creation.
        rule: GrantCreate,
    },
    /// Review deleting a saved rule.
    Remove {
        /// The name of the rule to remove.
        name: String,
    },
    /// Review adding a login selector.
    LoginAdd {
        /// Same subject, host and account selectors as the login settings.
        rule: super::rule_impact::LoginDraft,
    },
    /// Review removing a login selector by ID.
    LoginRemove {
        /// The rule ID.
        id: i64,
    },
}

/// One bounded page of a change preview.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    /// Proposed change, repeated with each page.
    pub change: RuleChange,
    /// Revision and position from the prior page.
    pub cursor: Option<MeshCursor>,
    /// Browser receipt from the previous page. Read-only key callers omit it.
    pub continuation: Option<String>,
}

impl RuleRef {
    /// Reject invalid selectors before database access.
    pub(super) fn validate(&self) -> Result<(), MeshApiError> {
        match self {
            Self::Starter => Ok(()),
            Self::Network { name } => validate_name(name),
            Self::Login { id } if *id > 0 => Ok(()),
            Self::Login { .. } => Err(MeshApiError::InvalidInput),
        }
    }
}

impl Preview {
    /// Use the same shape and validation rules as the corresponding writes.
    pub(super) fn validate(&self) -> Result<(), MeshApiError> {
        match &self.change {
            RuleChange::ReplaceStarter { .. } => Ok(()),
            RuleChange::Remove { name } => validate_name(name),
            RuleChange::Add { rule } => {
                validate_name(&rule.name)?;
                validate_endpoint_shape(&rule.from)?;
                validate_endpoint_shape(&rule.to)?;
                draft_arrow(rule)
                    .validate()
                    .map_err(|_| MeshApiError::InvalidInput)
            }
            RuleChange::LoginAdd { rule } => rule.validate(),
            RuleChange::LoginRemove { id } if *id > 0 => Ok(()),
            RuleChange::LoginRemove { .. } => Err(MeshApiError::InvalidInput),
        }
    }
}

/// Interpret missing ports exactly as the rule creation action does.
pub(super) fn draft_arrow(input: &GrantCreate) -> Arrow {
    Arrow {
        id: RuleId(0),
        from: input.from.clone(),
        to: input.to.clone(),
        both_ways: input.both_ways,
        ports: input.ports.clone().unwrap_or(TrafficPolicy::All),
    }
}

/// An indexed view of display names and membership the caller may read.
struct DisplayInventory {
    /// Machine references and observed liveness by stable ID.
    nodes: BTreeMap<NodeId, (Entity, bool)>,
    /// Visible tag references and their visible members.
    tags: BTreeMap<String, (Entity, Vec<NodeId>)>,
    /// Publish assignments visible in the same filtered snapshot.
    publish_nodes: BTreeSet<NodeId>,
    /// Approved routes, visible to unscoped readers only.
    networks: BTreeMap<u64, Entity>,
}

impl DisplayInventory {
    /// Keep only the already-filtered references and approved route names.
    fn new<'a>(
        snapshot: MeshSnapshot,
        routes: impl IntoIterator<Item = &'a ApprovedNetwork>,
        global: bool,
    ) -> Self {
        let publish_nodes = snapshot
            .nodes
            .iter()
            .filter(|node| node.publish_assigned)
            .map(|node| node.node.id)
            .collect();
        Self {
            publish_nodes,
            nodes: snapshot
                .nodes
                .into_iter()
                .map(|node| {
                    let id = node.node.id;
                    (
                        id,
                        (
                            entity(EntityKind::Machine, id.0.to_string(), node.node.host),
                            node.live,
                        ),
                    )
                })
                .collect(),
            tags: snapshot
                .tags
                .into_iter()
                .map(|tag| {
                    let reference = entity(EntityKind::Tag, tag.name.clone(), tag.name.clone());
                    (tag.name, (reference, tag.members))
                })
                .collect(),
            networks: routes
                .into_iter()
                .filter(|_| global)
                .map(|route| {
                    let id = route.id.0;
                    (
                        id,
                        entity(
                            EntityKind::Network,
                            id.to_string(),
                            route.network.to_string(),
                        ),
                    )
                })
                .collect(),
        }
    }

    /// The visible selector supplied to the shared formatter.
    fn scope(&self, endpoint: &Endpoint) -> Scope<'_> {
        match endpoint {
            Endpoint::Node(id) => self
                .nodes
                .get(id)
                .map_or(Scope::Unknown, |(entity, _)| Scope::Entity(entity)),
            Endpoint::Tag(name) => self
                .tags
                .get(name)
                .map_or(Scope::Unknown, |(tag, members)| Scope::Tag {
                    tag,
                    count: members.len(),
                }),
            Endpoint::Network(id) => self
                .networks
                .get(&id.0)
                .map_or(Scope::Unknown, Scope::Entity),
            Endpoint::User(_) => Scope::Unknown,
        }
    }
}

/// Construct a stable reference from authorized display data.
fn entity(kind: EntityKind, id: String, name: String) -> Entity {
    Entity { kind, id, name }
}

/// The rule's exact before and after reach for one visible directed pair.
#[derive(Serialize)]
struct ReachChange<'a> {
    /// Initiating machine.
    from: &'a Entity,
    /// Destination machine or approved network.
    to: &'a Entity,
    /// Effective traffic before the proposed change.
    before: Value,
    /// Effective traffic after the proposed change.
    after: Value,
    /// Other visible rules for this pair, keyed by their name.
    other_rules: Vec<&'a str>,
    /// More visible covering rules exist beyond the bounded list.
    more_visible_rules: bool,
    /// One or more other matching rule details are hidden.
    hidden_rule_details: bool,
    /// Whether the initiating machine was observed online. This is a
    /// liveness hint, not a live connection count.
    source_online: bool,
    /// Plain points from the exact before and after values.
    points: Vec<Point>,
}

/// A tag may name several owners. State the starter's effect only when
/// this rule's concrete machine endpoints are known to share one owner.
fn own_machine_rule(arrow: &Arrow, owners: &crate::configuration::MeshOwners) -> bool {
    match (&arrow.from, &arrow.to) {
        (Endpoint::Node(from), Endpoint::Node(to)) => {
            crate::configuration::same_owner(owners, *from, *to)
        }
        _ => false,
    }
}

/// Effective reach for both sides of a proposed change. The old indexed
/// union is shared with enforcement. Only the selected rule changes.
fn reach_change(
    coordinator: &Coordinator,
    starter: AccessPolicy,
    owners: &crate::configuration::MeshOwners,
    control_plane: &TrafficPolicy,
    from: NodeId,
    to: &Endpoint,
    arrow: &Arrow,
    remove: bool,
) -> (TrafficPolicy, TrafficPolicy) {
    let exclude = remove.then_some(arrow.id);
    let mut explicit = match to {
        Endpoint::Node(id) => coordinator.granted_with(from, *id, exclude),
        Endpoint::Network(id) => coordinator.network_granted_with(from, *id, exclude),
        _ => unreachable!("preview expands targets to hosts or routed networks"),
    };
    let control_plane = if *to == Endpoint::Node(coordinator.server()) {
        control_plane
    } else {
        &TrafficPolicy::None
    };
    let target = if let Endpoint::Node(id) = to {
        Some(*id)
    } else {
        None
    };
    let starter = starter.for_pair(Some(owners), from, target);
    let without = effective_reach(Some(&explicit), starter, control_plane);
    explicit.union(&arrow.ports);
    let with = effective_reach(Some(&explicit), starter, control_plane);
    if remove {
        (with, without)
    } else {
        (without, with)
    }
}

/// The confirmation read before acquiring SQLite's writer.
pub(super) struct PreparedNetworkRemoval {
    /// Pin the reviewed rule revision and listener policy.
    pub(super) binding: NetworkBinding,
    /// Exact reach approved by the person who requested the deletion.
    pub(super) impact: NetworkImpact,
}

impl MeshService {
    /// Explain a saved rule using its current authority-filtered references.
    pub(super) async fn explain_access_rule(
        &self,
        actor: &str,
        rule: &RuleRef,
        now: i64,
    ) -> Result<Value, MeshApiError> {
        let mut tx = self.pool.begin().await.map_err(map_sql_error)?;
        let revision = rule_revision(&mut tx).await?;
        if matches!(rule, RuleRef::Starter) {
            view_access(&mut tx, actor).await?;
            let starter = super::read_starter_rule(&mut tx).await?;
            let points = explain_rule(RuleFacts::NetworkStarter { open: starter.open });
            let note = read_note(&mut tx, NoteKey::Starter).await?;
            let stamp = rule_edit_stamp(&mut tx, rule).await?;
            return Ok(
                json!({"revision":revision,"evaluated_at":now,"rule":starter,"points":points,"note":note,"edit_stamp":stamp}),
            );
        }
        let (points, note_key) = match rule {
            RuleRef::Starter => return Err(MeshApiError::InvalidInput),
            RuleRef::Network { name } => {
                let access = view_access(&mut tx, actor).await?;
                let saved = network_rule_for_read(&mut tx, &access, name).await?;
                let starter = super::read_starter_rule(&mut tx).await?;
                let owners = crate::settings::machine_owners(&mut tx).await?;
                let points = selected_network_points(
                    &mut tx,
                    &saved.arrow,
                    starter.open && own_machine_rule(&saved.arrow, &owners),
                )
                .await?;
                let id = i64::try_from(saved.arrow.id.0).map_err(|_| MeshApiError::Storage)?;
                (points, NoteKey::Network(id))
            }
            RuleRef::Login { id } => {
                require_login_editor(&mut tx, actor).await?;
                (login_points(&mut tx, *id).await?, NoteKey::Login(*id))
            }
        };
        let note = read_note(&mut tx, note_key).await?;
        let mut reply = json!({"points":points,"note":note});
        reply["revision"] = json!(revision);
        reply["edit_stamp"] = json!(rule_edit_stamp(&mut tx, rule).await?);
        reply["evaluated_at"] = json!(now);
        Ok(reply)
    }

    /// Check the receipt against the same snapshot used for authorization and impact.
    pub(super) async fn prepare_network_removal(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        actor: &str,
        session: &str,
        token: Option<&str>,
        rule: &MeshGrant,
    ) -> Result<PreparedNetworkRemoval, MeshApiError> {
        let revision = rule_revision(tx).await?;
        let binding = NetworkBinding {
            id: rule.arrow.id.0,
            name: rule.name.clone(),
            revision,
            control: self.store.current_control_plane(),
        };
        let impact =
            crate::review_receipt::network_impact(tx, actor, session, token, &binding, None)
                .await?;
        let prepared = PreparedNetworkRemoval { binding, impact };
        self.verify_removal_digest(tx, &prepared, rule).await?;
        Ok(prepared)
    }

    /// Recompute the grouped impact on the deferred read snapshot.
    /// Route approvals share the canonical route validator. Machine and tag
    /// rules load only IDs, memberships and relevant grants.
    async fn verify_removal_digest(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        prepared: &PreparedNetworkRemoval,
        rule: &MeshGrant,
    ) -> Result<(), MeshApiError> {
        #[cfg(feature = "cutoff-measure")]
        let _digest = crate::cutoff_measure::Stage::new(NodeId(0), 0, "network_delete_digest");
        let route_snapshot =
            if matches!(rule.arrow.to, Endpoint::Network(_)) && active_server(tx).await? {
                Some(self.store.removal_rule_snapshot(tx).await?)
            } else {
                None
            };
        let rules = RemovalRules::load(
            tx,
            &rule.arrow,
            route_snapshot.as_ref().map(|data| data.rule_policy().0),
        )
        .await?;
        let digest = if let Some(rules) = rules {
            let policy = crate::settings::mesh_policy(tx).await?;
            let digest = rules
                .scan(
                    &rule.arrow,
                    policy,
                    &prepared.binding.control,
                    |_| false,
                    false,
                )
                .digest;
            #[cfg(feature = "cutoff-measure")]
            if std::env::var_os("INFRATERNAL_CUTOFF_MEASURE").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                eprintln!("REMOVAL_GRANT_VISITS={}", rules.visits());
            }
            digest
        } else {
            Sha256::new().finalize().into()
        };
        if digest == prepared.impact.digest {
            Ok(())
        } else {
            Err(MeshApiError::Conflict)
        }
    }

    /// Fetch the current list with the same read checks and visibility rules.
    async fn rule_display(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        access: &ViewAccess,
        revision: i64,
        now: i64,
    ) -> Result<MeshSnapshot, MeshApiError> {
        let mut snapshot = filter_snapshot(
            read_snapshot(
                tx,
                revision,
                now,
                access.all,
                &access.tags,
                &self.invalid_hosts,
            )
            .await?,
            access.all,
            &access.tags,
        );
        for node in &mut snapshot.nodes {
            node.live |= self.presence.get(node.node.id).is_some();
        }
        Ok(snapshot)
    }

    /// Preview the draft against the same write scope as creation or removal.
    pub(super) async fn preview_access_rule(
        &self,
        actor: &str,
        request: Preview,
        now: i64,
    ) -> Result<Value, MeshApiError> {
        if let RuleChange::ReplaceStarter { default_policy } = &request.change {
            return crate::settings::preview_starter(
                &self.pool,
                &self.store,
                actor,
                self.review_session.as_deref(),
                *default_policy,
                request.cursor,
                request.continuation.as_deref(),
            )
            .await;
        }
        let mut tx = self.pool.begin().await.map_err(map_sql_error)?;
        let revision = rule_revision(&mut tx).await?;
        match &request.change {
            RuleChange::LoginAdd { rule } => {
                require_login_editor(&mut tx, actor).await?;
                return preview_login(&mut tx, Some(rule), None, request.cursor, revision, now)
                    .await;
            }
            RuleChange::LoginRemove { id } => {
                require_login_editor(&mut tx, actor).await?;
                let mut reply =
                    preview_login(&mut tx, None, Some(*id), request.cursor, revision, now).await?;
                let stamp = reply["revision"].as_u64().ok_or(MeshApiError::Storage)?;
                let subject = crate::review_receipt::Subject::Login { id: *id, stamp };
                crate::review_receipt::attach_page_receipt(
                    &mut tx,
                    actor,
                    self.review_session.as_deref(),
                    subject,
                    request.cursor,
                    request.continuation.as_deref(),
                    &mut reply,
                )
                .await?;
                return Ok(reply);
            }
            RuleChange::Add { .. }
            | RuleChange::Remove { .. }
            | RuleChange::ReplaceStarter { .. } => {}
        }
        let access = view_access(&mut tx, actor).await?;
        let (arrow, removal) = match request.change {
            RuleChange::Add { rule } => (draft_arrow(&rule), None),
            RuleChange::Remove { name } => (
                network_rule_for_read(&mut tx, &access, &name).await?.arrow,
                Some(name),
            ),
            _ => return Err(MeshApiError::InvalidInput),
        };
        let remove = removal.is_some();
        let endpoints = [&arrow.from, &arrow.to];
        let mut requirements = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            if !access.all && matches!(endpoint, Endpoint::Network(_) | Endpoint::User(_)) {
                return Err(MeshApiError::NotFound);
            }
            let scopes = if remove {
                super::removal_endpoint_scopes(&mut tx, endpoint).await?
            } else {
                endpoint_scopes(&mut tx, endpoint).await?
            };
            if !access.all && !scopes.iter().any(|tag| access.tags.contains(tag)) {
                return Err(MeshApiError::NotFound);
            }
            requirements.push(scopes);
        }
        authorize(
            &mut tx,
            actor,
            MANAGE_GRANTS,
            &grant_requirements(&requirements),
        )
        .await?;
        let existing = if remove {
            None
        } else {
            duplicate_network_rule(&mut tx, &arrow, None).await?
        };
        let control = self.store.current_control_plane();
        let binding = removal.map(|name| NetworkBinding {
            id: arrow.id.0,
            name,
            revision,
            control: control.clone(),
        });
        let mut impact = match (&binding, request.cursor, self.review_session.as_deref()) {
            (Some(binding), Some(cursor), Some(session)) => Some(
                crate::review_receipt::network_impact(
                    &mut tx,
                    actor,
                    session,
                    request.continuation.as_deref(),
                    binding,
                    Some(cursor),
                )
                .await?,
            ),
            _ => None,
        };
        let mut reply = if remove && !active_server(&mut tx).await? {
            if request.cursor.is_some() {
                return Err(MeshApiError::Conflict);
            }
            let points = selected_network_points(&mut tx, &arrow, false).await?;
            impact = Some(NetworkImpact {
                digest: Sha256::new().finalize().into(),
                first: Vec::new(),
            });
            dormant_preview(revision, now, &points)
        } else {
            let snapshot = self.rule_display(&mut tx, &access, revision, now).await?;
            let policy = if remove {
                None
            } else {
                Some(self.store.rule_snapshot(&mut tx, snapshot.revision).await?)
            };
            let route_snapshot = if remove && matches!(arrow.to, Endpoint::Network(_)) {
                Some(self.store.removal_rule_snapshot(&mut tx).await?)
            } else {
                None
            };
            let rules = if remove {
                RemovalRules::load(
                    &mut tx,
                    &arrow,
                    route_snapshot.as_ref().map(|data| data.rule_policy().0),
                )
                .await?
            } else {
                None
            };
            if remove && rules.is_none() {
                if request.cursor.is_some() {
                    return Err(MeshApiError::Conflict);
                }
                impact = Some(NetworkImpact {
                    digest: Sha256::new().finalize().into(),
                    first: Vec::new(),
                });
                dormant_preview(
                    revision,
                    now,
                    &selected_network_points(&mut tx, &arrow, false).await?,
                )
            } else {
                let (coordinator, default, owners) = if let Some(policy) = &policy {
                    let (coordinator, default, actual_control) = policy.rule_policy();
                    if control != *actual_control {
                        return Err(MeshApiError::Conflict);
                    }
                    (Some(coordinator), default, policy.owners())
                } else {
                    (
                        None,
                        crate::settings::mesh_policy(&mut tx).await?,
                        rules.as_ref().ok_or(MeshApiError::Storage)?.owners(),
                    )
                };
                preview_network(
                    snapshot,
                    coordinator,
                    owners,
                    default,
                    &control,
                    &arrow,
                    request.cursor,
                    access.all,
                    now,
                    &mut impact,
                    rules.as_ref(),
                )?
            }
        };
        if let Some(name) = existing {
            // The proposal passed the write check for both endpoints. Ensure
            // the saved rule also passes the normal read check before linking.
            match network_rule_for_read(&mut tx, &access, &name).await {
                Ok(_) => existing_rule(&mut reply, json!({"kind":"network","name":name})),
                Err(MeshApiError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        if let (Some(binding), Some(impact)) = (binding, impact)
            && reply["complete"] != false
        {
            crate::review_receipt::attach_network_review(
                &mut tx,
                actor,
                self.review_session.as_deref(),
                binding,
                impact,
                request.cursor,
                request.continuation.as_deref(),
                &mut reply,
            )
            .await?;
        }
        Ok(reply)
    }
}

/// Check a completed login removal review at the existing Mesh SSH writer.
///
/// # Errors
/// Rejects expired, missing, cross-session or stale reviews and dead sessions.
pub async fn validate_login_removal_review(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    session: &str,
    id: i64,
    token: Option<&str>,
) -> Result<(), MeshApiError> {
    require_login_editor(tx, actor).await?;
    let revision = rule_revision(tx).await?;
    let reply = preview_login(tx, None, Some(id), None, revision, 0).await?;
    let stamp = reply["revision"].as_u64().ok_or(MeshApiError::Storage)?;
    crate::review_receipt::verify(
        tx,
        actor,
        session,
        token,
        &crate::review_receipt::Subject::Login { id, stamp },
    )
    .await
}

/// A revision read establishes a SQLite snapshot for authorization and display.
pub(super) async fn rule_revision(tx: &mut Transaction<'_, Sqlite>) -> Result<i64, MeshApiError> {
    sqlx::query_scalar("SELECT revision FROM mesh_state WHERE singleton=1")
        .fetch_one(&mut **tx)
        .await
        .map_err(map_sql_error)
}

/// Bind a note editor to the rule lifetime, including login edits that do not
/// advance the Mesh revision.
pub(super) async fn rule_edit_stamp(
    tx: &mut Transaction<'_, Sqlite>,
    rule: &RuleRef,
) -> Result<u64, MeshApiError> {
    let revision = rule_revision(tx).await?;
    let login_change: Option<i64> = if let RuleRef::Login { id } = rule {
        sqlx::query_scalar("SELECT max(id) FROM mesh_audit WHERE action IN ('mesh-ssh.login-rule-add','mesh-ssh.login-rule-remove') AND resource=?")
            .bind(id.to_string()).fetch_one(&mut **tx).await.map_err(map_sql_error)?
    } else {
        None
    };
    Ok(super::rule_impact::snapshot_stamp(&format!(
        "{revision}:{login_change:?}:{rule:?}"
    )))
}

/// Read a named rule using the same endpoint visibility as the Mesh list.
pub(super) async fn network_rule_for_read(
    tx: &mut Transaction<'_, Sqlite>,
    access: &ViewAccess,
    name: &str,
) -> Result<MeshGrant, MeshApiError> {
    let saved = read_grant_by_name(tx, name).await?;
    for endpoint in [&saved.arrow.from, &saved.arrow.to] {
        match endpoint {
            Endpoint::Tag(tag) if access.all || access.tags.contains(tag) => {}
            Endpoint::Node(id) => {
                let id = node_id(id.0)?;
                let name: Option<String> =
                    sqlx::query_scalar("SELECT name FROM mesh_nodes WHERE id=?")
                        .bind(id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(map_sql_error)?;
                if name
                    .as_deref()
                    .is_some_and(|name| validate_host(name).is_err())
                {
                    return Err(MeshApiError::NotFound);
                }
                if !access.all
                    && !endpoint_scopes(tx, endpoint)
                        .await?
                        .iter()
                        .any(|tag| access.tags.contains(tag))
                {
                    return Err(MeshApiError::NotFound);
                }
            }
            Endpoint::Network(_) if access.all => {}
            _ => return Err(MeshApiError::NotFound),
        }
    }
    Ok(saved)
}

/// Publish notes use only concrete machine endpoints the caller may read.
fn destination_nodes(arrow: &Arrow) -> impl Iterator<Item = NodeId> {
    [Some(&arrow.to), arrow.both_ways.then_some(&arrow.from)]
        .into_iter()
        .flatten()
        .filter_map(|endpoint| match endpoint {
            Endpoint::Node(id) => Some(*id),
            _ => None,
        })
}

/// Resolve the endpoints of one arrow without walking the full rule catalogue.
async fn selected_network_points(
    tx: &mut Transaction<'_, Sqlite>,
    arrow: &Arrow,
    open_starter: bool,
) -> Result<Vec<infraternal_mesh::rule_explanation::Point>, MeshApiError> {
    let from = selected_scope(tx, &arrow.from).await?;
    let to = selected_scope(tx, &arrow.to).await?;
    let mut destinations = destination_nodes(arrow).filter_map(|id| i64::try_from(id.0).ok());
    let publish_target = if let Some(first) = destinations.next() {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM mesh_nodes WHERE id IN (?,?) AND publish_assigned=1)",
        )
        .bind(first)
        .bind(destinations.next())
        .fetch_one(&mut **tx)
        .await
        .map_err(map_sql_error)?
    } else {
        false
    };
    Ok(explain_rule(RuleFacts::Network {
        from: from.scope(),
        to: to.scope(),
        both_ways: arrow.both_ways,
        traffic: &arrow.ports,
        https: false,
        open_starter,
        publish_target,
    }))
}

/// Resolved snapshot facts that own their display strings.
enum ResolvedScope {
    /// An existing fixed endpoint.
    Fixed(Entity),
    /// An existing tag and its current matched count.
    Tag(Entity, usize),
    /// A fixed selector whose ID no longer exists.
    Deleted,
    /// The entity exists in inventory but does not participate in the mesh.
    Unavailable,
}

impl ResolvedScope {
    /// Borrow the facts for the pure formatter.
    fn scope(&self) -> Scope<'_> {
        match self {
            Self::Fixed(entity) => Scope::Entity(entity),
            Self::Tag(tag, count) => Scope::Tag { tag, count: *count },
            Self::Deleted => Scope::Deleted,
            Self::Unavailable => Scope::Unknown,
        }
    }
}

/// Fetch the visible selector's display facts using its fixed ID or tag name.
async fn selected_scope(
    tx: &mut Transaction<'_, Sqlite>,
    endpoint: &Endpoint,
) -> Result<ResolvedScope, MeshApiError> {
    match endpoint {
        Endpoint::Node(id) => {
            let row: Option<(String, bool)> =
                sqlx::query_as("SELECT name,dataplane_host IS NOT NULL FROM mesh_nodes WHERE id=?")
                    .bind(node_id(id.0)?)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(map_sql_error)?;
            Ok(match row {
                Some((name, true)) if validate_host(&name).is_ok() => {
                    ResolvedScope::Fixed(entity(EntityKind::Machine, id.0.to_string(), name))
                }
                Some(_) => ResolvedScope::Unavailable,
                None => ResolvedScope::Deleted,
            })
        }
        Endpoint::Tag(name) => {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM mesh_tag_members AS t JOIN mesh_nodes AS n ON n.id=t.node_id
                 WHERE t.tag_name=? AND n.dataplane_host IS NOT NULL",
            )
            .bind(name)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_sql_error)?;
            Ok(ResolvedScope::Tag(
                entity(EntityKind::Tag, name.clone(), name.clone()),
                usize::try_from(count).map_err(|_| MeshApiError::Storage)?,
            ))
        }
        Endpoint::Network(id) => {
            let network: Option<String> = sqlx::query_scalar(
                "SELECT network FROM mesh_routes WHERE id=? AND approved_at IS NOT NULL",
            )
            .bind(i64::try_from(id.0).map_err(|_| MeshApiError::Storage)?)
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_sql_error)?;
            Ok(network.map_or(ResolvedScope::Unavailable, |network| {
                ResolvedScope::Fixed(entity(EntityKind::Network, id.0.to_string(), network))
            }))
        }
        Endpoint::User(_) => Err(MeshApiError::InvalidInput),
    }
}

/// Login settings and their notes share the existing administrator authority.
pub(super) async fn require_login_editor(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
) -> Result<(), MeshApiError> {
    super::require_starter_admin(tx, actor).await
}

/// The visible person and target of a stored login rule.
async fn login_points(
    tx: &mut Transaction<'_, Sqlite>,
    id: i64,
) -> Result<Vec<infraternal_mesh::rule_explanation::Point>, MeshApiError> {
    let row: (Option<String>, String, Option<String>, Option<Vec<u8>>) =
        sqlx::query_as("SELECT subject,account_kind,account,host_id FROM login_rules WHERE id=?")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_sql_error)?
            .ok_or(MeshApiError::NotFound)?;
    let (subject, kind, account, host) = row;
    let person = match &subject {
        Some(id) => Some(person_entity(tx, id).await?),
        None => None,
    };
    let target = match host.as_deref() {
        Some([]) => Some(entity(
            EntityKind::Machine,
            "server".into(),
            "the server host".into(),
        )),
        Some(bytes) => {
            let id = uuid::Uuid::from_slice(bytes)
                .map_err(|_| MeshApiError::Storage)?
                .to_string();
            let name: Option<Option<String>> = sqlx::query_scalar("SELECT hostname FROM remote_hosts WHERE id=? AND revoked_at IS NULL AND mode IN ('rootless','rootful')")
                .bind(bytes).fetch_optional(&mut **tx).await.map_err(map_sql_error)?;
            name.map(|name| {
                entity(
                    EntityKind::Machine,
                    id,
                    name.unwrap_or_else(|| "the unnamed host".to_owned()),
                )
            })
        }
        None => None,
    };
    let where_ = match (target.as_ref(), host.as_ref()) {
        (Some(target), _) => Scope::Entity(target),
        (None, Some(_)) => Scope::Deleted,
        (None, None) => Scope::All("any host"),
    };
    let account = match (kind.as_str(), account) {
        ("own", None) => Account::OwnUsername,
        ("any", None) => Account::Any,
        ("named", Some(name)) => Account::Named(name),
        _ => return Err(MeshApiError::Storage),
    };
    Ok(explain_rule(RuleFacts::Login {
        who: person
            .as_ref()
            .map_or(Scope::All("Everyone"), Scope::Entity),
        where_,
        account: &account,
    }))
}

/// Resolve a person's current name from the stable role or login subject ID.
async fn person_entity(tx: &mut Transaction<'_, Sqlite>, id: &str) -> Result<Entity, MeshApiError> {
    let name: String = sqlx::query_scalar("SELECT username FROM users WHERE id=?")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sql_error)?
        .ok_or(MeshApiError::NotFound)?;
    Ok(entity(EntityKind::Person, id.to_owned(), name))
}

/// Read a selector's bound machines for the creation summary.
pub(super) async fn active_selector(
    tx: &mut Transaction<'_, Sqlite>,
    selector: &Endpoint,
) -> Result<BTreeSet<NodeId>, MeshApiError> {
    let nodes: Vec<i64> = match selector {
        Endpoint::Node(id) => sqlx::query_scalar(
            "SELECT id FROM mesh_nodes WHERE id=? AND dataplane_host IS NOT NULL",
        )
        .bind(node_id(id.0)?)
        .fetch_all(&mut **tx)
        .await
        .map_err(map_sql_error)?,
        Endpoint::Tag(tag) => sqlx::query_scalar(
            "SELECT m.node_id FROM mesh_tag_members m JOIN mesh_nodes n ON n.id=m.node_id
            WHERE m.tag_name=? AND n.dataplane_host IS NOT NULL",
        )
        .bind(tag)
        .fetch_all(&mut **tx)
        .await
        .map_err(map_sql_error)?,
        _ => Vec::new(),
    };
    nodes
        .into_iter()
        .map(|id| {
            u64::try_from(id)
                .map(NodeId)
                .map_err(|_| MeshApiError::Storage)
        })
        .collect()
}

/// Count directed pairs from selectors without walking the Cartesian product.
pub(super) fn directed_pair_count(
    sources: &BTreeSet<NodeId>,
    targets: &BTreeSet<NodeId>,
    router: Option<NodeId>,
    both_ways: bool,
) -> usize {
    if let Some(router) = router {
        return sources.len() - usize::from(sources.contains(&router));
    }
    let overlap = sources.intersection(targets).count();
    let forward = sources.len() * targets.len() - overlap;
    if both_ways {
        forward * 2 - overlap * overlap.saturating_sub(1)
    } else {
        forward
    }
}

/// Check the same binding used by the coordinator to identify its server.
async fn active_server(tx: &mut Transaction<'_, Sqlite>) -> Result<bool, MeshApiError> {
    sqlx::query_scalar(concat!(
        "SELECT EXISTS(SELECT 1 FROM mesh_nodes WHERE unhex(dataplane_host,'-')=",
        infraternal_plugin_api::marked_server_device_sql!(),
        ")"
    ))
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sql_error)
}

/// Address pair slots by ordinal. A later page skips in constant time even
/// when an early rule expands to hundreds of thousands of potential pairs.
fn directed_slots<'a>(
    sources: &'a [NodeId],
    targets: &'a [NodeId],
    source_members: &'a BTreeSet<NodeId>,
    target_members: &'a BTreeSet<NodeId>,
    arrow: &'a Arrow,
    router: Option<NodeId>,
) -> impl Iterator<Item = Option<(NodeId, Endpoint)>> + 'a {
    let network = match (router, &arrow.to) {
        (Some(router), Endpoint::Network(id)) => Some((router, *id)),
        _ => None,
    };
    let forward = sources.len() * targets.len();
    let slots = if network.is_some() {
        sources.len()
    } else {
        forward * if arrow.both_ways { 2 } else { 1 }
    };
    (0..slots).map(move |index| {
        if let Some((router, id)) = network {
            let from = sources[index];
            return (from != router).then_some((from, Endpoint::Network(id)));
        }
        let (from, to) = if index < forward {
            (
                sources[index / targets.len()],
                targets[index % targets.len()],
            )
        } else {
            let index = index - forward;
            let from = targets[index / sources.len()];
            let to = sources[index % sources.len()];
            // Forward slots already own intersections with the reverse direction.
            if source_members.contains(&from) && target_members.contains(&to) {
                return None;
            }
            (from, to)
        };
        (from != to).then_some((from, Endpoint::Node(to)))
    })
}

/// Hash exact canonical ports without JSON or printable details.
pub(super) fn hash_policy(hash: &mut Sha256, policy: &TrafficPolicy) {
    match policy {
        TrafficPolicy::None => hash.update([0]),
        TrafficPolicy::All => hash.update([1]),
        TrafficPolicy::Ports(ports) => {
            hash.update([2]);
            hash.update(u32::try_from(ports.len()).unwrap_or(u32::MAX).to_be_bytes());
            for port in ports {
                hash.update([u8::from(port.protocol == Protocol::Udp)]);
                hash.update(port.number.to_be_bytes());
            }
        }
    }
}

/// A saved selector outside the active checker lends no current reach.
fn dormant_preview(revision: impl Serialize, now: i64, points: &[Point]) -> Value {
    json!({"revision":revision,"evaluated_at":now,"complete":true,"reason":"rule_not_in_active_mesh",
        "points":points,"pairs":[],"total_pairs":0,"live_connections":"unavailable"})
}

/// Compare indexed canonical reach only for pairs the proposed arrow can affect.
fn preview_network(
    snapshot: MeshSnapshot,
    coordinator: Option<&Coordinator>,
    owners: &crate::configuration::MeshOwners,
    default: AccessPolicy,
    control_plane: &TrafficPolicy,
    arrow: &Arrow,
    cursor: Option<MeshCursor>,
    global: bool,
    now: i64,
    impact: &mut Option<NetworkImpact>,
    rules: Option<&RemovalRules>,
) -> Result<Value, MeshApiError> {
    let revision = snapshot.revision;
    let remove = rules.is_some();
    let stamp = super::rule_impact::snapshot_stamp(&format!(
        "{revision}:{arrow:?}:{remove}:{control_plane:?}"
    ));
    if cursor.is_some_and(|cursor| cursor.revision != stamp) {
        return Err(MeshApiError::Conflict);
    }
    let endpoint_members = |selector: &Endpoint| {
        if let Some(rules) = rules {
            rules.endpoint(selector)
        } else {
            coordinator.map_or_else(BTreeSet::new, |model| model.endpoint(selector))
        }
    };
    let server = rules
        .map(RemovalRules::server)
        .or_else(|| coordinator.map(Coordinator::server));
    let approved_networks = coordinator
        .into_iter()
        .flat_map(|model| model.networks().values())
        .chain(rules.and_then(RemovalRules::route));
    let names: BTreeMap<_, _> = snapshot
        .grants
        .iter()
        .map(|grant| (grant.arrow.id, grant.name.clone()))
        .collect();
    let inventory = DisplayInventory::new(snapshot, approved_networks, global);
    let points = explain_rule(RuleFacts::Network {
        from: inventory.scope(&arrow.from),
        to: inventory.scope(&arrow.to),
        both_ways: arrow.both_ways,
        traffic: &arrow.ports,
        https: false,
        publish_target: destination_nodes(arrow).any(|id| inventory.publish_nodes.contains(&id)),
        open_starter: default.default == DefaultPolicy::Allow && own_machine_rule(arrow, owners),
    });
    if let Some(rules) = rules
        && impact.is_none()
    {
        *impact = Some(rules.scan(
            arrow,
            default,
            control_plane,
            |node| inventory.nodes.contains_key(&node),
            global,
        ));
    }
    if [&arrow.from, &arrow.to].iter().any(
        |endpoint| matches!(endpoint, Endpoint::Node(_) if endpoint_members(endpoint).is_empty()),
    ) {
        if remove {
            if cursor.is_some() {
                return Err(MeshApiError::Conflict);
            }
            return Ok(dormant_preview(revision, now, &points));
        }
        return Ok(
            json!({"revision":revision,"evaluated_at":now,"complete":false,
            "reason":"machine_not_in_active_mesh"}),
        );
    }
    let visible_members = |endpoint: &Endpoint| -> BTreeSet<NodeId> {
        endpoint_members(endpoint)
            .into_iter()
            .filter(|id| inventory.nodes.contains_key(id))
            .collect()
    };
    let sources = visible_members(&arrow.from);
    let targets_members = visible_members(&arrow.to);
    // Count visible directed pairs from membership. Avoid evaluating the
    // Cartesian product just to disclose how many pairs the review covers.
    let router = match arrow.to {
        Endpoint::Network(id) => rules
            .and_then(RemovalRules::route)
            .or_else(|| coordinator.and_then(|model| model.networks().get(&id)))
            .map(|network| network.router),
        _ => None,
    };
    let total_pairs = directed_pair_count(&sources, &targets_members, router, arrow.both_ways);
    // Cap the number shown in the summary, never the digested class product.
    let more_pairs = total_pairs > super::REVIEW_SUMMARY_PAIRS;
    let total_pairs = if more_pairs {
        super::REVIEW_SUMMARY_PAIRS
    } else {
        total_pairs
    };
    let first = impact
        .as_ref()
        .map_or(&[][..], |impact| impact.first.as_slice());
    let visible = |(from, to): &(NodeId, Endpoint)| {
        inventory.nodes.contains_key(from)
            && match to {
                Endpoint::Node(id) => inventory.nodes.contains_key(id),
                Endpoint::Network(id) => inventory.networks.contains_key(&id.0),
                _ => false,
            }
    };
    let source_ids: Vec<_> = sources.iter().copied().collect();
    let target_ids: Vec<_> = targets_members.iter().copied().collect();
    // Bound the display stream even when the digest covers a much larger rule.
    // The sorted gains occupy the first slots before ordinary pairs.
    let display_limit = if remove && more_pairs {
        super::REVIEW_SUMMARY_PAIRS
    } else {
        usize::MAX
    };
    let pairs = first
        .iter()
        .cloned()
        .map(|pair| visible(&pair).then_some(pair))
        .chain(
            directed_slots(
                &source_ids,
                &target_ids,
                &sources,
                &targets_members,
                arrow,
                router,
            )
            .map(|pair| pair.filter(|pair| !first.contains(pair))),
        )
        .take(display_limit);
    // Keep initial removal confirmation below the browser frame budget.
    let page_limit = if remove && cursor.is_none() { 8 } else { 32 };
    let mut rows = Vec::new();
    let mut remaining = PAGE_ITEM_BYTES - 2048;
    let mut offset = cursor.map_or(0, |cursor| cursor.offset);
    let start = offset;
    for (index, pair) in pairs.enumerate().skip(offset) {
        if index - start >= 256 {
            return Ok(
                json!({"revision":revision,"evaluated_at":now,"points":points,"pairs":rows,"total_pairs":total_pairs,"more_pairs":more_pairs,
                "live_connections":"unavailable","next_cursor":MeshCursor { revision:stamp, offset }}),
            );
        }
        let next_offset = index + 1;
        let Some((from, to)) = pair else {
            offset = next_offset;
            continue;
        };
        let target = inventory.scope(&to).reference();
        let (Some((source, online)), Some(target)) = (inventory.nodes.get(&from), target) else {
            offset = next_offset;
            continue;
        };
        if rows.len() == page_limit {
            return Ok(
                json!({"revision":revision,"evaluated_at":now,"points":points,"pairs":rows,"total_pairs":total_pairs,"more_pairs":more_pairs,
                    "live_connections":"unavailable","next_cursor":MeshCursor {revision:stamp,offset}}),
            );
        }
        let mut cover: Vec<&str> = Vec::new();
        let mut hidden = false;
        let mut more = false;
        let mut cover_rule = |rule: &Arrow| {
            if remove && rule.id == arrow.id {
                return;
            }
            if let Some(name) = names.get(&rule.id) {
                if cover.len() < 16 {
                    cover.push(name);
                } else {
                    more = true;
                }
            } else {
                hidden = true;
            }
        };
        let (before, after) = if let Some(rules) = rules {
            let control = if matches!(to, Endpoint::Node(id) if Some(id) == server) {
                control_plane
            } else {
                &TrafficPolicy::None
            };
            rules.reach(from, &to, arrow, default, control, &mut cover_rule)
        } else {
            let coordinator = coordinator.ok_or(MeshApiError::Storage)?;
            match to {
                Endpoint::Node(id) => coordinator
                    .covering_rules(from, id)
                    .for_each(&mut cover_rule),
                Endpoint::Network(id) => coordinator
                    .covering_network_rules(from, id)
                    .for_each(&mut cover_rule),
                _ => unreachable!("preview targets are expanded above"),
            }
            reach_change(
                coordinator,
                default,
                owners,
                control_plane,
                from,
                &to,
                arrow,
                false,
            )
        };
        let points_for_pair = explain_reach(source, &target, &before, &after, *online, hidden);
        let row = ReachChange {
            from: source,
            to: &target,
            before: crate::review_ports::wire_policy(&before),
            after: crate::review_ports::wire_policy(&after),
            other_rules: cover,
            more_visible_rules: more,
            hidden_rule_details: hidden,
            source_online: *online,
            points: points_for_pair,
        };
        let value = serde_json::to_value(row).map_err(|_| MeshApiError::Storage)?;
        let size = value.to_string().len() + 1;
        if size > remaining {
            if rows.is_empty() {
                return Err(MeshApiError::InvalidInput);
            }
            return Ok(
                json!({"revision":revision,"evaluated_at":now,"points":points,"pairs":rows,"total_pairs":total_pairs,"more_pairs":more_pairs,"live_connections":"unavailable","next_cursor":MeshCursor {revision:stamp,offset}}),
            );
        }
        remaining -= size;
        rows.push(value);
        offset = next_offset;
    }
    Ok(
        json!({"revision":revision,"evaluated_at":now,"points":points,"pairs":rows,"total_pairs":total_pairs,"more_pairs":more_pairs,"live_connections":"unavailable"}),
    )
}
