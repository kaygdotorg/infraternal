//! Match saved arrows over member classes without expanding their pair index.

use super::{
    MeshApiError, MeshGrant, decode_grant, map_sql_error, parse_endpoint, rule_review::hash_policy,
};
use crate::{
    configuration::{AccessPolicy, MeshOwners, effective_reach},
    review_receipt::NetworkImpact,
};
use infraternal_mesh::{
    coordinator::Coordinator,
    model::NodeId,
    networks::ApprovedNetwork,
    rules::{Arrow, Endpoint, Port, Protocol, TrafficPolicy},
};
use sha2::{Digest, Sha256};
use sqlx::{Row, Sqlite, Transaction};
use std::collections::{BTreeMap, BTreeSet};

/// Unexpanded arrows and selector membership on the same SQLite snapshot.
pub(super) struct RemovalRules {
    grants: Vec<MeshGrant>,
    outgoing: BTreeMap<Endpoint, BTreeMap<Endpoint, Vec<usize>>>,
    selectors: BTreeMap<NodeId, Vec<Endpoint>>,
    #[cfg(feature = "cutoff-measure")]
    visits: std::cell::Cell<u64>,
    members: BTreeMap<Endpoint, BTreeSet<NodeId>>,
    server: NodeId,
    route: Option<ApprovedNetwork>,
    owners: MeshOwners,
}

impl RemovalRules {
    /// Read only reach inputs. Network selectors reuse the coordinator's
    /// route validation because allocation ranges can invalidate an approval.
    pub(super) async fn load(
        tx: &mut Transaction<'_, Sqlite>,
        selected: &Arrow,
        route_snapshot: Option<&Coordinator>,
    ) -> Result<Option<Self>, MeshApiError> {
        // The server node is the server's own device, by the server agent mark (#1116).
        let inventory: Vec<(i64, bool)> = sqlx::query_as(concat!(
            "SELECT id,COALESCE(unhex(dataplane_host,'-')=",
            infraternal_plugin_api::marked_server_device_sql!(),
            ",0) FROM mesh_nodes WHERE dataplane_host IS NOT NULL ORDER BY id"
        ))
        .fetch_all(&mut **tx)
        .await
        .map_err(map_sql_error)?;
        let mut active = BTreeSet::new();
        let mut server = None;
        for (id, is_server) in inventory {
            let id = NodeId(u64::try_from(id).map_err(|_| MeshApiError::Storage)?);
            if is_server {
                server = Some(id);
            }
            active.insert(id);
        }
        let Some(server) = server else {
            return Ok(None);
        };
        let route = if let Endpoint::Network(id) = selected.to {
            let Some(route) =
                route_snapshot.and_then(|coordinator| coordinator.networks().get(&id))
            else {
                return Ok(None);
            };
            Some(*route)
        } else {
            None
        };
        let mut tags = BTreeMap::<String, BTreeSet<NodeId>>::new();
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT tag_name,node_id FROM mesh_tag_members ORDER BY tag_name,node_id",
        )
        .fetch_all(&mut **tx)
        .await
        .map_err(map_sql_error)?;
        for (tag, id) in rows {
            let id = NodeId(u64::try_from(id).map_err(|_| MeshApiError::Storage)?);
            if active.contains(&id) {
                tags.entry(tag).or_default().insert(id);
            }
        }
        let endpoint = |selector: &Endpoint| -> BTreeSet<NodeId> {
            match selector {
                Endpoint::Node(id) if active.contains(id) => [*id].into(),
                Endpoint::Tag(tag) => tags.get(tag).cloned().unwrap_or_default(),
                _ => BTreeSet::new(),
            }
        };
        let from = endpoint(&selected.from);
        let to = endpoint(&selected.to);
        let candidates: BTreeSet<_> = from.union(&to).copied().collect();
        let mut members =
            BTreeMap::from([(selected.from.clone(), from), (selected.to.clone(), to)]);
        let route_name = route.as_ref().map(|route| route.id.0.to_string());
        let rows = sqlx::query(
            "SELECT id,name,from_kind,from_value,to_kind,to_value,both_ways,ports_json FROM mesh_grants
             WHERE (? IS NULL AND to_kind <> 'network') OR (to_kind='network' AND to_value=?) ORDER BY id",
        ).bind(route_name.as_deref()).bind(route_name.as_deref())
            .fetch_all(&mut **tx).await.map_err(map_sql_error)?;
        let mut grants = Vec::new();
        for row in rows {
            let from = parse_endpoint(
                row.try_get("from_kind").map_err(map_sql_error)?,
                row.try_get("from_value").map_err(map_sql_error)?,
            )?;
            let to = parse_endpoint(
                row.try_get("to_kind").map_err(map_sql_error)?,
                row.try_get("to_value").map_err(map_sql_error)?,
            )?;
            let mut has_member = |selector: &Endpoint| {
                !members
                    .entry(selector.clone())
                    .or_insert_with(|| {
                        endpoint(selector)
                            .intersection(&candidates)
                            .copied()
                            .collect()
                    })
                    .is_empty()
            };
            if has_member(&from) && (route.is_some() || has_member(&to)) {
                grants.push(decode_grant(&row)?);
            }
        }
        // Index grant directions by source and destination selector. A
        // class pair looks up just its own selector combinations.
        let mut outgoing = BTreeMap::<Endpoint, BTreeMap<Endpoint, Vec<usize>>>::new();
        for (index, grant) in grants.iter().enumerate() {
            let arrow = &grant.arrow;
            let mut direction = |from: &Endpoint, to: &Endpoint| {
                outgoing
                    .entry(from.clone())
                    .or_default()
                    .entry(to.clone())
                    .or_default()
                    .push(index);
            };
            direction(&arrow.from, &arrow.to);
            if route.is_none() && arrow.both_ways && arrow.from != arrow.to {
                direction(&arrow.to, &arrow.from);
            }
        }
        let mut selectors = BTreeMap::<NodeId, Vec<Endpoint>>::new();
        for (selector, nodes) in &members {
            for node in nodes {
                selectors.entry(*node).or_default().push(selector.clone());
            }
        }
        Ok(Some(Self {
            grants,
            outgoing,
            selectors,
            #[cfg(feature = "cutoff-measure")]
            visits: std::cell::Cell::default(),
            members,
            server,
            route,
            owners: crate::settings::machine_owners(tx).await?,
        }))
    }

    /// The ownership snapshot shared with displayed and confirmation reach.
    pub(super) fn owners(&self) -> &MeshOwners {
        &self.owners
    }

    /// Return the saved selector's active members from this same snapshot.
    pub(super) fn endpoint(&self, selector: &Endpoint) -> BTreeSet<NodeId> {
        self.members.get(selector).cloned().unwrap_or_default()
    }

    /// Return the bound server, which receives separate control-plane access.
    pub(super) fn server(&self) -> NodeId {
        self.server
    }

    /// Return the selected subnet only if its approval is still usable.
    pub(super) fn route(&self) -> Option<&ApprovedNetwork> {
        self.route.as_ref()
    }

    /// Match an arrow against a concrete pair or the representatives of two classes.
    fn matches(&self, arrow: &Arrow, from: NodeId, to: &Endpoint) -> bool {
        let member = |selector: &Endpoint, node: NodeId| {
            self.members
                .get(selector)
                .is_some_and(|set| set.contains(&node))
        };
        match to {
            Endpoint::Node(to) => {
                member(&arrow.from, from) && member(&arrow.to, *to)
                    || arrow.both_ways && member(&arrow.to, from) && member(&arrow.from, *to)
            }
            Endpoint::Network(_) => &arrow.to == to && member(&arrow.from, from),
            _ => false,
        }
    }

    /// Use the same policy union and starter semantics as node compilation.
    pub(super) fn reach(
        &self,
        from: NodeId,
        to: &Endpoint,
        selected: &Arrow,
        policy: AccessPolicy,
        control: &TrafficPolicy,
        mut cover: impl FnMut(&Arrow),
    ) -> (TrafficPolicy, TrafficPolicy) {
        let mut without = TrafficPolicy::None;
        let destinations = if let Endpoint::Node(node) = to {
            self.selectors.get(node).map_or(&[][..], Vec::as_slice)
        } else {
            std::slice::from_ref(to)
        };
        let mut matched = BTreeSet::<&usize>::new();
        for from in self.selectors.get(&from).into_iter().flatten() {
            let Some(outgoing) = self.outgoing.get(from) else {
                continue;
            };
            for to in destinations {
                if let Some(grants) = outgoing.get(to) {
                    matched.extend(grants);
                }
            }
        }
        #[cfg(feature = "cutoff-measure")]
        self.visits
            .set(self.visits.get().saturating_add(matched.len() as u64));
        for index in matched {
            let grant = &self.grants[*index];
            if grant.arrow.id != selected.id {
                without.union(&grant.arrow.ports);
                cover(&grant.arrow);
            }
        }
        let target = if let Endpoint::Node(id) = to {
            Some(*id)
        } else {
            None
        };
        let policy = policy.for_pair(Some(&self.owners), from, target);
        let after = effective_reach(Some(&without), policy, control);
        without.union(&selected.ports);
        (effective_reach(Some(&without), policy, control), after)
    }

    /// Measure retained grant visits in the same request that verifies the digest.
    #[cfg(feature = "cutoff-measure")]
    pub(super) fn visits(&self) -> u64 {
        self.visits.get()
    }

    /// Hash reach once per matching class pair, including machine identities.
    pub(super) fn scan(
        &self,
        selected: &Arrow,
        policy: AccessPolicy,
        control: &TrafficPolicy,
        visible_node: impl Fn(NodeId) -> bool,
        visible_route: bool,
    ) -> NetworkImpact {
        let sources = &self.members[&selected.from];
        let targets = &self.members[&selected.to];
        let route = self.route.as_ref();
        // Index only memberships that actually occur. No dense class-by-rule
        // matrix or node-pair index is retained, even on a heterogeneous mesh.
        let mut signatures: BTreeMap<_, Vec<usize>> = sources
            .union(targets)
            .copied()
            .filter(|node| route.is_none_or(|route| route.router != *node))
            .map(|node| (node, Vec::new()))
            .collect();
        for (selector, members) in self.members.values().enumerate() {
            for node in members {
                if let Some(signature) = signatures.get_mut(node) {
                    signature.push(selector);
                }
            }
        }
        let mut classes = BTreeMap::<_, Vec<NodeId>>::new();
        for (node, signature) in signatures {
            classes
                .entry((node == self.server, self.owners.get(&node), signature))
                .or_default()
                .push(node);
        }
        let classes: Vec<_> = classes.into_values().collect();
        let visible: Vec<Vec<_>> = classes
            .iter()
            .map(|class| {
                class
                    .iter()
                    .copied()
                    .filter(|&node| visible_node(node))
                    .take(9)
                    .collect()
            })
            .collect();
        let mut hash = Sha256::new();
        hash.update([u8::from(route.is_some())]);
        if let Some(route) = route {
            hash.update(route.id.0.to_be_bytes());
            hash.update(route.router.0.to_be_bytes());
            let cidr = route.network.to_string();
            hash.update((cidr.len() as u64).to_be_bytes());
            hash.update(cidr.as_bytes());
        }
        hash.update((classes.len() as u64).to_be_bytes());
        for class in &classes {
            hash.update((class.len() as u64).to_be_bytes());
            for node in class {
                hash.update(node.0.to_be_bytes());
            }
        }
        let mut first = Vec::new();
        let ssh = Port {
            protocol: Protocol::Tcp,
            number: 22,
        };
        let mut evaluate = |i: usize, j: usize, to: Endpoint, router: Option<NodeId>| {
            let from = classes[i][0];
            if !self.matches(selected, from, &to)
                || (router.is_none() && i == j && classes[i].len() == 1)
            {
                return;
            }
            let control = if to == Endpoint::Node(self.server) {
                control
            } else {
                &TrafficPolicy::None
            };
            let target = if let Endpoint::Node(id) = to {
                Some(id)
            } else {
                None
            };
            let (before, after) = if policy.for_pair(Some(&self.owners), from, target).default
                == crate::dataplane::DefaultPolicy::Allow
                || *control == TrafficPolicy::All
            {
                (TrafficPolicy::All, TrafficPolicy::All)
            } else {
                self.reach(from, &to, selected, policy, control, |_| {})
            };
            hash.update((i as u64).to_be_bytes());
            hash.update((j as u64).to_be_bytes());
            hash_policy(&mut hash, &before);
            hash_policy(&mut hash, &after);
            if before == after {
                return;
            }
            let rank = if after == TrafficPolicy::All {
                3
            } else if after.allows(ssh) && !before.allows(ssh) {
                2
            } else {
                1
            };
            let mut position = first.partition_point(|(existing, _)| *existing >= rank);
            if position == 8 {
                return;
            }
            let destinations: Vec<_> = if router.is_some() {
                if !visible_route {
                    return;
                }
                vec![to]
            } else {
                visible[j].iter().copied().map(Endpoint::Node).collect()
            };
            'source: for &from in &visible[i] {
                if Some(from) == router {
                    continue;
                }
                for to in &destinations {
                    if *to != Endpoint::Node(from) {
                        first.insert(position, (rank, (from, to.clone())));
                        if first.len() > 8 {
                            first.pop();
                        }
                        position += 1;
                        if position == 8 {
                            break 'source;
                        }
                    }
                }
            }
        };
        for i in 0..classes.len() {
            if let Some(route) = route {
                evaluate(i, 0, Endpoint::Network(route.id), Some(route.router));
            } else {
                for (j, class) in classes.iter().enumerate() {
                    evaluate(i, j, Endpoint::Node(class[0]), None);
                }
            }
        }
        NetworkImpact {
            digest: hash.finalize().into(),
            first: first.into_iter().map(|(_, pair)| pair).collect(),
        }
    }
}
