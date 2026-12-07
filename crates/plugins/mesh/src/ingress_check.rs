//! The coordinator's outside reachability checks for infraternal's own listeners (#705, J1856).
//!
//! **What it answers.** "Can a machine outside this one's network actually reach its listener?"
//! The host firewall (D386) cannot see a cloud firewall, a provider security group or a NAT in
//! front of the host. So, once a listener is ready, the coordinator asks one other enrolled mesh
//! machine to reach the listener's public address and port, and shows the owner a failure:
//! "reachable on this machine, blocked before it (cloud firewall or NAT?)".
//!
//! **Which listeners.** Only infraternal's own, never an arbitrary port:
//! - the server's HTTPS port from its public origin (TCP, with a TLS hello), checked when the
//!   server's own node attaches;
//! - the bound mesh UDP port of the machines that must accept inbound mesh traffic: the
//!   server's machine and publish nodes (D407, D408). Other machines reach each other by hole
//!   punching and need no open port (D392), so a "blocked" there would only be noise.
//! - UDP 443 on publish nodes (D407) has its check ([`infraternal_mesh_node::ingress_probe`])
//!   but is not scheduled yet: no publish node binds that listener today.
//!
//! **When.** Once when a listener becomes ready (the node attaches and reports its bound port),
//! and again only when that listener's public address or port changes, or when the node
//! reconnects (its infraternal agent bound the listener again). A check that found no
//! outside machine, or whose source failed, runs again when another node attaches. Nothing is
//! periodic and no timer exists while idle (D81): the work is driven by the node workers' own
//! wake-ups, and a repeated observation of the same listener costs one map lookup.
//!
//! **Who probes.** One designated source per listener, chosen deterministically from the roster
//! ([`choose_sources`]): the server's node first, then publish nodes, then the other nodes, each
//! group by node ID. A source must be connected and outside the target's network: its public
//! addresses must not share the target's network ([`outside`]). When no node qualifies the
//! result is "not checked: no outside machine". The check never fakes a pass.
//!
//! **Trust.** Requests and answers travel on each node's authenticated control channel (mutual
//! TLS with the hybrid post-quantum group, D434). A mesh-port answer comes from the target
//! itself, which saw the coordinator's random token arrive. Nodes hold no separate signing key
//! today, so answers carry no extra signature (an open question for the owner on #705).

use crate::policy::model::NodeId;
use infraternal_mesh_node::{
    candidates::NodeCandidates,
    ingress_probe::{
        self, Check, CheckKind, EXPECT_ACTION, ExpectReply, ExpectRequest, Outcome, PROBE_ACTION,
        ProbeReply, ProbeRequest,
    },
};
use infraternal_plugin_api::node_channel::NodeChannel;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

/// How long the target keeps a mesh token armed. It covers the source's start call, both
/// copies, the collection and the arrival wait, with room for slow control round trips.
const ARM_TTL: Duration = Duration::from_secs(8);
/// How long the coordinator waits for its own name lookup of the public origin.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
/// The most sources one check tries, in order, when a source does not answer the call at all.
/// A source that answers ends the check, whatever it saw.
const MAX_SOURCES_TRIED: usize = 2;

/// Which of infraternal's listeners a result is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Listener {
    /// The server's HTTPS port (TCP).
    Https,
    /// The node's bound mesh port (UDP).
    Mesh,
}

impl Listener {
    /// The transport protocol, as the owner reads it.
    #[must_use]
    pub const fn protocol(self) -> &'static str {
        match self {
            Self::Https => "tcp",
            Self::Mesh => "udp",
        }
    }
}

/// Why a listener was not checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotChecked {
    /// No connected node is outside the target's network.
    NoOutsideMachine,
    /// The listener's public address is unknown, private or not allowed as a probe target.
    NoPublicAddress,
    /// The target runs the kernel `WireGuard` engine, whose socket cannot see the token.
    KernelEngine,
    /// The target did not accept the expect request (an older infraternal agent).
    TargetUnsupported,
    /// No chosen source answered the request.
    SourceFailed,
}

/// The state of one listener's check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "reason", rename_all = "snake_case")]
pub enum Status {
    /// A check is running.
    Checking,
    /// The outside source reached the listener.
    Reachable,
    /// The source got no answer: something in front of the host drops the traffic.
    Blocked,
    /// The source's connection was refused: the address answers, but not with our listener.
    Refused,
    /// The listener could not be checked, and why.
    NotChecked(NotChecked),
}

/// One listener's last result, as `mesh.list` shows it on the node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Result {
    /// Which listener.
    pub listener: Listener,
    /// `tcp` or `udp`.
    pub protocol: &'static str,
    /// The public address and port that was checked, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<SocketAddr>,
    /// The port, also when the address is unknown.
    pub port: u16,
    /// What the check found.
    pub status: Status,
    /// The node that sent the probe, when one was chosen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<NodeId>,
}

/// Every node's results, keyed by node and listener.
pub type Results = BTreeMap<NodeId, Vec<Result>>;

/// What one node worker reports about its listeners. Equal facts mean nothing changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The node.
    pub node: NodeId,
    /// Whether this is the server's own node, which also owns the HTTPS check.
    pub server: bool,
    /// Whether the node is a publish node.
    pub publish: bool,
    /// The node's bound mesh port.
    pub mesh_port: u16,
    /// The node's public address as the coordinator knows it (reflexive first, then the
    /// control connection's source). Not used for the server's node: its address comes from the
    /// public origin.
    pub public_ip: Option<IpAddr>,
    /// The node's own candidates, for the outside test when it acts as a source.
    pub candidates: NodeCandidates,
}

/// One registered node: its channel and what it last reported.
struct Registered {
    /// The node's authenticated control channel.
    channel: Arc<dyn NodeChannel>,
    /// What its worker last reported.
    facts: Facts,
}

/// The shared state behind [`IngressChecks`].
#[derive(Default)]
struct State {
    /// Connected, bound nodes that can serve as sources or targets.
    nodes: BTreeMap<NodeId, Registered>,
    /// The target each listener was last checked against, so an unchanged report starts nothing.
    wanted: BTreeMap<(NodeId, Listener), Target>,
}

/// The listener a check reaches: its public address (or the reason it has none) and, for TLS,
/// the server name.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    /// The public address, when the node's report gives it.
    address: Option<SocketAddr>,
    /// The listener's port.
    port: u16,
    /// The address comes from the server's public origin, resolved when the check runs.
    via_origin: bool,
    /// For the HTTPS check: the name sent in the TLS hello.
    server_name: Option<String>,
}

/// The coordinator's one ingress checker, shared by every node worker through the mesh service.
#[derive(Clone)]
pub struct IngressChecks {
    /// Connected nodes and the target each listener was last checked against.
    state: Arc<Mutex<State>>,
    /// Every node's results; viewers watch it.
    results: Arc<tokio::sync::watch::Sender<Arc<Results>>>,
    /// The server's public origin, such as `https://ssh.example.org`; empty when unknown.
    origin: Arc<str>,
}

impl Default for IngressChecks {
    /// A checker without a public origin: it checks only mesh ports of publish nodes.
    fn default() -> Self {
        Self::new("")
    }
}

impl IngressChecks {
    /// A checker for a server whose public origin is `origin`.
    #[must_use]
    pub fn new(origin: &str) -> Self {
        Self {
            state: Arc::default(),
            results: Arc::new(tokio::sync::watch::Sender::new(Arc::default())),
            origin: origin.into(),
        }
    }

    /// Watch the results. A change wakes viewers once; nothing is sent while idle.
    #[must_use]
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<Arc<Results>> {
        self.results.subscribe()
    }

    /// One node's results, for `mesh.list`.
    #[must_use]
    pub fn results_for(&self, node: NodeId) -> Vec<Result> {
        self.results
            .borrow()
            .get(&node)
            .cloned()
            .unwrap_or_default()
    }

    /// A node worker reports its listeners. Starts a check for each listener whose target
    /// changed, and reruns unfinished checks when a new node becomes available as a source.
    ///
    /// Cheap when nothing changed: one lock and a comparison. Must be called inside a Tokio
    /// runtime, because checks run as spawned tasks.
    pub fn observe(&self, channel: &Arc<dyn NodeChannel>, facts: Facts) {
        let node = facts.node;
        let (fresh_source, changed) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let previous = state.nodes.insert(
                node,
                Registered {
                    channel: channel.clone(),
                    facts,
                },
            );
            let current = state.nodes.get(&node).map(|known| &known.facts);
            let fresh = previous
                .as_ref()
                .is_none_or(|old| !Arc::ptr_eq(&old.channel, channel));
            let changed = match (previous.as_ref(), current) {
                (Some(old), Some(current)) if old.facts == *current => None,
                (_, current) => current.cloned(),
            };
            (fresh, changed)
        };
        if let Some(facts) = changed {
            self.schedule(&facts);
        }
        if fresh_source {
            self.retry_unfinished(node);
        }
    }

    /// The handle one node worker keeps for its whole run: see [`Worker`].
    #[must_use]
    pub fn worker(&self, channel: Arc<dyn NodeChannel>) -> Worker {
        Worker {
            checks: self.clone(),
            channel,
            node: Mutex::new(None),
        }
    }

    /// A node worker ended: the node can no longer act as a source. Its results stay, because
    /// they describe its listeners until they are checked again. Its listeners are checked again
    /// when it reconnects: a reconnect means its infraternal agent bound them again, and it is
    /// also how the owner asks for a new check after fixing a firewall.
    pub fn forget(&self, node: NodeId, channel: &Arc<dyn NodeChannel>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state
            .nodes
            .get(&node)
            .is_some_and(|registered| Arc::ptr_eq(&registered.channel, channel))
        {
            state.nodes.remove(&node);
            state.wanted.retain(|(owner, _), _| *owner != node);
        }
    }

    /// Start checks for the listeners in `facts` whose target changed, and drop results for
    /// listeners the node no longer has.
    fn schedule(&self, facts: &Facts) {
        let mut listeners: Vec<(Listener, Target)> = Vec::with_capacity(2);
        if facts.server {
            listeners.push((Listener::Https, self.origin_target()));
        }
        if facts.server || facts.publish {
            let address = if facts.server {
                // Resolved with the HTTPS target in `run`; only the port is known here.
                None
            } else {
                facts
                    .public_ip
                    .filter(|ip| ingress_probe::probe_allowed(*ip))
                    .map(|ip| SocketAddr::new(ip, facts.mesh_port))
            };
            listeners.push((
                Listener::Mesh,
                Target {
                    address,
                    port: facts.mesh_port,
                    via_origin: facts.server,
                    server_name: None,
                },
            ));
        }
        let mut start = Vec::new();
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.wanted.retain(|(node, listener), _| {
                *node != facts.node || listeners.iter().any(|(kept, _)| kept == listener)
            });
            for (listener, target) in listeners {
                let key = (facts.node, listener);
                if state.wanted.get(&key) != Some(&target) {
                    state.wanted.insert(key, target.clone());
                    start.push((listener, target));
                }
            }
        }
        self.results.send_if_modified(|results| {
            let Some(kept) = results.get(&facts.node) else {
                return false;
            };
            let wanted: Vec<Result> = kept
                .iter()
                .filter(|result| {
                    result.listener == Listener::Mesh && (facts.server || facts.publish)
                        || result.listener == Listener::Https && facts.server
                })
                .cloned()
                .collect();
            if wanted.len() == kept.len() {
                return false;
            }
            Arc::make_mut(results).insert(facts.node, wanted);
            true
        });
        for (listener, target) in start {
            self.spawn(facts.node, listener, target);
        }
    }

    /// Rerun the checks that ended without a source, now that `joined` can be one.
    fn retry_unfinished(&self, joined: NodeId) {
        let pending: Vec<(NodeId, Listener)> = self
            .results
            .borrow()
            .iter()
            .filter(|(node, _)| **node != joined)
            .flat_map(|(node, results)| {
                results
                    .iter()
                    .filter(|result| {
                        matches!(
                            result.status,
                            Status::NotChecked(
                                NotChecked::NoOutsideMachine | NotChecked::SourceFailed
                            )
                        )
                    })
                    .map(|result| (*node, result.listener))
            })
            .collect();
        for (node, listener) in pending {
            let target = {
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.wanted.get(&(node, listener)).cloned()
            };
            if let Some(target) = target {
                self.spawn(node, listener, target);
            }
        }
    }

    /// The HTTPS target from the public origin: its port and host name. The address is
    /// resolved when the check runs.
    fn origin_target(&self) -> Target {
        let parsed = url::Url::parse(&self.origin).ok();
        Target {
            address: None,
            port: parsed
                .as_ref()
                .and_then(url::Url::port_or_known_default)
                .unwrap_or(443),
            via_origin: true,
            server_name: self.origin_host(),
        }
    }

    /// The host name of the public origin, when it has one.
    fn origin_host(&self) -> Option<String> {
        url::Url::parse(&self.origin).ok()?.host_str().map(|host| {
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned()
        })
    }

    /// Record `status` for one listener and wake viewers when it changed.
    fn record(&self, node: NodeId, result: Result) {
        self.results.send_if_modified(|results| {
            let list = Arc::make_mut(results).entry(node).or_default();
            if let Some(slot) = list
                .iter_mut()
                .find(|kept| kept.listener == result.listener)
            {
                if *slot == result {
                    return false;
                }
                *slot = result;
            } else {
                list.push(result);
                list.sort_by_key(|kept| kept.listener);
            }
            true
        });
    }

    /// Run one check in its own task. A newer request for the same listener supersedes an
    /// older one: the older task's result is dropped when it no longer matches `wanted`.
    fn spawn(&self, node: NodeId, listener: Listener, target: Target) {
        let checks = self.clone();
        self.record(
            node,
            Result {
                listener,
                protocol: listener.protocol(),
                address: target.address,
                port: target.port,
                status: Status::Checking,
                source: None,
            },
        );
        tokio::spawn(async move {
            let (address, status, source) = checks.run(node, listener, &target).await;
            // A newer target replaced this one: its own check records the result. A target whose
            // node left meanwhile keeps this result, which is still what the outside saw.
            let current = {
                let state = checks.state.lock().unwrap_or_else(PoisonError::into_inner);
                state
                    .wanted
                    .get(&(node, listener))
                    .is_none_or(|wanted| *wanted == target)
            };
            if current {
                checks.record(
                    node,
                    Result {
                        listener,
                        protocol: listener.protocol(),
                        address,
                        port: target.port,
                        status,
                        source,
                    },
                );
            }
        });
    }

    /// Resolve the target, choose sources, and run the check.
    async fn run(
        &self,
        node: NodeId,
        listener: Listener,
        target: &Target,
    ) -> (Option<SocketAddr>, Status, Option<NodeId>) {
        // The server's node is reached at its public origin's address, and it needs that
        // address as a source too, because its own control connection is local.
        let server_public = match self.origin_host() {
            Some(name) => resolve_public(&name, target.port)
                .await
                .map(|found| found.ip()),
            None => None,
        };
        let address = if target.via_origin {
            server_public.map(|ip| SocketAddr::new(ip, target.port))
        } else {
            target.address
        };
        let Some(address) = address else {
            return (None, Status::NotChecked(NotChecked::NoPublicAddress), None);
        };
        let (target_channel, sources) = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let target_channel = state.nodes.get(&node).map(|known| known.channel.clone());
            let roster: Vec<Candidate> = state
                .nodes
                .values()
                .map(|known| Candidate {
                    node: known.facts.node,
                    server: known.facts.server,
                    publish: known.facts.publish,
                    public: public_addresses(&known.facts, server_public),
                })
                .collect();
            let target_public = state
                .nodes
                .get(&node)
                .map_or_default(|known| public_addresses(&known.facts, server_public));
            let chosen = choose_sources(node, address.ip(), &target_public, &roster);
            let sources: Vec<(NodeId, Arc<dyn NodeChannel>)> = chosen
                .into_iter()
                .filter_map(|id| {
                    state
                        .nodes
                        .get(&id)
                        .map(|known| (id, known.channel.clone()))
                })
                .collect();
            (target_channel, sources)
        };
        if sources.is_empty() {
            return (
                Some(address),
                Status::NotChecked(NotChecked::NoOutsideMachine),
                None,
            );
        }
        let check = Check {
            kind: match listener {
                Listener::Https => CheckKind::Tls,
                Listener::Mesh => CheckKind::Mesh,
            },
            address,
            server_name: (listener == Listener::Https)
                .then(|| target.server_name.clone())
                .flatten(),
            token: None,
        };
        let (status, source) = match listener {
            Listener::Https => answered_check(&sources, check).await,
            Listener::Mesh => match target_channel {
                Some(target_channel) => mesh_check(target_channel.as_ref(), &sources, check).await,
                None => (Status::NotChecked(NotChecked::TargetUnsupported), None),
            },
        };
        (Some(address), status, source)
    }
}

/// One node worker's registration with the checker. Reports go through [`Worker::observe`];
/// dropping it, when the worker ends, removes the node as a probe source.
pub struct Worker {
    /// The shared checker.
    checks: IngressChecks,
    /// The worker's node channel.
    channel: Arc<dyn NodeChannel>,
    /// The node the worker is bound to, once it reported.
    node: Mutex<Option<NodeId>>,
}

impl Worker {
    /// Report the node's listeners (see [`IngressChecks::observe`]).
    pub fn observe(&self, facts: Facts) {
        let node = facts.node;
        let previous = self
            .node
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(node);
        if let Some(previous) = previous.filter(|previous| *previous != node) {
            self.checks.forget(previous, &self.channel);
        }
        self.checks.observe(&self.channel, facts);
    }
}

impl Drop for Worker {
    /// The worker ended: the node stops being a probe source (see [`IngressChecks::forget`]).
    fn drop(&mut self) {
        let node = *self.node.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let Some(node) = node {
            self.checks.forget(node, &self.channel);
        }
    }
}

/// One roster entry as [`choose_sources`] sees it.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// The node.
    pub node: NodeId,
    /// The server's own node.
    pub server: bool,
    /// A publish node.
    pub publish: bool,
    /// The node's public addresses, each judged by [`ingress_probe::probe_allowed`].
    pub public: Vec<IpAddr>,
}

/// The public addresses the coordinator knows for a node: its control connection's source and
/// its reflexive address, when public. The server's node uses `server_public` (the resolved
/// public origin) instead, because its control connection is local.
fn public_addresses(facts: &Facts, server_public: Option<IpAddr>) -> Vec<IpAddr> {
    let mut found: Vec<IpAddr> = Vec::with_capacity(2);
    let candidates = facts
        .candidates
        .guess
        .map(|address| address.ip())
        .into_iter()
        .chain(facts.candidates.reflexive.map(|address| address.ip()))
        .chain(facts.public_ip)
        .chain(if facts.server { server_public } else { None });
    for ip in candidates {
        let ip = ip.to_canonical();
        if ingress_probe::probe_allowed(ip) && !found.contains(&ip) {
            found.push(ip);
        }
    }
    found
}

/// Whether two public addresses are in one network: equal IPv4 addresses, or one IPv6 /64.
fn same_network(own: IpAddr, theirs: IpAddr) -> bool {
    match (own.to_canonical(), theirs.to_canonical()) {
        (IpAddr::V4(own), IpAddr::V4(theirs)) => own == theirs,
        (IpAddr::V6(own), IpAddr::V6(theirs)) => own.segments()[..4] == theirs.segments()[..4],
        _ => false,
    }
}

/// Whether a source with public addresses `source` is outside the network of a target that is
/// checked at `target` and whose own public addresses are `target_public`.
///
/// The source needs at least one public address (a node seen only from a private address may
/// share the target's LAN or NAT, so it proves nothing), and none of its addresses may share a
/// network with the checked address or any public address of the target.
#[must_use]
pub fn outside(source: &[IpAddr], target: IpAddr, target_public: &[IpAddr]) -> bool {
    !source.is_empty()
        && source.iter().all(|own| {
            !same_network(*own, target)
                && target_public
                    .iter()
                    .all(|theirs| !same_network(*own, *theirs))
        })
}

/// The sources for one check, best first: the server's node, then publish nodes, then the
/// rest, each group by node ID. Only nodes [`outside`] the target qualify, never the target.
/// At most [`MAX_SOURCES_TRIED`] are returned.
#[must_use]
pub fn choose_sources(
    target_node: NodeId,
    target: IpAddr,
    target_public: &[IpAddr],
    roster: &[Candidate],
) -> Vec<NodeId> {
    let mut eligible: Vec<&Candidate> = roster
        .iter()
        .filter(|candidate| candidate.node != target_node)
        .filter(|candidate| outside(&candidate.public, target, target_public))
        .collect();
    eligible.sort_by_key(|candidate| (!candidate.server, !candidate.publish, candidate.node));
    eligible
        .into_iter()
        .take(MAX_SOURCES_TRIED)
        .map(|candidate| candidate.node)
        .collect()
}

/// Send one probe request to a source and read its bounded answer; `None` without one.
async fn probe_call(source: &dyn NodeChannel, request: &ProbeRequest) -> Option<ProbeReply> {
    let input = serde_json::to_vec(request).ok()?;
    let reply = source.call(PROBE_ACTION, input).await.ok()?;
    if reply.len() > infraternal_plugin_api::channel::MAX_CONTROL_JSON {
        return None;
    }
    serde_json::from_slice(&reply).ok()
}

/// Have one source run one check: start it, then collect it at each of `collect_after`
/// (measured from the start). `None` when the source did not take the request or never
/// finished. The waits exist only while this one check is in flight.
async fn probe(
    source: &dyn NodeChannel,
    check: Check,
    collect_after: &[Duration],
) -> Option<Outcome> {
    let id = ingress_probe::token_hex(&ingress_probe::new_token()?);
    let started = tokio::time::Instant::now();
    let reply = probe_call(
        source,
        &ProbeRequest::Start {
            id: id.clone(),
            checks: vec![check],
        },
    )
    .await?;
    if !reply.accepted {
        return None;
    }
    for after in collect_after {
        // sleep: the source runs the check on its own thread; the coordinator collects once it can be done.
        tokio::time::sleep_until(started + *after).await;
        let reply = probe_call(source, &ProbeRequest::Result { id: id.clone() }).await?;
        if !reply.accepted {
            return None;
        }
        if reply.done {
            return reply.outcomes.first().copied();
        }
    }
    None
}

/// When the coordinator collects a TLS check: after the first attempt can have ended, after
/// the retry can have ended, and once more with room for a slow source.
const TLS_COLLECT: [Duration; 3] = [
    Duration::from_millis(1700),
    Duration::from_millis(3400),
    Duration::from_millis(4500),
];
/// When the coordinator collects a mesh check: both copies are out within about 0.3 s.
const MESH_COLLECT: [Duration; 2] = [Duration::from_millis(500), Duration::from_millis(1500)];
/// How long after the source sent its copies the target is asked. Covers one-way delay.
const MESH_ARRIVAL: Duration = Duration::from_millis(700);

/// Map a source's outcome for a check that expects an answer from the listener.
fn answered_status(outcome: Outcome) -> Status {
    match outcome {
        Outcome::Answered => Status::Reachable,
        Outcome::Refused => Status::Refused,
        // A source that says it sent a mesh token for a TLS check is not a pass either.
        Outcome::NoAnswer | Outcome::Sent => Status::Blocked,
        Outcome::NotAllowed => Status::NotChecked(NotChecked::NoPublicAddress),
    }
}

/// Run a TLS check on the first source that takes it.
async fn answered_check(
    sources: &[(NodeId, Arc<dyn NodeChannel>)],
    check: Check,
) -> (Status, Option<NodeId>) {
    for (node, source) in sources {
        if let Some(outcome) = probe(source.as_ref(), check.clone(), &TLS_COLLECT).await {
            return (answered_status(outcome), Some(*node));
        }
    }
    (Status::NotChecked(NotChecked::SourceFailed), None)
}

/// Send one expect request to the target and read its bounded answer.
async fn expect(target: &dyn NodeChannel, request: &ExpectRequest) -> Option<ExpectReply> {
    let input = serde_json::to_vec(request).ok()?;
    let reply = target.call(EXPECT_ACTION, input).await.ok()?;
    if reply.len() > infraternal_plugin_api::channel::MAX_CONTROL_JSON {
        return None;
    }
    serde_json::from_slice(&reply).ok()
}

/// Run a mesh-port check: arm a fresh token on the target, have a source send it, then ask the
/// target whether it arrived. Each source gets its own token.
async fn mesh_check(
    target: &dyn NodeChannel,
    sources: &[(NodeId, Arc<dyn NodeChannel>)],
    check: Check,
) -> (Status, Option<NodeId>) {
    for (node, source) in sources {
        let Some(token) = ingress_probe::new_token() else {
            return (Status::NotChecked(NotChecked::SourceFailed), None);
        };
        let token = ingress_probe::token_hex(&token);
        let armed = expect(
            target,
            &ExpectRequest::Arm {
                token: token.clone(),
                ttl_ms: u64::try_from(ARM_TTL.as_millis()).unwrap_or(u64::MAX),
            },
        )
        .await;
        match armed {
            None => return (Status::NotChecked(NotChecked::TargetUnsupported), None),
            Some(reply) if !reply.supported => {
                return (Status::NotChecked(NotChecked::KernelEngine), None);
            }
            Some(reply) if !reply.seen => {
                return (Status::NotChecked(NotChecked::TargetUnsupported), None);
            }
            Some(_) => {}
        }
        let mut sent = check.clone();
        sent.token = Some(token.clone());
        let outcome = probe(source.as_ref(), sent, &MESH_COLLECT).await;
        let status = match outcome {
            None => {
                // This source failed; forget its token and try the next one.
                let _ = expect(target, &ExpectRequest::Take { token }).await;
                continue;
            }
            Some(Outcome::Sent) => {
                // sleep: the copies need their one-way trip before the target is asked.
                tokio::time::sleep(MESH_ARRIVAL).await;
                match expect(target, &ExpectRequest::Take { token }).await {
                    Some(reply) if reply.seen => Status::Reachable,
                    Some(_) => Status::Blocked,
                    None => Status::NotChecked(NotChecked::TargetUnsupported),
                }
            }
            Some(outcome) => {
                let _ = expect(target, &ExpectRequest::Take { token }).await;
                answered_status(outcome)
            }
        };
        return (status, Some(*node));
    }
    (Status::NotChecked(NotChecked::SourceFailed), None)
}

/// Resolve `name` to the first address that may be probed, with a timeout.
async fn resolve_public(name: &str, port: u16) -> Option<SocketAddr> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return ingress_probe::probe_allowed(ip).then(|| SocketAddr::new(ip, port));
    }
    let found = tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name, port)))
        .await
        .ok()?
        .ok()?;
    let mut found: Vec<SocketAddr> = found
        .filter(|address| ingress_probe::probe_allowed(address.ip()))
        .collect();
    // IPv4 first: it is the family every source can reach, so the result is the same
    // whichever source is chosen.
    found.sort_by_key(|address| (!address.is_ipv4(), *address));
    found.into_iter().next()
}

/// Unit tests of the coordinator with fake node channels and a paused clock.
#[cfg(test)]
#[path = "ingress_check_tests.rs"]
mod tests;
