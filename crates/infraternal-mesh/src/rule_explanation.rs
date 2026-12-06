//! Plain, ordered access-rule explanations shared by all action clients (D424).
//!
//! The caller supplies an authorized snapshot. This module never looks up an
//! identity, makes an authorization decision, or interprets text as access.

use crate::rules::{Port, Protocol, TrafficPolicy};
use infraternal_plugin_api::login_access::Account;
use serde::Serialize;

/// A visible entity resolved by stable identity in the snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Entity {
    /// The type of entity the client can open.
    pub kind: EntityKind,
    /// Stable identity within its kind.
    pub id: String,
    /// Current display name, treated as literal text.
    pub name: String,
}

/// The kind of entity referenced by a point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    /// Enrolled machine.
    Machine,
    /// An approved subnet route.
    Network,
    /// An instance account.
    Person,
    /// A machine tag.
    Tag,
}

/// A rule selector and the data the caller may see about it.
#[derive(Clone, Copy, Debug)]
pub enum Scope<'a> {
    /// A fixed person, machine or route.
    Entity(&'a Entity),
    /// A tag and its visible, current membership.
    Tag {
        /// The tag identity and name.
        tag: &'a Entity,
        /// The number of visible machines matched today.
        count: usize,
    },
    /// All eligible entities of this type.
    All(&'static str),
    /// The fixed entity was removed and its display name is unavailable.
    Deleted,
    /// The server could not resolve this selector in this snapshot.
    Unknown,
}

impl Scope<'_> {
    /// Format the visible selector without interpreting its name as markup.
    fn text(self) -> String {
        match self {
            Self::Entity(entity) => entity.name.clone(),
            Self::Tag { tag, count } => {
                let noun = if count == 1 { "machine" } else { "machines" };
                format!("{count} {noun} with tag {}", tag.name)
            }
            Self::All(name) => name.to_owned(),
            Self::Deleted => "a removed entity".to_owned(),
            Self::Unknown => "an unavailable entity".to_owned(),
        }
    }

    /// Link only stable identities the snapshot exposes.
    #[must_use]
    pub fn reference(self) -> Option<Entity> {
        match self {
            Self::Entity(entity) | Self::Tag { tag: entity, .. } => Some(entity.clone()),
            _ => None,
        }
    }
}

/// One point can be presented in a preview or in the full explanation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Point {
    /// Stable reason code, independent of the wording.
    pub kind: PointKind,
    /// Plain text. Clients render this verbatim and escape it when needed.
    pub text: String,
    /// Visible entities a client can open.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entities: Vec<Entity>,
}

/// Reason codes for explanation points.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PointKind {
    /// Who can do what and where.
    Rule,
    /// A missing entity or a material condition.
    Limit,
    /// A dynamic selector can match future members.
    Membership,
    /// An independent action check or a property of this access.
    Check,
    /// Effective access changed or stayed in place in a preview.
    Impact,
}

/// The supported saved rule shapes, expressed in authorized display facts.
#[derive(Clone, Copy)]
pub enum RuleFacts<'a> {
    /// The visible rule that grants access between a person's own machines.
    NetworkStarter {
        /// Opens reach when allowed by the evaluator.
        open: bool,
    },
    /// A directed mesh rule. HTTPS is supplied only from known service inventory.
    Network {
        /// The machine or tag that starts traffic.
        from: Scope<'a>,
        /// The machine, tag or route that accepts traffic.
        to: Scope<'a>,
        /// Both ends may start traffic.
        both_ways: bool,
        /// Exact access from the saved rule.
        traffic: &'a TrafficPolicy,
        /// The inventory identifies TCP 443 at this destination as HTTPS.
        https: bool,
        /// The visible starter already supplies open reach between these endpoints.
        open_starter: bool,
        /// A visible destination is a Publish node.
        publish_target: bool,
    },
    /// A person may become an account under D235.
    Login {
        /// The person or everyone.
        who: Scope<'a>,
        /// The machine or all eligible machines.
        where_: Scope<'a>,
        /// An exact, own-username or unrestricted account selector.
        account: &'a Account,
    },
}

/// Format only the facts for one selected rule. The first three points stand alone.
#[must_use]
pub fn explain_rule(rule: RuleFacts<'_>) -> Vec<Point> {
    if let RuleFacts::NetworkStarter { open } = rule {
        let text = if open {
            "The starter rule lets each person’s machines reach their other machines on every port."
        } else {
            "The starter grants no access between a person’s own machines."
        };
        return vec![
            point(PointKind::Rule, text.to_owned(), []),
            point(
                PointKind::Check,
                "Each explicit rule can add access.".to_owned(),
                [],
            ),
        ];
    }
    let (from, to) = match rule {
        RuleFacts::NetworkStarter { .. } => unreachable!("the starter has no fixed endpoints"),
        RuleFacts::Network { from, to, .. } => (from, to),
        RuleFacts::Login { who, where_, .. } => (who, where_),
    };
    if [from, to]
        .iter()
        .any(|scope| matches!(scope, Scope::Deleted))
    {
        return vec![point(
            PointKind::Limit,
            "This rule refers to an entity that was removed.".to_owned(),
            [from, to],
        )];
    }
    if [from, to]
        .iter()
        .any(|scope| matches!(scope, Scope::Unknown))
    {
        return vec![point(
            PointKind::Limit,
            "Some details for this rule are unavailable.".to_owned(),
            [from, to],
        )];
    }
    let who = from.text();
    let target = to.text();
    let mut points = Vec::new();
    match rule {
        RuleFacts::NetworkStarter { .. } => unreachable!("the starter has no fixed endpoints"),
        RuleFacts::Network {
            both_ways,
            traffic,
            https,
            open_starter,
            publish_target,
            ..
        } => {
            let ports = traffic_text(traffic);
            let only_https = https
                && matches!(traffic, TrafficPolicy::Ports(ports)
                if ports.len() == 1 && ports.contains(&Port { protocol: Protocol::Tcp, number: 443 }));
            let summary = if both_ways {
                format!("{who} and {target} can each start connections to the other on {ports}.")
            } else if only_https {
                format!("{who} can start HTTPS connections to {target} on TCP 443.")
            } else {
                format!("{who} can reach {target} on {ports}.")
            };
            if let Scope::Tag { tag, count: 0 } = to {
                points.push(point(
                    PointKind::Limit,
                    format!("No machines currently have the {} tag.", tag.name),
                    [to],
                ));
                points.push(point(
                    PointKind::Rule,
                    format!(
                        "Machines added to {} will match this rule on {ports}.",
                        tag.name
                    ),
                    [from, to],
                ));
                membership(&mut points, from);
            } else if let Scope::Tag { tag, count: 0 } = from {
                points.push(point(
                    PointKind::Limit,
                    format!("No machines currently have the {} tag.", tag.name),
                    [from],
                ));
                points.push(point(
                    PointKind::Rule,
                    format!(
                        "A machine tagged {} will match this rule for {target} on {ports}.",
                        tag.name
                    ),
                    [from, to],
                ));
            } else {
                points.push(point(PointKind::Rule, summary, [from, to]));
                if open_starter {
                    points.push(point(
                        PointKind::Check,
                        "The open starter rule already allows these connections.".to_owned(),
                        [from, to],
                    ));
                }
                membership(&mut points, from);
            }
            if publish_target && !open_starter && *traffic != TrafficPolicy::All {
                points.push(point(
                    PointKind::Check,
                    "For Mesh Publish between owners, give the client TCP access to both the selected proxy listener port and the published backend port.".to_owned(),
                    [from, to],
                ));
            }
            if !both_ways {
                let receiver = if matches!(from, Scope::Entity(_)) {
                    who.as_str()
                } else {
                    "the machine that connected"
                };
                points.push(point(
                    PointKind::Check,
                    format!("Replies can return to {receiver}."),
                    [from],
                ));
            }
            membership(&mut points, to);
            if !both_ways {
                points.push(point(
                    PointKind::Check,
                    "A new connection in the other direction needs its own access.".to_owned(),
                    [to, from],
                ));
            }
        }
        RuleFacts::Login { account, .. } => {
            let sentence = match account {
                Account::OwnUsername => {
                    format!("{who} can log in to {target} under their own login name.")
                }
                Account::Any => {
                    format!("{who} can log in to {target} as any account the machine offers.")
                }
                Account::Named(account) => {
                    format!("{who} can open a shell, files and apps on {target} as {account}.")
                }
            };
            points.push(point(PointKind::Rule, sentence, [from, to]));
            if matches!(account, Account::OwnUsername) {
                points.push(point(PointKind::Limit, "Only regular login accounts match, on machines the person added or machines set to match names.".to_owned(), [to]));
            }
            points.push(point(
                PointKind::Check,
                "Mesh SSH also needs network access.".to_owned(),
                [to],
            ));
            points.push(point(
                PointKind::Check,
                "Opening a terminal in the app also needs the matching role.".to_owned(),
                [to],
            ));
        }
    }
    points
}

/// State the effective network change for one authorized directed pair.
#[must_use]
pub fn explain_reach(
    from: &Entity,
    to: &Entity,
    before: &TrafficPolicy,
    after: &TrafficPolicy,
    source_online: bool,
    hidden_rule_details: bool,
) -> Vec<Point> {
    let subject = &from.name;
    let target = &to.name;
    let scopes = [Scope::Entity(from), Scope::Entity(to)];
    let sentence = match (before, after) {
        (TrafficPolicy::None, TrafficPolicy::None) => {
            format!("{subject} still cannot start connections to {target}.")
        }
        (old, new) if old == new => format!(
            "{subject} keeps access to {target} on {}.",
            traffic_text(old)
        ),
        (TrafficPolicy::None, new) => format!(
            "{subject} gains access to {target} on {}.",
            traffic_text(new)
        ),
        (old, TrafficPolicy::None) => format!(
            "{subject} loses access to {target} on {}.",
            traffic_text(old)
        ),
        (old, new) => format!(
            "{subject}'s access to {target} changes from {} to {}.",
            traffic_text(old),
            traffic_text(new),
        ),
    };
    let mut points = vec![point(PointKind::Impact, sentence, scopes)];
    if hidden_rule_details {
        points.push(point(
            PointKind::Limit,
            "Some rule details are hidden.".to_owned(),
            [],
        ));
    }
    if !source_online && before != after {
        points.push(point(
            PointKind::Limit,
            format!("{subject} is offline. Its live connection count is unavailable."),
            [Scope::Entity(from)],
        ));
    }
    points
}

/// Add a point for a dynamic machine selector.
fn membership(points: &mut Vec<Point>, scope: Scope<'_>) {
    if let Scope::Tag { tag, .. } = scope {
        points.push(point(
            PointKind::Membership,
            format!("Machines added to {} will match too.", tag.name),
            [scope],
        ));
    }
}

/// Resolve references from the same selectors used for the point.
fn point<const N: usize>(kind: PointKind, text: String, scopes: [Scope<'_>; N]) -> Point {
    Point {
        kind,
        text,
        entities: scopes.into_iter().filter_map(Scope::reference).collect(),
    }
}

/// Format the exact transport and port ranges represented by a policy.
#[must_use]
pub fn traffic_text(policy: &TrafficPolicy) -> String {
    let TrafficPolicy::Ports(ports) = policy else {
        return match policy {
            TrafficPolicy::All => "any protocol and port",
            _ => "no ports",
        }
        .to_owned();
    };
    if ports.len() > 128 {
        return format!("{} listed ports", ports.len());
    }
    let mut ranges = Vec::new();
    let mut ports = ports.iter().copied().peekable();
    while let Some(start) = ports.next() {
        let protocol = match start.protocol {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        };
        let mut end = start.number;
        while ports.peek().is_some_and(|next| {
            next.protocol == start.protocol && end.checked_add(1) == Some(next.number)
        }) {
            if let Some(next) = ports.next() {
                end = next.number;
            }
        }
        if end == start.number {
            ranges.push(format!("{protocol} {end}"));
        } else {
            ranges.push(format!("{protocol} ports {} through {end}", start.number));
        }
    }
    ranges.join(" and ")
}
