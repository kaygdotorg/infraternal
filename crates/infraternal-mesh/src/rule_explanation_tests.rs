//! D424 copy and scope examples for the rule forms the current schema accepts.
#![allow(clippy::unwrap_used)]

use crate::{
    rule_explanation::{Entity, EntityKind, RuleFacts, Scope, explain_rule, traffic_text},
    rules::{Port, Protocol, TrafficPolicy},
};
use infraternal_plugin_api::login_access::Account;

/// Give each fixture entity a stable identity independent of its display name.
fn machine(id: &str, name: &str) -> Entity {
    Entity {
        kind: EntityKind::Machine,
        id: id.to_owned(),
        name: name.to_owned(),
    }
}

/// Examples 01–07, 26 and 33. The details keep direction, service facts,
/// membership and the stored identity through a rename.
#[test]
fn network_examples_preserve_protocol_direction_membership_and_identity() {
    let build = machine("1", "build-01");
    let cache = machine("2", "nix-cache");
    let renamed = machine("2", "cache-east");
    let tag = Entity {
        kind: EntityKind::Tag,
        id: "ci".to_owned(),
        name: "ci".to_owned(),
    };
    let long_tag = Entity {
        name: "overnight-builds-for-release-candidate-verification".to_owned(),
        ..tag.clone()
    };
    let long_cache = machine("3", "package-cache-for-signed-release-dependencies");
    let tcp = |number| Port {
        protocol: Protocol::Tcp,
        number,
    };
    let udp = |number| Port {
        protocol: Protocol::Udp,
        number,
    };
    let web = TrafficPolicy::Ports([tcp(443)].into());
    let dns = TrafficPolicy::Ports([udp(53)].into());
    let mixed = TrafficPolicy::Ports([tcp(443), udp(443)].into());
    let range = TrafficPolicy::Ports((8000..=8010).map(tcp).collect());
    let cases = [
        (
            Scope::Entity(&build),
            &cache,
            false,
            &web,
            true,
            "build-01 can start HTTPS connections to nix-cache on TCP 443.",
        ),
        (
            Scope::Tag {
                tag: &tag,
                count: 2,
            },
            &cache,
            false,
            &web,
            true,
            "2 machines with tag ci can start HTTPS connections to nix-cache on TCP 443.",
        ),
        (
            Scope::Entity(&build),
            &cache,
            true,
            &dns,
            false,
            "build-01 and nix-cache can each start connections to the other on UDP 53.",
        ),
        (
            Scope::Entity(&build),
            &cache,
            false,
            &mixed,
            false,
            "build-01 can reach nix-cache on TCP 443 and UDP 443.",
        ),
        (
            Scope::Entity(&build),
            &cache,
            false,
            &range,
            false,
            "build-01 can reach nix-cache on TCP ports 8000 through 8010.",
        ),
        (
            Scope::Entity(&build),
            &cache,
            false,
            &TrafficPolicy::All,
            false,
            "build-01 can reach nix-cache on any protocol and port.",
        ),
        (
            Scope::Tag {
                tag: &tag,
                count: 0,
            },
            &cache,
            false,
            &web,
            false,
            "No machines currently have the ci tag.",
        ),
        (
            Scope::Tag {
                tag: &long_tag,
                count: 128,
            },
            &long_cache,
            false,
            &web,
            false,
            "128 machines with tag overnight-builds-for-release-candidate-verification can reach package-cache-for-signed-release-dependencies on TCP 443.",
        ),
        (
            Scope::Entity(&build),
            &renamed,
            false,
            &web,
            false,
            "build-01 can reach cache-east on TCP 443.",
        ),
    ];
    for (from, target, both_ways, traffic, https, expected) in cases {
        let points = explain_rule(RuleFacts::Network {
            from,
            to: Scope::Entity(target),
            both_ways,
            traffic,
            https,
            open_starter: false,
            publish_target: false,
        });
        assert_eq!(points[0].text, expected);
        assert_eq!(
            points
                .iter()
                .take(3)
                .filter(|point| point.text.is_empty())
                .count(),
            0
        );
        assert_eq!(
            points[usize::from(matches!(from, Scope::Tag { count: 0, .. }))]
                .entities
                .last()
                .unwrap()
                .id,
            target.id
        );
        if matches!(from, Scope::Tag { count: 2, .. }) {
            assert_eq!(points[1].text, "Machines added to ci will match too.");
            assert_eq!(
                points[2].text,
                "Replies can return to the machine that connected."
            );
        }
        if both_ways {
            assert!(points.iter().all(|point| !point.text.contains("Replies")));
        }
    }
    assert_eq!(
        traffic_text(&TrafficPolicy::Ports([tcp(65534), tcp(65535)].into())),
        "TCP ports 65534 through 65535"
    );
}

/// Examples 10–12 and 25. Account selectors keep separate checks and
/// removed IDs cannot link to a namesake.
#[test]
fn login_examples_keep_limits_and_literal_names() {
    let person = Entity {
        kind: EntityKind::Person,
        id: "p".to_owned(),
        name: "kayg".to_owned(),
    };
    let who = Scope::Entity(&person);
    let host = machine("1", "build-01");
    for (account, target, summary) in [
        (
            Account::Named("deploy".to_owned()),
            Scope::Entity(&host),
            "kayg can open a shell, files and apps on build-01 as deploy.",
        ),
        (
            Account::OwnUsername,
            Scope::All("any machine"),
            "kayg can log in to any machine under their own login name.",
        ),
        (
            Account::Any,
            Scope::All("any machine"),
            "kayg can log in to any machine as any account the machine offers.",
        ),
    ] {
        let points = explain_rule(RuleFacts::Login {
            who,
            where_: target,
            account: &account,
        });
        assert_eq!(points[0].text, summary);
        assert!(
            points
                .iter()
                .any(|point| point.text == "Mesh SSH also needs network access.")
        );
        assert!(points.iter().any(
            |point| point.text == "Opening a terminal in the app also needs the matching role."
        ));
        if account == Account::OwnUsername {
            assert!(points[1].text.contains("regular login accounts"));
        }
    }
    let points = explain_rule(RuleFacts::Login {
        who,
        where_: Scope::Deleted,
        account: &Account::Any,
    });
    assert_eq!(points.len(), 1);
    assert_eq!(
        points[0].text,
        "This rule refers to an entity that was removed."
    );
    assert_eq!(points[0].entities, vec![person]);
}

/// A narrow Publish grant explains the listener and backend requirements.
#[test]
fn publish_explanation_names_both_tcp_paths() {
    let client = machine("1", "client");
    let publish = machine("2", "publish");
    let backend = TrafficPolicy::Ports(
        [Port {
            protocol: Protocol::Tcp,
            number: 8080,
        }]
        .into(),
    );
    let points = explain_rule(RuleFacts::Network {
        from: Scope::Entity(&client),
        to: Scope::Entity(&publish),
        traffic: &backend,
        both_ways: false,
        https: false,
        open_starter: false,
        publish_target: true,
    });
    assert!(points.iter().any(|point| {
        point
            .text
            .contains("both the selected proxy listener port and the published backend port")
    }));
}
