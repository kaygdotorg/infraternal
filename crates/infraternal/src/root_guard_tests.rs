//! The root-server guard's decisions: who it judges, and what it names when it refuses.

use super::*;

/// The guard applies only to root on the system data folder, wherever a path points.
#[test]
fn guard_applies_to_root_on_system_data() {
    assert!(guard_applies(0, Path::new("/var/lib/infraternal/server")));
    assert!(guard_applies(0, Path::new("/var/lib/infraternal")));
    assert!(!guard_applies(
        1000,
        Path::new("/var/lib/infraternal/server")
    ));
    assert!(!guard_applies(0, Path::new("/var/lib/infraternal-other")));
    assert!(!guard_applies(0, Path::new("/srv/infraternal")));
}

/// Any sign of the machine-wide infraternal agent refuses a root server, naming it.
#[test]
fn agent_refusal_names_what_was_found() {
    assert_eq!(agent_refusal(AgentFacts::default()), None);
    for (facts, found) in [
        (
            AgentFacts {
                active: true,
                ..AgentFacts::default()
            },
            "is running",
        ),
        (
            AgentFacts {
                enabled: true,
                ..AgentFacts::default()
            },
            "is enabled",
        ),
        (
            AgentFacts {
                installed: true,
                ..AgentFacts::default()
            },
            "is installed",
        ),
        (
            AgentFacts {
                data: true,
                ..AgentFacts::default()
            },
            AGENT_DATA,
        ),
    ] {
        let refusal = agent_refusal(facts).unwrap();
        assert!(refusal.contains(found), "{refusal}");
        assert!(refusal.contains("device"), "{refusal}");
    }
}
