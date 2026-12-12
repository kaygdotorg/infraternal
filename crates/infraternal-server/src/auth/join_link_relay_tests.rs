//! The relay table's own rules (D498, #801): it holds at most [`MAX_LINK_RELAYS`] relays and at
//! most [`MAX_RELAYS_PER_APPROVER`] for one person, an expired relay frees its place, and a
//! redeemed request's relay keeps only its outcome, until its approver reads it.

use super::{COMMITTED_GRACE, LinkRelays, MAX_LINK_RELAYS, MAX_RELAYS_PER_APPROVER, Relay, Stage};
use crate::auth::Error;
use infraternal_roster::{CompositeKey, InstallMode, InstallationId, join_link::HostOffer};
use std::sync::Arc;

/// A relay that `approver` tapped, for the request whose poll token hashes to `poll_hash`,
/// live until `expires`.
fn relay(offer: &Arc<HostOffer>, approver: &str, poll_hash: &str, expires: i64) -> Relay {
    Relay {
        approver: approver.to_owned(),
        session_hash: "session".to_owned(),
        credential: "passkey".to_owned(),
        via: "link",
        poll_hash: poll_hash.to_owned(),
        offer: Arc::clone(offer),
        expires,
        sent: 0,
        answer: None,
        stage: Stage::Approved,
    }
}

/// One host offer, shared by every relay here; the table never reads it.
fn offer() -> Arc<HostOffer> {
    let key = infraternal_sig::SecretKey::generate().unwrap();
    Arc::new(
        HostOffer::new(
            InstallationId::random().unwrap(),
            CompositeKey::from_public(key.public_key()),
            None,
            InstallMode::System,
            None,
            "build-01".to_owned(),
        )
        .unwrap(),
    )
}

/// A full table refuses one more tap as too many requests; once a relay expires and is pruned,
/// its place is free again. The relays belong to many people, each under their own cap.
#[test]
fn the_table_holds_at_most_its_cap() {
    let offer = offer();
    let mut relays = LinkRelays::default();
    for n in 0..MAX_LINK_RELAYS {
        let expires = if n == 0 { 50 } else { 1_000 };
        relays
            .admit(
                &format!("code-{n}"),
                relay(
                    &offer,
                    &format!("person-{n}"),
                    &format!("poll-{n}"),
                    expires,
                ),
            )
            .unwrap();
    }
    assert!(matches!(
        relays.admit("code-new", relay(&offer, "newcomer", "poll-new", 1_000)),
        Err(Error::Throttled)
    ));
    assert!(!relays.0.contains_key("code-new"));
    relays.prune(100);
    relays
        .admit("code-new", relay(&offer, "newcomer", "poll-new", 1_000))
        .unwrap();
    assert_eq!(relays.0.len(), MAX_LINK_RELAYS);
}

/// One person at their own cap is refused one more tap, and nobody else is: another person
/// still taps freely.
#[test]
fn one_person_at_their_cap_blocks_nobody_else() {
    let offer = offer();
    let mut relays = LinkRelays::default();
    for n in 0..MAX_RELAYS_PER_APPROVER {
        relays
            .admit(
                &format!("code-a{n}"),
                relay(&offer, "alice", &format!("poll-a{n}"), 1_000),
            )
            .unwrap();
    }
    assert!(matches!(
        relays.admit("code-a-more", relay(&offer, "alice", "poll-a-more", 1_000)),
        Err(Error::Throttled)
    ));
    relays
        .admit("code-b", relay(&offer, "bob", "poll-b", 1_000))
        .unwrap();
    assert_eq!(relays.0.len(), MAX_RELAYS_PER_APPROVER + 1);
}

/// A redeemed request's relay keeps its outcome and lets the change go, ends no later than the
/// grace, and goes at its approver's first read. Other relays are left alone, and a relay
/// redeemed with no outcome is dropped.
#[test]
fn a_redeemed_relay_keeps_its_outcome_until_read() {
    let offer = offer();
    let mut relays = LinkRelays::default();
    let mut committed = relay(&offer, "alice", "poll-a", 5_000);
    committed.stage = Stage::Committed(vec![7; 64]);
    relays.admit("code-a", committed).unwrap();
    relays
        .admit("code-b", relay(&offer, "alice", "poll-b", 1_000))
        .unwrap();
    relays
        .admit("code-c", relay(&offer, "alice", "poll-c", 1_000))
        .unwrap();

    relays.redeem("poll-a", 100);
    relays.redeem("poll-c", 100);
    let kept = &relays.0["code-a"];
    assert_eq!(kept.stage, Stage::Redeemed("committed"));
    assert!(kept.answer.is_none());
    assert_eq!(kept.expires, 100 + COMMITTED_GRACE);
    assert_eq!(relays.0["code-b"].stage, Stage::Approved);
    assert!(!relays.0.contains_key("code-c"));

    // Someone else's read is refused and leaves the outcome in place.
    assert!(matches!(
        relays.read_status("code-a", "bob", "session"),
        Err(Error::Denied)
    ));
    let read = relays.read_status("code-a", "alice", "session").unwrap();
    assert_eq!(read["state"], "committed");
    assert!(!relays.0.contains_key("code-a"));
    assert!(relays.0.contains_key("code-b"));
}

/// Redeemed relays never refuse a tap: they count towards neither cap, and give up their place
/// in a full table.
#[test]
fn redeemed_relays_give_up_their_place() {
    let offer = offer();
    let mut relays = LinkRelays::default();
    for n in 0..MAX_LINK_RELAYS {
        let mut held = relay(&offer, "alice", &format!("poll-{n}"), 1_000);
        held.stage = Stage::Anchored;
        relays.0.insert(format!("code-{n}"), held);
        relays.redeem(&format!("poll-{n}"), 100);
    }
    assert_eq!(relays.0.len(), MAX_LINK_RELAYS);
    relays
        .admit("code-new", relay(&offer, "alice", "poll-new", 1_000))
        .unwrap();
    assert!(relays.0.len() <= MAX_LINK_RELAYS);
    assert_eq!(relays.0["code-new"].stage, Stage::Approved);
}
