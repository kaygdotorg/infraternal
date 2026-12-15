//! The relay table's own rules (D498, #801): it holds at most [`MAX_LINK_RELAYS`] relays and at
//! most [`MAX_RELAYS_PER_APPROVER`] for one person, an expired relay frees its place, a
//! redeemed request's relay keeps only its outcome, until its approver reads it, a released
//! relay frees its approver's place for good and gives up its place in a full table, and a relay
//! whose proof is with the keeper outlives its request by the finalization grace.

use super::{
    ANCHOR_REFUSED, ANCHOR_REFUSED_NO_ADDRESS, COMMITTED_GRACE, FINALIZE_GRACE, LinkRelays,
    MAX_LINK_RELAYS, MAX_RELAYS_PER_APPROVER, Relay, Stage, anchor_refused_text, with_way_out,
};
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
        own_device: false,
        poll_hash: poll_hash.to_owned(),
        offer: Arc::clone(offer),
        expires,
        sent: 0,
        answer: None,
        stage: Stage::Approved,
        released: false,
        rejoined: false,
        server_agent_marked: None,
        outcomes: Vec::new(),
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
        held.stage = Stage::Committed(vec![]);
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

/// A released relay (here an anchor the server refused) holds none of its approver's places,
/// so a person with [`MAX_RELAYS_PER_APPROVER`] requests over still taps one more (#801 L1 slice
/// c). Its approver reads the refusal on every read; a redeem never turns it into anything else.
#[test]
fn a_released_relay_frees_its_approvers_place() {
    let offer = offer();
    let mut relays = LinkRelays::default();
    for n in 0..MAX_RELAYS_PER_APPROVER {
        relays
            .admit(
                &format!("code-{n}"),
                relay(&offer, "alice", &format!("poll-{n}"), 1_000),
            )
            .unwrap();
    }
    assert!(matches!(
        relays.admit("code-more", relay(&offer, "alice", "poll-more", 1_000)),
        Err(Error::Throttled)
    ));
    let refused = relays.0.get_mut("code-0").unwrap();
    refused.stage = Stage::Ended(ANCHOR_REFUSED);
    refused.released = true;
    relays
        .admit("code-more", relay(&offer, "alice", "poll-more", 1_000))
        .unwrap();
    assert_eq!(relays.0.len(), MAX_RELAYS_PER_APPROVER + 1);

    for _ in 0..2 {
        let read = with_way_out(
            relays.read_status("code-0", "alice", "session").unwrap(),
            "https://example.org",
        );
        assert_eq!(read["state"], "ended");
        assert_eq!(read["reason"], ANCHOR_REFUSED);
        assert!(read["message"].as_str().is_some_and(|text| {
            text.ends_with("run sudo infraternal up https://example.org --start-over on it.")
        }));
    }
    relays.redeem("poll-0", 100);
    assert!(!relays.0.contains_key("code-0"));
}

/// A released relay that ends later (a committed change for a host the server has a row for,
/// whose checkpoint went) stays released: it never counts against its approver again. With the
/// person at their cap of open relays beside it, one of those ending frees exactly one place
/// (#801: the ended relay used to count again, putting the person at nine).
#[test]
fn a_released_relay_that_ends_stays_released() {
    let offer = offer();
    let mut relays = LinkRelays::default();
    let mut released = relay(&offer, "alice", "poll-r", 1_000);
    released.stage = Stage::Committed(vec![]);
    released.released = true;
    relays.admit("code-r", released).unwrap();
    for n in 0..MAX_RELAYS_PER_APPROVER {
        relays
            .admit(
                &format!("code-{n}"),
                relay(&offer, "alice", &format!("poll-{n}"), 1_000),
            )
            .unwrap();
    }
    relays.0.get_mut("code-r").unwrap().stage = Stage::Ended("roster_kept_changing");
    assert!(matches!(
        relays.admit("code-more", relay(&offer, "alice", "poll-more", 1_000)),
        Err(Error::Throttled)
    ));
    relays.0.remove("code-0");
    relays
        .admit("code-more", relay(&offer, "alice", "poll-more", 1_000))
        .unwrap();
}

/// One person's released relays never fill the table for everyone else (#801): with
/// [`MAX_LINK_RELAYS`] of alice's released relays held, a 65th tap by bob is taken, and the one
/// that gives up its place is an ended relay before one whose host may still collect its
/// commit. An open relay is never evicted: a table of open relays still refuses.
#[test]
fn released_relays_give_up_their_place_in_a_full_table() {
    let offer = offer();
    let mut relays = LinkRelays::default();
    for n in 0..MAX_LINK_RELAYS {
        let mut held = relay(&offer, "alice", &format!("poll-{n}"), 1_000);
        held.stage = if n == 7 {
            Stage::Ended(ANCHOR_REFUSED)
        } else {
            Stage::Committed(vec![])
        };
        held.released = true;
        relays.admit(&format!("code-{n}"), held).unwrap();
    }
    assert_eq!(relays.0.len(), MAX_LINK_RELAYS);
    relays
        .admit("code-bob", relay(&offer, "bob", "poll-bob", 1_000))
        .unwrap();
    assert_eq!(relays.0.len(), MAX_LINK_RELAYS);
    assert!(!relays.0.contains_key("code-7"));
    assert!(relays.0.contains_key("code-bob"));
    relays
        .admit("code-carol", relay(&offer, "carol", "poll-carol", 1_000))
        .unwrap();
    assert_eq!(relays.0.len(), MAX_LINK_RELAYS);

    let mut open = LinkRelays::default();
    for n in 0..MAX_LINK_RELAYS {
        open.admit(
            &format!("code-{n}"),
            relay(&offer, &format!("person-{n}"), &format!("poll-{n}"), 1_000),
        )
        .unwrap();
    }
    assert!(matches!(
        open.admit("code-bob", relay(&offer, "bob", "poll-bob", 1_000)),
        Err(Error::Throttled)
    ));
}

/// A relay whose proof is with the keeper outlives its request by [`FINALIZE_GRACE`], so the
/// keeper's outcome is still recorded when the request ends during ordering (#801); any other
/// relay goes at its expiry, and an ordering one goes too once the grace is over.
#[test]
fn a_relay_being_ordered_outlives_its_request_by_the_grace() {
    let offer = offer();
    let mut relays = LinkRelays::default();
    let mut ordering = relay(&offer, "alice", "poll-o", 1_000);
    ordering.stage = Stage::Ordering(1);
    relays.admit("code-o", ordering).unwrap();
    let mut waiting = relay(&offer, "alice", "poll-w", 1_000);
    waiting.stage = Stage::WaitingHost;
    relays.admit("code-w", waiting).unwrap();

    relays.prune(1_000);
    assert!(relays.0.contains_key("code-o"));
    assert!(!relays.0.contains_key("code-w"));
    relays.prune(1_000 + FINALIZE_GRACE - 1);
    assert!(relays.0.contains_key("code-o"));
    relays.prune(1_000 + FINALIZE_GRACE);
    assert!(!relays.0.contains_key("code-o"));
}

/// The way out names the server's address only as a shell takes it safely (#801):
/// a name bare and byte for byte, with or without a port; a bracketed IPv6 address in single
/// quotes, since bare brackets are a pathname pattern; and anything else, a hostile origin
/// included, not at all: the sentence then names no command and holds nothing of the origin.
#[test]
fn the_way_out_quotes_only_what_a_shell_would_expand() {
    let sentence = |address: &str| {
        format!(
            "This device is already in your roster, and it can't be trusted again from here. To join it again as a new device, run sudo infraternal up {address} --start-over on it."
        )
    };
    for name in [
        "https://example.org",
        "https://server.example.org:8443",
        "https://a-1.b2.example",
        "https://192.0.2.7:443",
    ] {
        assert_eq!(anchor_refused_text(name), sentence(name), "{name}");
    }
    for literal in [
        "https://[::1]:8443",
        "https://[::1]",
        "https://[2001:db8::7]",
    ] {
        assert_eq!(
            anchor_refused_text(literal),
            sentence(&format!("'{literal}'")),
            "{literal}"
        );
    }
    let long = format!("https://{}.example", "a".repeat(64));
    let too_long = format!(
        "https://{}",
        std::iter::repeat_n("a".repeat(63), 4)
            .collect::<Vec<_>>()
            .join(".")
    );
    for hostile in [
        "http://example.org",
        "https://example.org/",
        "https://example.org;id",
        "https://example.org$(id)",
        "https://ex ample.org",
        "https://example.org\nid",
        "https://Example.org",
        "https://-a.example.org",
        "https://a-.example.org",
        "https://a..example.org",
        "https://example.org:",
        "https://example.org:123456",
        "https://example.org:80:80",
        "https://[::1]'$(id)'",
        "https://[::1']:8443",
        "https://[]:8443",
        "https://[::g]:8443",
        "https://[::1]x",
        "https://'example.org'",
        long.as_str(),
        too_long.as_str(),
    ] {
        let text = anchor_refused_text(hostile);
        assert_eq!(text, ANCHOR_REFUSED_NO_ADDRESS, "{hostile:?}");
        assert!(!text.contains("sudo"), "{hostile:?}");
    }
}
