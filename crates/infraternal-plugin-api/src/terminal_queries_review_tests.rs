//! Independently checks D307 output eviction, replay deadlines and session-scale storage bounds.
use super::*;

/// Two positions in one chunk are claimed in order without reopening either.
#[test]
fn two_positions_in_one_chunk_are_claimed_in_order_without_reopening_either() {
    let mut registry = Registry::default();
    let now = Instant::now();
    let session = [1; 16];
    registry.output(session, 100, b"\x1b[6n\x1b[5n", now);
    for position in [100, 104] {
        assert!(registry.accept(session, position, b"renderer answer", now));
        assert!(!registry.accept(session, position, b"another viewer", now));
    }
    assert_eq!(registry.sessions[&session].claimed.len(), 2);
}

/// Trimmed output refuses its answer without reopening an accepted position.
#[test]
fn trimmed_output_refuses_its_answer_without_reopening_an_accepted_position() {
    let mut registry = Registry::default();
    let now = Instant::now();
    let session = [1; 16];
    for position in 0..=POSITIONS as u64 {
        registry.output(
            session,
            position,
            b"x",
            now + Duration::from_nanos(position),
        );
    }
    let accepted_at = now + Duration::from_millis(1);
    assert!(!registry.accept(session, 0, b"trimmed answer", accepted_at));
    assert!(registry.accept(session, 1, b"first viewer", accepted_at));
    registry.output(
        session,
        0,
        b"replayed bytes",
        now + Duration::from_millis(500),
    );
    let replayed_at = now + Duration::from_millis(500);
    assert!(!registry.accept(session, 0, b"trimmed replay answer", replayed_at));
    assert!(!registry.accept(session, 1, b"duplicate replay answer", replayed_at));
}

/// A lagging viewer cannot renew a deadline after the first viewer answered.
#[test]
fn a_lagging_viewer_cannot_renew_a_deadline_after_the_first_viewer_answered() {
    let mut registry = Registry::default();
    let now = Instant::now();
    let session = [1; 16];
    registry.output(session, 0, b"\x1b[6n", now);
    assert!(registry.accept(session, 0, b"first viewer", now));
    registry.output(session, 0, b"\x1b[6n", now + WINDOW);
    assert!(!registry.accept(session, 0, b"lagging viewer", now + WINDOW));
    registry.output(session, 4, b"\x1b[5n", now + WINDOW);
    assert!(registry.accept(session, 4, b"new live answer", now + WINDOW));
    assert!(!registry.accept(session, 0, b"old answer after claim cleanup", now + WINDOW));
}

/// All session tables remain bounded at the registry limit.
#[test]
fn all_session_tables_remain_bounded_at_the_registry_limit() {
    let mut registry = Registry::default();
    let now = Instant::now();
    for id in 0..=SESSIONS as u64 {
        let mut session = [0; 16];
        session[..8].copy_from_slice(&id.to_le_bytes());
        for position in 0..=POSITIONS as u64 {
            let observed = now + Duration::from_nanos(position);
            registry.output(session, position, b"x", observed);
            let _ = registry.accept(session, position, b"answer", observed);
        }
    }
    assert_eq!(registry.sessions.len(), SESSIONS);
    for state in registry.sessions.values() {
        assert_eq!(state.output.len(), POSITIONS);
        assert_eq!(state.claimed.len(), POSITIONS);
    }
}

/// A reply the coordinator admitted before any direct viewer watched the session
/// still blocks a direct reply to the same query once one does (D307, J1668).
#[test]
fn a_coordinator_reply_sent_before_direct_viewing_blocks_a_later_direct_reply() {
    let mut registry = Registry::default();
    let now = Instant::now();
    let session = [3; 16];
    assert!(
        registry.claim_admitted(session, 100, now),
        "the first reply passes"
    );
    registry.output(session, 100, b"\x1b[6n", now);
    assert!(
        !registry.accept(session, 100, b"direct viewer", now),
        "the position already has its reply"
    );
    assert!(!registry.claim_admitted(session, 100, now), "and not twice");
}

/// A claim lives until its own reply deadline whatever the viewers do: the last
/// viewer leaving does not reopen an answered query for the next one.
#[test]
fn a_claim_outlives_a_change_of_direct_viewers_until_its_deadline() {
    let mut registry = Registry::default();
    let now = Instant::now();
    let session = [4; 16];
    registry.output(session, 0, b"\x1b[6n", now);
    assert!(registry.accept(session, 0, b"first viewer", now));
    // The only viewer leaves and another attaches; the output is replayed to it.
    registry.release(session, now);
    registry.output(session, 0, b"\x1b[6n", now);
    assert!(
        !registry.accept(session, 0, b"second viewer", now),
        "the answered query is not answered again"
    );
    // Once the deadline passes nothing is retained for the session.
    registry.release(session, now + WINDOW + Duration::from_millis(1));
    assert!(registry.sessions.is_empty());
}
