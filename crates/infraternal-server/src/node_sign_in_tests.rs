//! A sign-in has a stable id that does not reveal its hash, and the server
//! remembers only the nodes that hold a live permission under it.
use super::*;
use std::sync::Mutex;

/// The id is stable, distinct for distinct sign-ins, and not the hash's bytes.
#[test]
fn a_sign_in_has_a_stable_id_that_is_not_its_hash() {
    let hash = "0123456789abcdef-stored-hash";
    let id = sign_in_id(hash);
    assert_eq!(id, sign_in_id(hash));
    assert_ne!(id, sign_in_id("hash-b"));
    assert_ne!(id.as_bytes(), &hash.as_bytes()[..16]);
}

/// A grant that allows these accounts.
fn accounts(names: &[&str]) -> LoginGrant {
    LoginGrant {
        accounts: names.iter().map(|name| (*name).to_owned()).collect(),
        ..LoginGrant::default()
    }
}

/// A permission is remembered until its sign-in ends, not until it expires: an
/// admitted connection outlives the permission that admitted it.
#[test]
fn a_sign_in_is_remembered_until_it_ends_not_until_its_permission_expires() {
    let permits = NodePermits::default();
    let (sign_in, first, second) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    permits.record(sign_in, "p", "h", first, &accounts(&["a"]));
    permits.record(sign_in, "p", "h", second, &accounts(&["a"]));
    // Hours later, with a newer permission to another sign-in recorded between.
    permits.record(Uuid::new_v4(), "q", "g", first, &accounts(&["a"]));
    assert_eq!(permits.held().len(), 3, "nothing was forgotten by time");
    permits.end(sign_in, 10);
    let mut due = permits.due(10);
    due.sort();
    let mut expected = vec![(sign_in, first), (sign_in, second)];
    expected.sort();
    assert_eq!(due, expected);
    assert_eq!(permits.held().len(), 1, "the other sign-in is untouched");
}

/// One sign-in cannot make the server remember more than the bound.
#[test]
fn one_sign_in_is_remembered_for_a_bounded_number_of_nodes() {
    let permits = NodePermits::default();
    let sign_in = Uuid::new_v4();
    for _ in 0..MAX_NODES * 2 {
        permits.record(sign_in, "p", "h", Uuid::new_v4(), &LoginGrant::default());
    }
    assert_eq!(permits.held().len(), MAX_NODES);
}

/// An end that could not be delivered is tried again after 5 s, 30 s, 5 min and
/// then every 30 min, and dropped after a day.
#[test]
fn an_undelivered_end_is_retried_and_finally_dropped() {
    let permits = NodePermits::default();
    let (sign_in, node) = (Uuid::new_v4(), Uuid::new_v4());
    permits.record(sign_in, "p", "h", node, &LoginGrant::default());
    permits.end(sign_in, 100);
    assert_eq!(permits.due(100), vec![(sign_in, node)]);
    let mut now = 100;
    for wait in [5, 30, 300, 1_800, 1_800] {
        permits.failed(sign_in, node, now);
        assert!(permits.due(now + wait - 1).is_empty(), "too early");
        now += wait;
        assert_eq!(permits.due(now), vec![(sign_in, node)], "due after {wait}");
    }
    permits.delivered(sign_in, node);
    assert!(permits.due(now).is_empty(), "delivered ends are forgotten");
    permits.end(sign_in, 0);
    permits.record(sign_in, "p", "h", node, &LoginGrant::default());
    permits.end(sign_in, 100);
    assert!(
        permits.due(100 + GIVE_UP_AFTER).is_empty(),
        "dropped after a day"
    );
}

/// What a grant change loses is a cut; what it only adds is not.
#[test]
fn only_a_lost_account_counts_as_narrowing() {
    let any = LoginGrant {
        any_account: true,
        ..LoginGrant::default()
    };
    assert!(within(&accounts(&["a"]), &accounts(&["a", "b"])));
    assert!(within(&accounts(&["a"]), &any));
    assert!(!within(&accounts(&["a", "b"]), &accounts(&["a"])));
    assert!(!within(&any, &accounts(&["a"])));
    assert!(!within(&accounts(&["a"]), &LoginGrant::default()));
}

/// The periodic pass ends a sign-in whose session is gone, ends a node whose
/// grant narrowed (the person's other nodes keep theirs), leaves a widened
/// grant and a failed read alone, and retries what could not be delivered.
#[tokio::test]
async fn the_periodic_pass_ends_what_lost_its_session_or_access() {
    let permits = NodePermits::default();
    let (kept, expired, narrowed, widened, unread) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let (node_a, node_b, node_c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    permits.record(expired, "p", "gone", node_a, &accounts(&["a"]));
    permits.record(narrowed, "n", "live-n", node_a, &accounts(&["a", "b"]));
    permits.record(narrowed, "n", "live-n", node_b, &accounts(&["a", "b"]));
    permits.record(widened, "w", "live-w", node_a, &accounts(&["a"]));
    permits.record(unread, "u", "live-u", node_c, &accounts(&["a"]));
    permits.record(kept, "k", "live-k", node_a, &accounts(&["a"]));
    let sent = Mutex::new(Vec::new());
    tick(
        &permits,
        1_000,
        |_, hash| async move { Some(hash != "gone") },
        |person, node| async move {
            match (person.as_str(), node) {
                ("n", node) if node == node_a => Some(accounts(&["a"])),
                ("n", _) => Some(accounts(&["a", "b"])),
                ("w", _) => Some(accounts(&["a", "b"])),
                ("u", _) => None,
                _ => Some(accounts(&["a"])),
            }
        },
        |sign_in, node| {
            sent.lock().unwrap().push((sign_in, node));
            async move { sign_in != expired }
        },
    )
    .await;
    let mut sent = sent.into_inner().unwrap();
    sent.sort();
    let mut expected = vec![(expired, node_a), (narrowed, node_a)];
    expected.sort();
    assert_eq!(sent, expected);
    // The expired sign-in's node was unreachable: its end waits for the retry.
    assert!(permits.due(1_000).is_empty());
    assert_eq!(permits.due(1_005), vec![(expired, node_a)]);
    // The narrowed sign-in lost node_a only; the others are intact.
    let mut held: Vec<_> = permits.held().into_iter().map(|h| h.sign_in).collect();
    held.sort();
    let mut intact = vec![widened, unread, kept, narrowed];
    intact.sort();
    assert_eq!(held, intact);
}
