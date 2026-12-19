//! The page's join check on native, with real keys: what the wasm exports run.

#![allow(clippy::unwrap_used)]

use infraternal_roster::join_link::{self, HostOffer, JoinOperation};
use infraternal_roster::test_support::genesis_then_machines;
use infraternal_roster::{
    AccountId, AdminId, CompositeKey, DeploymentId, InstallMode, InstallationId, LocalAdminKey,
    RoleKey,
};
use infraternal_sig::SECRET_KEY_BYTES;
use zeroize::Zeroizing;

use super::{JoinApproval, JoinError, operation_name};
use crate::roster::{Anchor, TabRoster};

/// A deployment with one admin key, the keeper, an optional host already in the roster, and the
/// tab's verified roster.
struct World {
    /// The tab's verified roster.
    roster: TabRoster,
}

/// A host's offer and identity secret.
fn host() -> (HostOffer, infraternal_sig::SecretKey) {
    let secret = infraternal_sig::SecretKey::generate().unwrap();
    let offer = HostOffer::new(
        InstallationId::random().unwrap(),
        CompositeKey::from_public(secret.public_key()),
        Some([7; 32]),
        InstallMode::System,
        None,
        "build-01".to_owned(),
    )
    .unwrap();
    (offer, secret)
}

/// Build the world: a genesis with the admin and keeper only and, when `live` is given, one
/// admin-signed change adding that host (its own key proves the record), so the tab opens its
/// roster from the genesis and that change (#1134 S0-a).
fn world(live: Option<(&HostOffer, &infraternal_sig::SecretKey)>) -> World {
    let mut seed = [0; SECRET_KEY_BYTES];
    getrandom::fill(&mut seed).unwrap();
    let admin = AdminId::random().unwrap();
    let account = AccountId::random().unwrap();
    let key = LocalAdminKey::new(
        admin,
        account,
        infraternal_sig::SecretKey::from_seed_bytes(Zeroizing::new(seed)),
    );
    let keeper = RoleKey::generate().unwrap();
    let chain = genesis_then_machines(
        DeploymentId::random().unwrap(),
        &key,
        &keeper,
        live.map(|(offer, secret)| (offer.record(account, None, None, vec![]), secret)),
    )
    .unwrap();
    let anchor = Anchor {
        genesis: chain.pin,
        floor: 0,
    };
    World {
        roster: TabRoster::open(&anchor, None, Some(&chain.genesis), &chain.change_slices())
            .unwrap(),
    }
}

/// Open the host's request as the page would, from the link's secret bytes.
fn open(offer: &HostOffer, s: &[u8; 32]) -> JoinApproval {
    let bytes = offer.to_bytes();
    let secret = join_link::JoinSecret::from_bytes(s).unwrap();
    let tag = join_link::tag_machine(&secret, &join_link::offer_digest(&bytes));
    let mut page_copy = s.to_vec();
    let approval =
        JoinApproval::open(&mut page_copy, &bytes, &offer.identity_key.0[..], &tag).unwrap();
    assert_eq!(page_copy, vec![0; 32], "the page's secret is zeroed");
    approval
}

/// The page names every operation from its own roster, and this module has nothing to answer
/// with: the tab's answer (D533) is signed only in the roster signer module, which checks the
/// offer and the operation again. `JoinApproval` has no method that makes a tag or signs
/// anything, so this checks the names the screen picks from.
#[test]
fn the_page_names_the_operation_and_answers_nothing() {
    let (offer, _) = host();
    let w = world(None);
    let approval = open(&offer, &[0x5a; 32]);
    assert_eq!(approval.offer(), &offer);
    assert_eq!(approval.operation(&w.roster), JoinOperation::Add);
    assert_eq!(operation_name(approval.operation(&w.roster)), "add");

    let (live, live_secret) = host();
    let w = world(Some((&live, &live_secret)));
    let (fresh, _) = host();
    let rekeyed = HostOffer::new(
        live.installation_id,
        fresh.identity_key,
        Some([8; 32]),
        live.mode,
        live.execution_uid,
        live.name.clone(),
    )
    .unwrap();
    let approval = open(&rekeyed, &[0x5b; 32]);
    assert_eq!(approval.operation(&w.roster), JoinOperation::Replace);
    assert_eq!(operation_name(approval.operation(&w.roster)), "replace");

    let approval = open(&live, &[2; 32]);
    assert_eq!(approval.operation(&w.roster), JoinOperation::AnchorOnly);
    assert_eq!(operation_name(approval.operation(&w.roster)), "anchor");
}

/// A wrong secret, a swapped offer, a short secret or a wiped (all-zero) one never opens.
#[test]
fn open_refuses_what_the_link_does_not_vouch_for() {
    let (offer, _) = host();
    let bytes = offer.to_bytes();
    let secret = join_link::JoinSecret::from_bytes(&[4; 32]).unwrap();
    let tag = join_link::tag_machine(&secret, &join_link::offer_digest(&bytes));
    let mut other = [5; 32].to_vec();
    assert!(matches!(
        JoinApproval::open(&mut other, &bytes, &offer.identity_key.0[..], &tag),
        Err(JoinError::Offer(_))
    ));
    assert_eq!(other, vec![0; 32]);
    let mut short = [4; 31].to_vec();
    assert!(matches!(
        JoinApproval::open(&mut short, &bytes, &offer.identity_key.0[..], &tag),
        Err(JoinError::Secret)
    ));
    assert_eq!(short, vec![0; 31]);
    // A page copy that was already wiped never opens, even with a tag computed under zeros.
    let mut wiped = vec![0; 32];
    assert!(matches!(
        JoinApproval::open(&mut wiped, &bytes, &offer.identity_key.0[..], &tag),
        Err(JoinError::Secret)
    ));
    let (swapped, _) = host();
    let mut s = [4; 32].to_vec();
    assert!(
        JoinApproval::open(
            &mut s,
            &swapped.to_bytes(),
            &swapped.identity_key.0[..],
            &tag
        )
        .is_err()
    );
}
