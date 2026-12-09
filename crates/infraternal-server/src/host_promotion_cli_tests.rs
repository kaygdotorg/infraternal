//! The terminal's hand-off of an approved promotion: bound to its key and person, spent once,
//! and forgotten when it expires (#795).
use super::CliPromotions;
use crate::{auth::PromotionApproval, host_promotion::Refused};
use uuid::Uuid;

/// A hand-off for request `r` held by key `k` of `owner`, bound to session `s`, with a fixture
/// approval for a fresh attempt; it expires at `expires` plus the status grace.
async fn held(expires: i64) -> (CliPromotions, Uuid) {
    let (promotions, ..) = crate::host_promotion::tests::promotions().await;
    let cli = CliPromotions::new(promotions);
    let attempt = Uuid::new_v4();
    cli.hold(
        "r".into(),
        "k".into(),
        "owner".into(),
        "s".into(),
        PromotionApproval::fixture(attempt, "owner"),
        expires,
        100,
    )
    .unwrap();
    (cli, attempt)
}

/// Another key, another person or an unknown request gets nothing, and does not spend the
/// approval: the right key still can.
#[tokio::test]
async fn only_the_requesting_key_of_the_same_person_continues() {
    let (cli, _) = held(1_000).await;
    assert_eq!(
        cli.finish("r", "other", "owner", None, 200)
            .await
            .unwrap_err(),
        Refused::Forbidden
    );
    assert_eq!(
        cli.finish("r", "k", "someone", None, 200)
            .await
            .unwrap_err(),
        Refused::Forbidden
    );
    assert_eq!(
        cli.finish("x", "k", "owner", None, 200).await.unwrap_err(),
        Refused::Forbidden
    );
    assert_eq!(
        cli.status("r", "other", "owner", 200).await.unwrap_err(),
        Refused::Forbidden
    );
    assert!(
        cli.lock()["r"].approval.is_some(),
        "a refused caller spent the approval"
    );
    let _ = cli
        .finish("r", "k", "owner", Some("AA==".into()), 200)
        .await;
    assert!(
        cli.lock()
            .get("r")
            .is_none_or(|handoff| handoff.approval.is_none()),
        "the requesting key did not reach the promotion"
    );
}

/// The approval is spent by the first finish, whatever its outcome: a second finish, a replay
/// of the same sealed bytes included, is refused before the promotion is asked again.
#[tokio::test]
async fn the_approval_is_spent_once() {
    let (cli, _) = held(1_000).await;
    let _ = cli
        .finish("r", "k", "owner", Some("AA==".into()), 200)
        .await;
    assert_eq!(
        cli.finish("r", "k", "owner", Some("AA==".into()), 201)
            .await
            .unwrap_err(),
        Refused::Forbidden
    );
}

/// A hand-off past its attempt's expiry and the status grace is gone.
#[tokio::test]
async fn an_expired_hand_off_is_refused() {
    let (cli, _) = held(150).await;
    let late = 150 + super::STATUS_GRACE_SECONDS;
    assert_eq!(
        cli.finish("r", "k", "owner", None, late).await.unwrap_err(),
        Refused::Forbidden
    );
    assert_eq!(
        cli.status("r", "k", "owner", late).await.unwrap_err(),
        Refused::Forbidden
    );
}

/// The store is bounded: past the cap, a new hand-off is refused as busy.
#[tokio::test]
async fn the_hand_off_store_is_bounded() {
    let (promotions, ..) = crate::host_promotion::tests::promotions().await;
    let cli = CliPromotions::new(promotions);
    for n in 0..super::MAX_HANDOFFS {
        cli.hold(
            format!("r{n}"),
            "k".into(),
            "owner".into(),
            "s".into(),
            PromotionApproval::fixture(Uuid::new_v4(), "owner"),
            1_000,
            100,
        )
        .unwrap();
    }
    assert_eq!(
        cli.hold(
            "late".into(),
            "k".into(),
            "owner".into(),
            "s".into(),
            PromotionApproval::fixture(Uuid::new_v4(), "owner"),
            1_000,
            100
        )
        .unwrap_err(),
        Refused::Busy
    );
}

/// A finish that does not start the promotion (here the fixture's attempt is unknown to the
/// store, as after a wrong password or a lock) frees its slot at once: more failed finishes in a
/// row than the cap never leave the store busy.
#[tokio::test]
async fn failed_finishes_free_their_slots() {
    let (promotions, ..) = crate::host_promotion::tests::promotions().await;
    let cli = CliPromotions::new(promotions);
    for n in 0..=super::MAX_HANDOFFS {
        let request = format!("r{n}");
        cli.hold(
            request.clone(),
            "k".into(),
            "owner".into(),
            "s".into(),
            PromotionApproval::fixture(Uuid::new_v4(), "owner"),
            1_000,
            100,
        )
        .unwrap_or_else(|refused| panic!("hold {n} refused: {refused:?}"));
        let answer = cli
            .finish(&request, "k", "owner", Some("AA==".into()), 200)
            .await;
        assert!(
            !matches!(&answer, Ok(value) if value["outcome"] == "started"),
            "{answer:?}"
        );
        assert!(cli.lock().is_empty(), "finish {n} kept its slot");
    }
}
