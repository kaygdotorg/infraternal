//! The server's table of open QR unlock requests: who may see, answer and
//! collect a request, how long it lives and how many there can be (#609, D419).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_secrets::unlock::{
    AccountDek,
    qr::{QR_LIFETIME_SECS, QrApproval, QrApprover, QrNewDevice, QrScan},
    relay::{
        RELAY_OPEN_PER_ACCOUNT, RELAY_OPEN_TOTAL, RELAY_STARTS_PER_ACCOUNT, RelayCaller,
        RelayError, RelayOutcome, UnlockRelay,
    },
};
use std::net::IpAddr;

/// The account most tests use.
const ACCOUNT: &str = "0195c0a0-1111-7000-8000-000000000001";
/// Another account on the same server.
const OTHER: &str = "0195c0a0-2222-7000-8000-000000000002";
/// The session of the device that shows the code.
const LAPTOP: &str = "session-laptop";
/// The session that approves.
const PHONE: &str = "session-phone";
/// Fixed current time in Unix seconds.
const NOW: i64 = 1_800_000_000;
/// The app's origin.
const ORIGIN: &str = "https://infraternal.example";

/// A caller of `session` in `account`.
const fn caller<'a>(account: &'a str, session: &'a str) -> RelayCaller<'a> {
    RelayCaller {
        account_id: account,
        session_id: session,
    }
}

/// The laptop's caller.
const fn laptop() -> RelayCaller<'static> {
    caller(ACCOUNT, LAPTOP)
}

/// The phone's caller.
const fn phone() -> RelayCaller<'static> {
    caller(ACCOUNT, PHONE)
}

/// The address the laptop's request arrives from.
fn source() -> IpAddr {
    "192.0.2.7".parse().unwrap()
}

/// A real request of `account` on `session`, started in `relay` at `now`, and the
/// approval a phone would send for it.
fn started(
    relay: &mut UnlockRelay,
    account: &str,
    session: &str,
    now: i64,
) -> (QrNewDevice, String, QrApproval) {
    let mut device = QrNewDevice::start(account, session, "Firefox on Linux", now).unwrap();
    let start = device.message().clone();
    let record = relay
        .start(caller(account, session), &start, source(), now)
        .unwrap();
    device.accept_record(&record).unwrap();
    let text = device.qr_text(ORIGIN).unwrap();
    let mut approver = QrApprover::new(account, PHONE).unwrap();
    let scan = QrScan::parse(&text, ORIGIN).unwrap();
    let review = approver.review(scan, &record, now).unwrap();
    let approval = approver
        .approve(review, &AccountDek::from_bytes([0x5a; 32]), now)
        .unwrap();
    (device, record.request_id, approval)
}

/// The record takes the account, session, address and times from the server, and
/// the approval reaches only the device that asked, once.
#[test]
fn a_request_is_recorded_approved_and_collected_once() {
    let mut relay = UnlockRelay::default();
    let (device, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    let record = relay.read(phone(), &id, NOW + 1).unwrap().clone();
    assert_eq!(
        (record.account_id.as_str(), record.device_id.as_str()),
        (ACCOUNT, LAPTOP)
    );
    assert_eq!(record.source_address, "192.0.2.7");
    assert_eq!(
        (record.created_at, record.expires_at),
        (NOW, NOW + QR_LIFETIME_SECS)
    );
    assert_eq!(relay.take(laptop(), &id, NOW + 1), Ok(None));
    assert_eq!(
        relay
            .check_approval(phone(), &approval, NOW + 2)
            .map(|found| found.request_id.clone()),
        Ok(id.clone())
    );
    relay.approve(phone(), &approval, NOW + 2).unwrap();
    let Some(RelayOutcome::Approved(answer)) = relay.take(laptop(), &id, NOW + 3).unwrap() else {
        panic!("not approved");
    };
    assert_eq!(answer.approver_device_id, PHONE);
    assert_eq!(answer.expires_at, record.expires_at);
    // The answer opens on the device, and the relay has forgotten the request.
    assert_eq!(
        device.open(&answer, NOW + 3).unwrap().as_bytes(),
        &[0x5a; 32]
    );
    assert_eq!(
        relay.take(laptop(), &id, NOW + 3),
        Err(RelayError::Unavailable)
    );
}

/// Another account sees nothing: every call answers as for a request that never
/// existed.
#[test]
fn another_account_sees_nothing() {
    let mut relay = UnlockRelay::default();
    let (_, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    let stranger = caller(OTHER, PHONE);
    assert_eq!(
        relay.read(stranger, &id, NOW).map(drop),
        Err(RelayError::Unavailable)
    );
    assert_eq!(
        relay.check_approval(stranger, &approval, NOW),
        Err(RelayError::Unavailable)
    );
    assert_eq!(
        relay.approve(stranger, &approval, NOW),
        Err(RelayError::Unavailable)
    );
    assert_eq!(
        relay.refuse(stranger, &id, NOW),
        Err(RelayError::Unavailable)
    );
    // Even a stranger who guessed the session label collects nothing.
    assert_eq!(
        relay.take(caller(OTHER, LAPTOP), &id, NOW),
        Err(RelayError::Unavailable)
    );
    assert!(relay.read(phone(), &id, NOW).is_ok());
}

/// A device cannot approve itself, and only it collects the outcome.
#[test]
fn only_another_session_approves_and_only_the_asking_one_collects() {
    let mut relay = UnlockRelay::default();
    let (_, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    assert_eq!(
        relay.read(laptop(), &id, NOW).map(drop),
        Err(RelayError::OwnRequest)
    );
    assert_eq!(
        relay.approve(laptop(), &approval, NOW),
        Err(RelayError::OwnRequest)
    );
    relay.approve(phone(), &approval, NOW).unwrap();
    assert_eq!(relay.take(phone(), &id, NOW), Err(RelayError::Unavailable));
    assert!(matches!(
        relay.take(laptop(), &id, NOW),
        Ok(Some(RelayOutcome::Approved(_)))
    ));
}

/// The first answer stands.
#[test]
fn a_request_is_answered_once() {
    let mut relay = UnlockRelay::default();
    let (_, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    relay.approve(phone(), &approval, NOW).unwrap();
    assert_eq!(
        relay.approve(phone(), &approval, NOW),
        Err(RelayError::AlreadyAnswered)
    );
    assert_eq!(
        relay.refuse(phone(), &id, NOW),
        Err(RelayError::AlreadyAnswered)
    );
    assert_eq!(
        relay.read(phone(), &id, NOW).map(drop),
        Err(RelayError::AlreadyAnswered)
    );

    let (_, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    let refused = relay.refuse(phone(), &id, NOW).unwrap().unwrap();
    assert_eq!(refused.request_id, id);
    assert_eq!(
        relay.approve(phone(), &approval, NOW),
        Err(RelayError::AlreadyAnswered)
    );
    assert_eq!(
        relay.take(laptop(), &id, NOW),
        Ok(Some(RelayOutcome::Refused))
    );
}

/// Checking a refusal changes nothing: the server audits between the check and
/// the refusal, so a failed audit must leave the request as it was.
#[test]
fn checking_a_refusal_changes_nothing() {
    let mut relay = UnlockRelay::default();
    let (_, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    let checked = relay.check_refusal(phone(), &id, NOW).unwrap().cloned();
    assert_eq!(checked.map(|record| record.request_id), Some(id.clone()));
    assert_eq!(relay.take(laptop(), &id, NOW), Ok(None));
    assert_eq!(relay.check_refusal(laptop(), &id, NOW), Ok(None));
    assert_eq!(relay.take(laptop(), &id, NOW), Ok(None));
    assert_eq!(relay.approve(phone(), &approval, NOW), Ok(()));
    assert_eq!(
        relay.check_refusal(phone(), &id, NOW).map(drop),
        Err(RelayError::AlreadyAnswered)
    );
    assert_eq!(
        relay
            .check_refusal(caller("another-account", LAPTOP), &id, NOW)
            .map(drop),
        Err(RelayError::Unavailable)
    );
}

/// The asking device cancels its own request, which then is gone.
#[test]
fn the_asking_device_cancels_its_request() {
    let mut relay = UnlockRelay::default();
    let (_, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    assert_eq!(relay.refuse(laptop(), &id, NOW), Ok(None));
    assert_eq!(
        relay.approve(phone(), &approval, NOW),
        Err(RelayError::Unavailable)
    );
    assert_eq!(relay.take(laptop(), &id, NOW), Err(RelayError::Unavailable));
}

/// A request ends 60 seconds after it started. An answer given in time can still
/// be collected within the clock allowance.
#[test]
fn requests_end_after_a_minute() {
    let mut relay = UnlockRelay::default();
    let end = NOW + QR_LIFETIME_SECS;
    let (_, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    assert!(relay.read(phone(), &id, end).is_ok());
    assert_eq!(relay.ends_at(laptop(), &id, end), Ok(end));
    assert_eq!(
        relay.approve(phone(), &approval, end + 1),
        Err(RelayError::Unavailable)
    );
    assert_eq!(
        relay.take(laptop(), &id, end + 1),
        Err(RelayError::Unavailable)
    );

    let (_, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    relay.approve(phone(), &approval, end).unwrap();
    assert!(matches!(
        relay.take(laptop(), &id, end + 10),
        Ok(Some(RelayOutcome::Approved(_)))
    ));
    let (_, id, approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    relay.approve(phone(), &approval, end).unwrap();
    assert_eq!(
        relay.take(laptop(), &id, end + 11),
        Err(RelayError::Unavailable)
    );
}

/// A request ID works once, also after its request ended.
#[test]
fn a_request_id_is_not_taken_twice() {
    let mut relay = UnlockRelay::default();
    let device = QrNewDevice::start(ACCOUNT, LAPTOP, "Firefox", NOW).unwrap();
    let start = device.message().clone();
    let id = start.request_id.clone();
    let go = |relay: &mut UnlockRelay, now| relay.start(laptop(), &start, source(), now).map(drop);
    go(&mut relay, NOW).unwrap();
    assert_eq!(go(&mut relay, NOW), Err(RelayError::Reused));
    relay.refuse(laptop(), &id, NOW).unwrap();
    assert_eq!(go(&mut relay, NOW + 1), Err(RelayError::Reused));
    assert_eq!(go(&mut relay, NOW + 120), Err(RelayError::Reused));
    // Long after, nothing is remembered.
    go(&mut relay, NOW + 600).unwrap();
}

/// A malformed message stores nothing.
#[test]
fn a_malformed_message_is_refused() {
    let mut relay = UnlockRelay::default();
    let device = QrNewDevice::start(ACCOUNT, LAPTOP, "Firefox", NOW).unwrap();
    let mut start = device.message().clone();
    start.device_name = "line\nbreak".to_owned();
    assert!(matches!(
        relay.start(laptop(), &start, source(), NOW),
        Err(RelayError::Invalid(_))
    ));
    assert_eq!(relay.open_requests(), 0);
    let (_, _, mut approval) = started(&mut relay, ACCOUNT, LAPTOP, NOW);
    approval.nonce = "short".to_owned();
    assert!(matches!(
        relay.approve(phone(), &approval, NOW),
        Err(RelayError::Invalid(_))
    ));
}

/// Three open requests per account, 256 in all, and room again once they end.
#[test]
fn open_requests_are_bounded() {
    let mut relay = UnlockRelay::default();
    let try_start = |relay: &mut UnlockRelay, account: &str, now| {
        let device = QrNewDevice::start(account, LAPTOP, "Firefox", now).unwrap();
        relay
            .start(caller(account, LAPTOP), device.message(), source(), now)
            .map(|record| record.request_id)
    };
    let first = try_start(&mut relay, ACCOUNT, NOW).unwrap();
    for _ in 1..RELAY_OPEN_PER_ACCOUNT {
        try_start(&mut relay, ACCOUNT, NOW).unwrap();
    }
    assert_eq!(
        try_start(&mut relay, ACCOUNT, NOW),
        Err(RelayError::TooMany)
    );
    relay.refuse(laptop(), &first, NOW).unwrap();
    try_start(&mut relay, ACCOUNT, NOW).unwrap();

    let mut number = 0;
    while relay.open_requests() < RELAY_OPEN_TOTAL {
        try_start(&mut relay, &format!("account-{number}"), NOW).unwrap();
        number += 1;
    }
    assert_eq!(
        try_start(&mut relay, "one-more", NOW),
        Err(RelayError::TooMany)
    );
    try_start(&mut relay, "one-more", NOW + QR_LIFETIME_SECS + 1).unwrap();
    assert_eq!(relay.open_requests(), 1);
}

/// Starting and cancelling in a loop is bounded per account, so the table cannot
/// grow without end, and other accounts are not affected.
#[test]
fn starts_are_bounded_per_account_while_their_ids_are_remembered() {
    let mut relay = UnlockRelay::default();
    let cycle = |relay: &mut UnlockRelay, account: &str, now| {
        let device = QrNewDevice::start(account, LAPTOP, "Firefox", now).unwrap();
        let record = relay.start(caller(account, LAPTOP), device.message(), source(), now)?;
        relay
            .refuse(caller(account, LAPTOP), &record.request_id, now)
            .map(drop)
    };
    for _ in 0..RELAY_STARTS_PER_ACCOUNT {
        cycle(&mut relay, ACCOUNT, NOW).unwrap();
    }
    assert_eq!(cycle(&mut relay, ACCOUNT, NOW), Err(RelayError::TooMany));
    cycle(&mut relay, OTHER, NOW).unwrap();
    cycle(&mut relay, ACCOUNT, NOW + 600).unwrap();
}
