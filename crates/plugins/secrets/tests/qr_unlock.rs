//! Unlocking a signed-in device with a QR code: the whole exchange through the
//! relayed messages, and every way it must fail closed (#609, D152, D153).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use infraternal_plugin_secrets::unlock::{
    AccountDek, AccountWrapKind, UnlockError, VaultLockState, VaultUnlockSession,
    qr::{
        QR_CLOCK_SKEW_SECS, QR_LIFETIME_SECS, QR_USED_RETENTION_SECS, QrAnswer, QrApproval,
        QrApprover, QrNewDevice, QrPurpose, QrRequest, QrScan, QrStart,
    },
    wrap_account_dek,
};

/// The account both devices are signed in to.
const ACCOUNT: &str = "0195c0a0-1111-7000-8000-000000000001";
/// The device that shows the QR code.
const LAPTOP: &str = "device-laptop";
/// The unlocked device that scans it.
const PHONE: &str = "device-phone";
/// The origin both devices use the app from.
const ORIGIN: &str = "https://infraternal.example:8443";
/// Fixed current time in Unix seconds.
const NOW: i64 = 1_800_000_000;
/// The account key the phone holds.
const DEK: [u8; 32] = [0x5a; 32];

/// What the server does with a start message: it adds who sent it and when.
fn record_of(start: &QrStart) -> QrRequest {
    QrRequest {
        purpose: start.purpose,
        request_id: start.request_id.clone(),
        account_id: ACCOUNT.to_owned(),
        device_id: LAPTOP.to_owned(),
        device_name: start.device_name.clone(),
        public_key: start.public_key.clone(),
        source_address: "192.0.2.7".to_owned(),
        created_at: NOW,
        expires_at: NOW + QR_LIFETIME_SECS,
    }
}

/// What the server does with an approval: it adds who sent it.
fn answer_of(approval: &QrApproval, record: &QrRequest) -> QrAnswer {
    QrAnswer {
        request_id: approval.request_id.clone(),
        approver_device_id: PHONE.to_owned(),
        public_key: approval.public_key.clone(),
        nonce: approval.nonce.clone(),
        ciphertext: approval.ciphertext.clone(),
        expires_at: record.expires_at,
    }
}

/// A started exchange: the new device, the server's record and the QR text.
fn started() -> (QrNewDevice, QrRequest, String) {
    let mut laptop = QrNewDevice::start(ACCOUNT, LAPTOP, "Firefox on Linux", NOW).unwrap();
    let record = record_of(laptop.message());
    let text = laptop.qr_text(ORIGIN).unwrap().to_string();
    laptop.accept_record(&record).unwrap();
    (laptop, record, text)
}

/// The phone's side.
fn phone() -> QrApprover {
    QrApprover::new(ACCOUNT, PHONE).unwrap()
}

/// Scans `text`, checks `record` and approves it with `dek`.
fn approve(text: &str, record: &QrRequest, dek: [u8; 32]) -> QrApproval {
    let mut approver = phone();
    let scan = QrScan::parse(text, ORIGIN).unwrap();
    let review = approver.review(scan, record, NOW + 1).unwrap();
    approver
        .approve(review, &AccountDek::from_bytes(dek), NOW + 2)
        .unwrap()
}

/// A session of `device` that already holds the account key, unlocked by passkey.
fn unlocked(device: &str) -> VaultUnlockSession {
    let prf = [0x11; 32];
    let dek = AccountDek::from_bytes(DEK);
    let wrap = wrap_account_dek(&prf, &dek, ACCOUNT, AccountWrapKind::Passkey).unwrap();
    let mut session = VaultUnlockSession::new(ACCOUNT, device).unwrap();
    session.unlock_with_passkey_prf(Some(&prf), &wrap).unwrap();
    session
}

/// Replaces one character of a base64url value with another valid one.
fn changed(value: &str) -> String {
    let mut bytes = B64.decode(value).unwrap();
    let last = bytes.len() / 2;
    bytes[last] ^= 1;
    B64.encode(bytes)
}

/// The whole exchange: the new device ends with the phone's account key.
#[test]
fn a_phone_unlocks_a_new_device_through_the_relayed_messages() {
    let (laptop, record, text) = started();
    let mut approver = phone();
    let scan = QrScan::parse(&text, ORIGIN).unwrap();
    assert_eq!(scan.request_id(), record.request_id);
    let review = approver.review(scan, &record, NOW + 5).unwrap();
    assert_eq!(review.device_name(), "Firefox on Linux");
    assert_eq!(review.source_address(), "192.0.2.7");
    assert_eq!(review.expires_at(), NOW + QR_LIFETIME_SECS);
    let approval = approver
        .approve(review, &AccountDek::from_bytes(DEK), NOW + 9)
        .unwrap();
    let key = laptop
        .open(&answer_of(&approval, &record), NOW + 10)
        .unwrap();
    assert_eq!(key.as_bytes(), &DEK);
}

/// Nothing the server relays contains the QR secret, the account key or the key
/// hash from the code.
#[test]
fn no_message_the_server_sees_carries_the_qr_secret_or_the_account_key() {
    let (laptop, record, text) = started();
    let approval = approve(&text, &record, DEK);
    let answer = answer_of(&approval, &record);
    let relayed = [
        serde_json::to_string(laptop.message()).unwrap(),
        serde_json::to_string(&record).unwrap(),
        serde_json::to_string(&approval).unwrap(),
        serde_json::to_string(&answer).unwrap(),
    ]
    .concat();
    let secret = text.rsplit_once("&s=").unwrap().1;
    assert_eq!(B64.decode(secret).unwrap().len(), 32);
    assert!(!relayed.contains(secret));
    assert!(!relayed.contains(&B64.encode(DEK)));
    assert!(!relayed.contains(&"5a".repeat(32)));
    // The key hash in the QR code is not sent either.
    let hash = text.split("&h=").nth(1).unwrap().split('&').next().unwrap();
    assert!(!relayed.contains(hash));
}

/// A server that replaces the new device's key is caught by the hash in the code.
#[test]
fn a_swapped_new_device_key_is_refused_by_the_phone() {
    let (_, record, text) = started();
    let other = QrNewDevice::start(ACCOUNT, LAPTOP, "Firefox on Linux", NOW).unwrap();
    let swapped = QrRequest {
        public_key: other.message().public_key.clone(),
        ..record
    };
    let scan = QrScan::parse(&text, ORIGIN).unwrap();
    assert!(matches!(
        phone().review(scan, &swapped, NOW + 1),
        Err(UnlockError::RequestMismatch)
    ));
}

/// A server that knows every relayed value still cannot forge an answer.
#[test]
fn an_answer_made_without_the_qr_secret_does_not_open() {
    let (laptop, record, text) = started();
    // A server knows everything it relays, and guesses the secret.
    let (head, _) = text.rsplit_once("&s=").unwrap();
    let forged_text = format!("{head}&s={}", B64.encode([7u8; 32]));
    let forged = approve(&forged_text, &record, [0x66; 32]);
    assert!(matches!(
        laptop.open(&answer_of(&forged, &record), NOW + 3),
        Err(UnlockError::AuthenticationFailed)
    ));
}

/// Changing any field of an answer keeps the new device locked.
#[test]
fn a_changed_answer_does_not_open() {
    type Change = fn(&mut QrAnswer);
    let changes: [(&str, Change); 7] = [
        ("ciphertext", |a| a.ciphertext = changed(&a.ciphertext)),
        ("nonce", |a| a.nonce = changed(&a.nonce)),
        ("approver key", |a| {
            a.public_key = QrNewDevice::start(ACCOUNT, PHONE, "x", NOW)
                .unwrap()
                .message()
                .public_key
                .clone();
        }),
        ("approver device", |a| {
            a.approver_device_id = "device-tablet".to_owned();
        }),
        ("own device as approver", |a| {
            a.approver_device_id = LAPTOP.to_owned();
        }),
        ("later expiry", |a| a.expires_at += 1),
        ("other request", |a| a.request_id = changed(&a.request_id)),
    ];
    for (label, change) in changes {
        let (laptop, record, text) = started();
        let mut answer = answer_of(&approve(&text, &record, DEK), &record);
        change(&mut answer);
        assert!(laptop.open(&answer, NOW + 3).is_err(), "{label} opened");
    }
}

/// The account is part of the key: an approval made under another account does
/// not open, even for the same code.
#[test]
fn an_answer_for_another_account_does_not_open() {
    let mut laptop = QrNewDevice::start(ACCOUNT, LAPTOP, "Firefox", NOW).unwrap();
    let record = record_of(laptop.message());
    let text = laptop.qr_text(ORIGIN).unwrap().to_string();
    laptop.accept_record(&record).unwrap();
    // A phone of another account is shown a record rewritten to its own.
    let other = "0195c0a0-9999-7000-8000-000000000009";
    let rewritten = QrRequest {
        account_id: other.to_owned(),
        ..record.clone()
    };
    let mut approver = QrApprover::new(other, PHONE).unwrap();
    let scan = QrScan::parse(&text, ORIGIN).unwrap();
    let review = approver.review(scan, &rewritten, NOW + 1).unwrap();
    let approval = approver
        .approve(review, &AccountDek::from_bytes(DEK), NOW + 2)
        .unwrap();
    assert!(matches!(
        laptop.open(&answer_of(&approval, &record), NOW + 3),
        Err(UnlockError::AuthenticationFailed)
    ));
}

/// The new device refuses a record that differs from what it sent, names another
/// account or device, or is malformed.
#[test]
fn the_new_device_accepts_only_the_record_of_its_own_request() {
    type Change = fn(&mut QrRequest);
    let changes: [(&str, Change); 7] = [
        ("request", |r| r.request_id = changed(&r.request_id)),
        ("account", |r| r.account_id = "another-account".to_owned()),
        ("device", |r| r.device_id = "another-device".to_owned()),
        ("name", |r| r.device_name = "Safari".to_owned()),
        ("key", |r| r.public_key = changed(&r.public_key)),
        ("lifetime", |r| r.expires_at = r.created_at + 61),
        ("address", |r| r.source_address = "somewhere".to_owned()),
    ];
    for (label, change) in changes {
        let mut laptop = QrNewDevice::start(ACCOUNT, LAPTOP, "Firefox", NOW).unwrap();
        let mut record = record_of(laptop.message());
        change(&mut record);
        assert!(laptop.accept_record(&record).is_err(), "{label} accepted");
    }
}

/// A second record is refused, and no answer opens before the first one.
#[test]
fn the_new_device_takes_one_record_and_opens_nothing_without_it() {
    let (mut laptop, record, _) = started();
    assert!(laptop.accept_record(&record).is_err());

    let laptop = QrNewDevice::start(ACCOUNT, LAPTOP, "Firefox", NOW).unwrap();
    let record = record_of(laptop.message());
    let text = laptop.qr_text(ORIGIN).unwrap().to_string();
    let answer = answer_of(&approve(&text, &record, DEK), &record);
    assert!(matches!(
        laptop.open(&answer, NOW + 3),
        Err(UnlockError::RequestMismatch)
    ));
}

/// The phone refuses records it must not show for confirmation.
#[test]
fn the_phone_refuses_another_account_its_own_request_and_another_request() {
    let (_, record, text) = started();
    let scan = || QrScan::parse(&text, ORIGIN).unwrap();
    let review = |record: &QrRequest| phone().review(scan(), record, NOW + 1).map(drop);
    assert!(review(&record).is_ok());
    for refused in [
        QrRequest {
            account_id: "another-account".to_owned(),
            ..record.clone()
        },
        QrRequest {
            device_id: PHONE.to_owned(),
            ..record.clone()
        },
        QrRequest {
            request_id: changed(&record.request_id),
            ..record.clone()
        },
        QrRequest {
            device_name: "line\nbreak".to_owned(),
            ..record.clone()
        },
        QrRequest {
            source_address: "<b>".to_owned(),
            ..record.clone()
        },
    ] {
        assert!(review(&refused).is_err(), "{refused:?}");
    }
}

/// The phone refuses an ended request and one that lasts too long, at review and
/// again at approval.
#[test]
fn expiry_is_enforced_on_the_phone_with_ten_seconds_of_clock_skew() {
    let (_, record, text) = started();
    let scan = || QrScan::parse(&text, ORIGIN).unwrap();
    let latest = record.expires_at + QR_CLOCK_SKEW_SECS;
    assert!(phone().review(scan(), &record, latest).is_ok());
    assert!(matches!(
        phone().review(scan(), &record, latest + 1),
        Err(UnlockError::Expired)
    ));
    // A phone whose clock is far behind sees a request that lasts too long.
    let earliest = record.expires_at - QR_LIFETIME_SECS - QR_CLOCK_SKEW_SECS;
    assert!(phone().review(scan(), &record, earliest).is_ok());
    assert!(matches!(
        phone().review(scan(), &record, earliest - 1),
        Err(UnlockError::Expired)
    ));
    // A record that claims a longer life than a minute is refused at any time.
    let long = QrRequest {
        expires_at: record.created_at + QR_LIFETIME_SECS + 1,
        ..record.clone()
    };
    assert!(phone().review(scan(), &long, NOW + 1).is_err());
    // The time is checked again at approval.
    let mut approver = phone();
    let reviewed = approver.review(scan(), &record, NOW + 1).unwrap();
    assert!(matches!(
        approver.approve(reviewed, &AccountDek::from_bytes(DEK), latest + 1),
        Err(UnlockError::Expired)
    ));
}

/// The new device stops 70 s after its own start, whatever the server's clock says.
#[test]
fn expiry_is_enforced_on_the_new_device_by_its_own_clock() {
    // The server's clock is an hour ahead; only the local deadline matters here.
    for (late_by, opens) in [(0, true), (1, false)] {
        let mut laptop = QrNewDevice::start(ACCOUNT, LAPTOP, "Firefox", NOW).unwrap();
        let record = QrRequest {
            created_at: NOW + 3600,
            expires_at: NOW + 3600 + QR_LIFETIME_SECS,
            ..record_of(laptop.message())
        };
        let text = laptop.qr_text(ORIGIN).unwrap().to_string();
        laptop.accept_record(&record).unwrap();
        assert_eq!(laptop.deadline(), NOW + QR_LIFETIME_SECS);
        let mut approver = phone();
        let scan = QrScan::parse(&text, ORIGIN).unwrap();
        let reviewed = approver.review(scan, &record, NOW + 3601).unwrap();
        let approval = approver
            .approve(reviewed, &AccountDek::from_bytes(DEK), NOW + 3602)
            .unwrap();
        let at = NOW + QR_LIFETIME_SECS + QR_CLOCK_SKEW_SECS + late_by;
        let result = laptop.open(&answer_of(&approval, &record), at);
        assert_eq!(result.is_ok(), opens, "late by {late_by}");
    }
}

/// One approval per request, even from a review made before it.
#[test]
fn a_phone_approves_a_code_only_once() {
    let (_, record, text) = started();
    let scan = || QrScan::parse(&text, ORIGIN).unwrap();
    let mut approver = phone();
    let first = approver.review(scan(), &record, NOW + 1).unwrap();
    let second = approver.review(scan(), &record, NOW + 1).unwrap();
    approver
        .approve(first, &AccountDek::from_bytes(DEK), NOW + 2)
        .unwrap();
    // A review made earlier cannot be used afterwards, nor a new one made.
    assert!(matches!(
        approver.approve(second, &AccountDek::from_bytes(DEK), NOW + 3),
        Err(UnlockError::AlreadyUsed)
    ));
    assert!(matches!(
        approver.review(scan(), &record, NOW + 3),
        Err(UnlockError::AlreadyUsed)
    ));
    assert!(matches!(
        approver.review(scan(), &record, NOW + 2 + QR_USED_RETENTION_SECS),
        Err(UnlockError::AlreadyUsed | UnlockError::Expired)
    ));
}

/// Only the exact text of this app's origin parses, and only an HTTPS origin
/// makes a code.
#[test]
fn the_qr_text_has_one_exact_form() {
    let (laptop, record, text) = started();
    let prefix = format!("{ORIGIN}/unlock#v=1&r={}&h=", record.request_id);
    assert!(text.starts_with(&prefix), "{prefix}");
    assert_eq!(
        text.len(),
        ORIGIN.len() + "/unlock#v=1&r=&h=&s=".len() + 3 * 43
    );
    assert!(QrScan::parse(&text, ORIGIN).is_ok());
    // The same code scanned by an app of another server.
    for other in [
        "https://infraternal.example",
        "https://infraternal.example:844",
        "https://other.example:8443",
    ] {
        assert!(
            matches!(QrScan::parse(&text, other), Err(UnlockError::WrongServer)),
            "{other}"
        );
    }
    for bad in [
        "http://infraternal.example",
        "https://",
        "https://infraternal.example/",
        "https://infraternal.example/app",
        "https://Infraternal.example",
        "https://user@infraternal.example",
        "https://infraternal.example#x",
    ] {
        assert!(laptop.qr_text(bad).is_err(), "{bad}");
    }
    let (head, secret) = text.rsplit_once("&s=").unwrap();
    for bad in [
        String::new(),
        "infraternal://unlock/v1?r=x".to_owned(),
        head.to_owned(),
        format!("{text}&x=1"),
        format!("{text} "),
        format!(" {text}"),
        format!("{text}="),
        text.replace("v=1", "v=2"),
        text.replace("/unlock#", "/unlock?"),
        text.replace("/unlock#", "/unlock/#"),
        format!("{head}&s={}", &secret[..42]),
        format!("{head}&s={secret}&s={secret}"),
        format!("{head}&h={secret}"),
        text.replace("&h=", "&s=").replacen("&s=", "&h=", 0),
        format!("{ORIGIN}/unlock#{}", "r".repeat(5000)),
    ] {
        assert!(QrScan::parse(&bad, ORIGIN).is_err(), "{bad:.120}");
    }
}

/// No single damaged byte yields a usable code with the same secret and key hash.
#[test]
fn damaged_qr_text_never_parses_to_the_same_request_and_secret() {
    let (_, record, text) = started();
    let bytes = text.as_bytes();
    let mut accepted = 0;
    for index in 0..bytes.len() {
        for replacement in [b'A', b'-', b'&', b'=', b'#', b'.', 0xff] {
            if bytes[index] == replacement {
                continue;
            }
            let mut damaged = bytes.to_vec();
            damaged[index] = replacement;
            let Ok(damaged) = String::from_utf8(damaged) else {
                continue;
            };
            let Ok(scan) = QrScan::parse(&damaged, ORIGIN) else {
                continue;
            };
            // Still well formed: then the request, the hash or the secret differs,
            // and an approval of it cannot open on the new device.
            accepted += 1;
            if scan.request_id() == record.request_id {
                assert!(
                    phone().review(scan, &record, NOW + 1).is_err()
                        || damaged.rsplit_once("&s=").map(|parts| parts.1)
                            != text.rsplit_once("&s=").map(|parts| parts.1),
                    "{damaged}"
                );
            }
        }
    }
    assert!(
        accepted > 0,
        "the loop never produced a well-formed variant"
    );
}

/// Messages with another purpose or an extra field do not parse.
#[test]
fn an_unknown_purpose_or_field_is_refused() {
    let (_, record, _) = started();
    assert_eq!(record.purpose, QrPurpose::VaultUnlock);
    let json = serde_json::to_string(&record).unwrap();
    assert!(json.contains("\"purpose\":\"vault-unlock\""));
    let other = json.replace("vault-unlock", "terminal-read");
    assert!(serde_json::from_str::<QrRequest>(&other).is_err());
    let extra = json.replacen('{', "{\"extra\":1,", 1);
    assert!(serde_json::from_str::<QrRequest>(&extra).is_err());
}

/// Debug output of every state shows no secret.
#[test]
fn debug_output_names_no_secret() {
    let (laptop, record, text) = started();
    let secret = text.rsplit_once("&s=").unwrap().1.to_owned();
    let scan = QrScan::parse(&text, ORIGIN).unwrap();
    let first = format!("{laptop:?}{scan:?}");
    let approver = phone();
    let review = approver.review(scan, &record, NOW + 1).unwrap();
    let debug = format!("{first}{review:?}{approver:?}");
    let secret_bytes = format!("{:?}", B64.decode(&secret).unwrap());
    assert!(!debug.contains(&secret));
    assert!(!debug.contains(secret_bytes.trim_matches(['[', ']'])));
}

/// Two sessions run the exchange; the new one unlocks once and a lock forgets the
/// key.
#[test]
fn a_locked_session_unlocks_by_qr_and_keeps_the_key_in_memory_only() {
    let mut laptop = VaultUnlockSession::new(ACCOUNT, LAPTOP).unwrap();
    let mut phone = unlocked(PHONE);

    let start = laptop.start_qr_unlock("Firefox on Linux", NOW).unwrap();
    assert_eq!(laptop.lock_state(), VaultLockState::WaitingForApproval);
    let record = record_of(&start);
    let text = laptop.qr_unlock_text(ORIGIN).unwrap().to_string();
    laptop.accept_qr_record(&record).unwrap();

    let scan = QrScan::parse(&text, ORIGIN).unwrap();
    let review = phone.review_qr_unlock(scan, &record, NOW + 1).unwrap();
    let approval = phone.approve_qr_unlock(review, NOW + 2).unwrap();
    laptop
        .finish_qr_unlock(&answer_of(&approval, &record), NOW + 3)
        .unwrap();
    assert_eq!(laptop.lock_state(), VaultLockState::Unlocked);
    // A second answer finds no request, and locking forgets the key.
    assert!(
        laptop
            .finish_qr_unlock(&answer_of(&approval, &record), NOW + 3)
            .is_err()
    );
    assert_eq!(laptop.lock_state(), VaultLockState::Unlocked);
    laptop.lock();
    assert_eq!(laptop.lock_state(), VaultLockState::LockedAwaitingPasskey);
}

/// A cancelled request, a bad answer or a wrong record ends the request locked.
#[test]
fn a_refused_cancelled_or_bad_answer_leaves_the_session_locked() {
    for case in ["cancel", "bad answer", "bad record"] {
        let mut laptop = VaultUnlockSession::new(ACCOUNT, LAPTOP).unwrap();
        let start = laptop.start_qr_unlock("Firefox", NOW).unwrap();
        let record = record_of(&start);
        let text = laptop.qr_unlock_text(ORIGIN).unwrap().to_string();
        match case {
            "cancel" => {
                laptop.accept_qr_record(&record).unwrap();
                laptop.cancel_or_deny_approval();
            }
            "bad answer" => {
                laptop.accept_qr_record(&record).unwrap();
                let mut answer = answer_of(&approve(&text, &record, DEK), &record);
                answer.nonce = changed(&answer.nonce);
                assert!(laptop.finish_qr_unlock(&answer, NOW + 3).is_err());
            }
            _ => {
                let wrong = QrRequest {
                    device_id: PHONE.to_owned(),
                    ..record.clone()
                };
                assert!(laptop.accept_qr_record(&wrong).is_err());
            }
        }
        assert_eq!(laptop.lock_state(), VaultLockState::LockedNoPrf, "{case}");
        // The good answer arrives too late: the request is gone.
        let answer = answer_of(&approve(&text, &record, DEK), &record);
        assert!(laptop.finish_qr_unlock(&answer, NOW + 4).is_err(), "{case}");
        assert!(laptop.qr_unlock_text(ORIGIN).is_err(), "{case}");
    }
}

/// A locked session cannot approve, and an unlocked one has nothing to ask for.
#[test]
fn only_an_unlocked_session_approves_and_an_unlocked_one_starts_nothing() {
    let (_, record, text) = started();
    let locked = VaultUnlockSession::new(ACCOUNT, PHONE).unwrap();
    let scan = QrScan::parse(&text, ORIGIN).unwrap();
    assert!(matches!(
        locked.review_qr_unlock(scan, &record, NOW + 1),
        Err(UnlockError::Locked)
    ));

    let mut phone = unlocked(PHONE);
    let scan = QrScan::parse(&text, ORIGIN).unwrap();
    let review = phone.review_qr_unlock(scan, &record, NOW + 1).unwrap();
    assert!(phone.start_qr_unlock("Phone", NOW).is_err());
    assert_eq!(phone.lock_state(), VaultLockState::Unlocked);
    phone.lock();
    assert!(matches!(
        phone.approve_qr_unlock(review, NOW + 2),
        Err(UnlockError::Locked)
    ));
}

/// A review made by one approver is refused by an approver of another account and
/// by the new device's own approver, although both hold a key; the refusal does
/// not use up the code.
#[test]
fn approve_checks_the_account_and_the_device_again() {
    let (_, record, text) = started();
    let reviewed = || {
        let scan = QrScan::parse(&text, ORIGIN).unwrap();
        phone().review(scan, &record, NOW + 1).unwrap()
    };
    let key = AccountDek::from_bytes(DEK);
    for (label, mut approver) in [
        (
            "another account",
            QrApprover::new("another-account", PHONE).unwrap(),
        ),
        ("the new device", QrApprover::new(ACCOUNT, LAPTOP).unwrap()),
    ] {
        assert!(
            matches!(
                approver.approve(reviewed(), &key, NOW + 2),
                Err(UnlockError::RequestMismatch)
            ),
            "{label}"
        );
    }
    assert!(phone().approve(reviewed(), &key, NOW + 2).is_ok());
}

/// The numbers of the contract, written out: a request lives 60 seconds, clocks
/// may differ by 10, and neither side accepts more.
#[test]
fn the_contract_numbers_are_sixty_and_ten_seconds() {
    for (at, opens) in [(NOW + 70, true), (NOW + 71, false)] {
        let (laptop, record, text) = started();
        assert_eq!(laptop.deadline(), NOW + 60);
        let answer = answer_of(&approve(&text, &record, DEK), &record);
        assert_eq!(laptop.open(&answer, at).is_ok(), opens, "open at {at}");
    }
    let (_, record, text) = started();
    assert_eq!(record.expires_at, NOW + 60);
    for (at, reviews) in [
        (NOW + 70, true),
        (NOW + 71, false),
        (NOW - 10, true),
        (NOW - 11, false),
    ] {
        let scan = QrScan::parse(&text, ORIGIN).unwrap();
        let reviewed = phone().review(scan, &record, at);
        assert_eq!(reviewed.is_ok(), reviews, "review at {at}");
    }
    let lasting = |seconds| QrRequest {
        expires_at: record.created_at + seconds,
        ..record.clone()
    };
    assert!(lasting(60).validate().is_ok());
    assert!(lasting(61).validate().is_err());
}

/// A phone remembers an approved code for two minutes, longer than any request
/// can be accepted.
#[test]
fn a_phone_remembers_a_used_code_for_two_minutes() {
    let (_, record, text) = started();
    let scan = || QrScan::parse(&text, ORIGIN).unwrap();
    let mut approver = phone();
    let review = approver.review(scan(), &record, NOW).unwrap();
    approver
        .approve(review, &AccountDek::from_bytes(DEK), NOW)
        .unwrap();
    assert!(matches!(
        approver.review(scan(), &record, NOW + 120),
        Err(UnlockError::AlreadyUsed)
    ));
    // Forgotten afterwards, when the request has long ended.
    assert!(matches!(
        approver.review(scan(), &record, NOW + 121),
        Err(UnlockError::Expired)
    ));
}

/// Approving a second code does not make the phone forget the first.
#[test]
fn approving_another_code_keeps_the_earlier_one_used() {
    let (_, first, first_text) = started();
    let (_, second, second_text) = started();
    let mut approver = phone();
    for (record, text) in [(&first, &first_text), (&second, &second_text)] {
        let scan = QrScan::parse(text, ORIGIN).unwrap();
        let review = approver.review(scan, record, NOW).unwrap();
        approver
            .approve(review, &AccountDek::from_bytes(DEK), NOW + 1)
            .unwrap();
    }
    let scan = QrScan::parse(&first_text, ORIGIN).unwrap();
    assert!(matches!(
        approver.review(scan, &first, NOW + 2),
        Err(UnlockError::AlreadyUsed)
    ));
}

/// One damaging edit of a relayed message.
type MessageChange<T> = fn(&mut T);

/// Every field of every message is checked: the server relies on these checks
/// before it keeps anything.
#[test]
fn every_field_of_a_message_is_checked() {
    let (_, record, text) = started();
    let approval = approve(&text, &record, DEK);
    let start = QrStart {
        purpose: record.purpose,
        request_id: record.request_id.clone(),
        device_name: record.device_name.clone(),
        public_key: record.public_key.clone(),
    };
    assert!(start.validate().is_ok() && approval.validate().is_ok());
    // A compressed or otherwise prefixed point is refused by its form.
    let mut compressed = B64.decode(&record.public_key).unwrap();
    compressed[0] = 3;
    let compressed = B64.encode(compressed);

    let starts: [MessageChange<QrStart>; 4] = [
        |m| m.request_id = "short".to_owned(),
        |m| m.device_name = String::new(),
        |m| m.device_name = "n".repeat(129),
        |m| m.public_key = "short".to_owned(),
    ];
    for change in starts {
        let mut bad = start.clone();
        change(&mut bad);
        assert!(bad.validate().is_err(), "{bad:?}");
    }
    let approvals: [MessageChange<QrApproval>; 4] = [
        |m| m.request_id = "short".to_owned(),
        |m| m.public_key = "short".to_owned(),
        |m| m.nonce = "short".to_owned(),
        |m| m.ciphertext = "short".to_owned(),
    ];
    for change in approvals {
        let mut bad = approval.clone();
        change(&mut bad);
        assert!(bad.validate().is_err(), "{bad:?}");
    }
    let bad_start = QrStart {
        public_key: compressed.clone(),
        ..start
    };
    assert_eq!(bad_start.validate(), Err(UnlockError::InvalidPublicKey));
    let bad_approval = QrApproval {
        public_key: compressed.clone(),
        ..approval
    };
    assert_eq!(bad_approval.validate(), Err(UnlockError::InvalidPublicKey));
    let records: [MessageChange<QrRequest>; 4] = [
        |m| m.request_id = "short".to_owned(),
        |m| m.account_id = "a|b".to_owned(),
        |m| m.device_id = String::new(),
        |m| m.expires_at = m.created_at - 1,
    ];
    for change in records {
        let mut bad = record.clone();
        change(&mut bad);
        assert!(bad.validate().is_err(), "{bad:?}");
    }
    let bad_record = QrRequest {
        public_key: compressed,
        ..record
    };
    assert_eq!(bad_record.validate(), Err(UnlockError::InvalidPublicKey));
}

/// None of the four messages accepts a field it does not know.
#[test]
fn no_message_takes_an_unknown_field() {
    let (_, record, text) = started();
    let approval = approve(&text, &record, DEK);
    let answer = answer_of(&approval, &record);
    let start = QrStart {
        purpose: record.purpose,
        request_id: record.request_id.clone(),
        device_name: record.device_name.clone(),
        public_key: record.public_key.clone(),
    };
    let extra = |json: String| json.replacen('{', "{\"extra\":1,", 1);
    let start = extra(serde_json::to_string(&start).unwrap());
    assert!(serde_json::from_str::<QrStart>(&start).is_err());
    let record = extra(serde_json::to_string(&record).unwrap());
    assert!(serde_json::from_str::<QrRequest>(&record).is_err());
    let approval = extra(serde_json::to_string(&approval).unwrap());
    assert!(serde_json::from_str::<QrApproval>(&approval).is_err());
    let answer = extra(serde_json::to_string(&answer).unwrap());
    assert!(serde_json::from_str::<QrAnswer>(&answer).is_err());
}

/// A text longer than any code is refused for its length, before its parts are
/// looked at.
#[test]
fn an_oversized_code_is_refused_before_it_is_read() {
    let long = format!("https://other.example/unlock#{}", "r".repeat(5000));
    assert!(matches!(
        QrScan::parse(&long, ORIGIN),
        Err(UnlockError::InvalidQrCode)
    ));
}

/// An answer naming a malformed approving device is refused for that, not only
/// because it fails to decrypt.
#[test]
fn the_new_device_checks_the_approving_device_name() {
    let (laptop, record, text) = started();
    let mut answer = answer_of(&approve(&text, &record, DEK), &record);
    answer.approver_device_id = "device|phone".to_owned();
    assert!(matches!(
        laptop.open(&answer, NOW + 3),
        Err(UnlockError::InvalidIdentifier)
    ));
}

/// A time before the request started is a wrong or missing one, and opens
/// nothing: otherwise a caller passing no time would have no deadline at all.
#[test]
fn a_time_before_the_start_opens_nothing() {
    for (at, opens) in [(0, false), (NOW - 1, false), (NOW, true)] {
        let (laptop, record, text) = started();
        let answer = answer_of(&approve(&text, &record, DEK), &record);
        let result = laptop.open(&answer, at);
        assert_eq!(result.is_ok(), opens, "open at {at}");
        if !opens {
            assert!(matches!(result, Err(UnlockError::Expired)));
        }
    }
}

/// Cancelling ends only a waiting request: a session waiting for nothing keeps
/// its state, unlocked or locked.
#[test]
fn cancel_changes_nothing_when_no_request_waits() {
    let mut fresh = VaultUnlockSession::new(ACCOUNT, LAPTOP).unwrap();
    fresh.cancel_or_deny_approval();
    assert_eq!(fresh.lock_state(), VaultLockState::LockedAwaitingPasskey);
    let mut open = unlocked(PHONE);
    open.cancel_or_deny_approval();
    assert_eq!(open.lock_state(), VaultLockState::Unlocked);
}
