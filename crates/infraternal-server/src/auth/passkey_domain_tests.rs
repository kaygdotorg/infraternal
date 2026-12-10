//! Tests for the passkey domain rules (D416 UI1, #580; kayg 2026-12-09: "Browser decides",
//! "Immediate parent"): the parent candidate, the host fallback the browser may need, the
//! owner's `--passkey-domain`, and the pin that freezes the choice at the first passkey.
use super::*;
use crate::auth::Auth;
use sqlx::sqlite::SqlitePoolOptions;

/// A choice with the parent offered first and the host as the browser's fallback.
fn offered(parent: &str, host: &str) -> Choice {
    Choice {
        rp_id: parent.to_owned(),
        fallback: Some(host.to_owned()),
    }
}

/// A choice with one RP ID and nothing to fall back to.
fn only(rp_id: &str) -> Choice {
    Choice {
        rp_id: rp_id.to_owned(),
        fallback: None,
    }
}

/// `ssh.example.org` shares with everything under `example.org`.
#[test]
fn the_parent_of_a_three_label_host_is_its_domain() {
    assert_eq!(
        parent_candidate("ssh.example.org").as_deref(),
        Some("example.org")
    );
    assert_eq!(
        parent_candidate("a.example.test").as_deref(),
        Some("example.test")
    );
}

/// A deeper host only climbs one label, never to a wider domain (Q-RP2 "Immediate parent").
#[test]
fn only_the_immediate_parent_is_taken() {
    assert_eq!(
        parent_candidate("ssh.lab.example.org").as_deref(),
        Some("lab.example.org")
    );
}

/// A two-label host already is the widest RP ID a browser can accept; nothing to offer.
#[test]
fn a_two_label_host_keeps_itself() {
    assert_eq!(parent_candidate("example.org"), None);
    assert_eq!(
        decide("example.org", None, None, false).unwrap(),
        only("example.org")
    );
}

/// No suffix list ships (Q-RP1 "Browser decides"): a public-suffix parent is still offered
/// first, with the host as the fallback the browser takes when it refuses the parent.
#[test]
fn a_public_suffix_parent_is_offered_with_the_host_as_fallback() {
    for host in ["foo.github.io", "example.co.uk", "bucket.s3.amazonaws.com"] {
        let parent = host.split_once('.').unwrap().1;
        assert_eq!(
            decide(host, None, None, false).unwrap(),
            offered(parent, host),
            "{host}"
        );
    }
}

/// Internationalised names work in their punycode form, whichever form came in.
#[test]
fn idn_hosts_are_compared_as_punycode() {
    // `url` hands the server `ssh.xn--bcher-kva.example` for `ssh.bücher.example`.
    assert_eq!(
        parent_candidate("ssh.xn--bcher-kva.example").as_deref(),
        Some("xn--bcher-kva.example")
    );
    assert_eq!(
        parent_candidate("ssh.bücher.example").as_deref(),
        Some("xn--bcher-kva.example")
    );
    // `ssh.пример.рф`.
    assert_eq!(
        parent_candidate("ssh.xn--e1afmkfd.xn--p1ai").as_deref(),
        Some("xn--e1afmkfd.xn--p1ai")
    );
}

/// Local and IP hosts keep themselves with no fallback (no server passkey for a local UI, UI1).
#[test]
fn ip_addresses_and_localhost_never_get_a_parent() {
    for host in [
        "127.0.0.1",
        "10.1.2.3",
        "[::1]",
        "[fd00::1]",
        "localhost",
        "ui.localhost",
        "a.b.localhost",
    ] {
        assert_eq!(parent_candidate(host), None, "{host}");
        assert_eq!(
            decide(host, None, None, false).unwrap(),
            only(host),
            "{host}"
        );
    }
}

/// Odd DNS spellings are not guessed at.
#[test]
fn a_trailing_dot_or_empty_label_is_left_alone() {
    assert_eq!(parent_candidate("ssh.example.org."), None);
    assert_eq!(parent_candidate("ssh..example.org"), None);
}

/// Case never changes the answer.
#[test]
fn upper_case_is_folded() {
    assert_eq!(
        parent_candidate("SSH.Example.ORG").as_deref(),
        Some("example.org")
    );
}

/// `--passkey-domain` accepts the host or any parent, in any spelling, and offers no
/// fallback: the owner's explicit choice is never silently replaced.
#[test]
fn the_owner_may_name_the_host_or_a_domain_above_it() {
    let host = "ssh.lab.example.org";
    for (named, expected) in [
        ("example.org", "example.org"),
        ("lab.example.org", "lab.example.org"),
        ("ssh.lab.example.org", "ssh.lab.example.org"),
        ("Example.ORG", "example.org"),
    ] {
        assert_eq!(
            decide(host, Some(named), None, false).unwrap(),
            only(expected)
        );
    }
    assert_eq!(
        decide(
            "ssh.xn--bcher-kva.example",
            Some("bücher.example"),
            None,
            false
        )
        .unwrap(),
        only("xn--bcher-kva.example")
    );
}

/// `--passkey-domain` refuses domains a browser would refuse or that do not cover the host.
#[test]
fn the_owner_cannot_name_an_unrelated_or_unsafe_domain() {
    let host = "ssh.example.org";
    for (named, refusal) in [
        ("badexample.org", PasskeyDomainRefusal::NotAbove),
        ("other.org", PasskeyDomainRefusal::NotAbove),
        ("a.ssh.example.org", PasskeyDomainRefusal::NotAbove),
        ("org", PasskeyDomainRefusal::TopLevel),
        ("localhost", PasskeyDomainRefusal::Local),
        ("app.localhost", PasskeyDomainRefusal::Local),
        ("127.0.0.1", PasskeyDomainRefusal::Local),
        ("[::1]", PasskeyDomainRefusal::Local),
        ("", PasskeyDomainRefusal::NotADomain),
        ("example.org.", PasskeyDomainRefusal::NotADomain),
        ("exa mple.org", PasskeyDomainRefusal::NotADomain),
        ("https://example.org", PasskeyDomainRefusal::NotADomain),
    ] {
        assert_eq!(
            decide(host, Some(named), None, false),
            Err(refusal),
            "{named:?}"
        );
    }
}

/// Once passkeys exist, only the pinned domain is accepted, with no fallback.
#[test]
fn passkeys_freeze_the_pinned_domain() {
    let host = "ssh.example.org";
    assert_eq!(
        decide(host, None, Some("example.org"), true).unwrap(),
        only("example.org")
    );
    assert_eq!(decide(host, None, Some(host), true).unwrap(), only(host));
    assert_eq!(
        decide(host, Some("example.org"), Some("example.org"), true).unwrap(),
        only("example.org")
    );
    assert_eq!(
        decide(host, Some(host), Some("example.org"), true),
        Err(PasskeyDomainRefusal::Pinned {
            pinned: "example.org".to_owned()
        })
    );
    assert_eq!(
        decide("ssh.other.net", None, Some("example.org"), true),
        Err(PasskeyDomainRefusal::AddressOutside {
            pinned: "example.org".to_owned()
        })
    );
}

/// A flag that can never be valid is refused for what it is, not with a hint to set it to a
/// local pin: `Pinned` would otherwise suggest `--passkey-domain localhost`, which startup
/// refuses too.
#[test]
fn an_invalid_flag_on_a_pinned_deployment_says_what_is_wrong_with_it() {
    for (host, named, refusal) in [
        ("localhost", "localhost", PasskeyDomainRefusal::Local),
        ("127.0.0.1", "127.0.0.1", PasskeyDomainRefusal::Local),
        ("ssh.example.org", "org", PasskeyDomainRefusal::TopLevel),
        (
            "ssh.example.org",
            "exa mple.org",
            PasskeyDomainRefusal::NotADomain,
        ),
        (
            "ssh.example.org",
            "other.org",
            PasskeyDomainRefusal::NotAbove,
        ),
    ] {
        assert_eq!(
            decide(host, Some(named), Some(host), true),
            Err(refusal),
            "{named:?}"
        );
    }
}

/// A deployment with passkeys and no pin keeps its host (UI1: existing deployments keep theirs).
#[test]
fn a_deployment_from_before_the_pin_keeps_its_host() {
    let host = "ssh.example.org";
    assert_eq!(decide(host, None, None, true).unwrap(), only(host));
    assert_eq!(
        decide(host, Some("example.org"), None, true),
        Err(PasskeyDomainRefusal::Pinned {
            pinned: host.to_owned()
        })
    );
}

/// Before the first passkey a stale pin means nothing: the choice is made afresh.
#[test]
fn before_the_first_passkey_a_stale_pin_is_ignored() {
    let host = "ssh.example.org";
    assert_eq!(
        decide(host, None, Some(host), false).unwrap(),
        offered("example.org", host)
    );
    assert_eq!(
        decide(host, Some(host), Some("example.org"), false).unwrap(),
        only(host)
    );
}

/// A migrated database through the fixed-RP-ID constructor, which never pins.
async fn migrated_pool() -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    Auth::new(
        pool.clone(),
        "auth.example.test",
        "https://auth.example.test",
    )
    .await
    .unwrap();
    pool
}

/// Read the stored pin.
async fn pinned(pool: &SqlitePool) -> Option<String> {
    sqlx::query_scalar("SELECT passkey_rp_id FROM server_settings WHERE id=1")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Give the deployment one owner with one passkey.
async fn add_passkey(pool: &SqlitePool) {
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('owner','owner',1,'private-recovery-verifier','owner','owner')")
        .execute(pool).await.unwrap();
    sqlx::query(
        "INSERT INTO passkeys(id,user_id,credential) VALUES ('first','owner','private-credential')",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// Before the first passkey nothing is stored (and a stale pin is cleared); the pin is
/// written by the first registration (`pin_first`), not by startup.
#[tokio::test]
async fn settle_stores_nothing_before_the_first_passkey() {
    let pool = migrated_pool().await;
    sqlx::query("UPDATE server_settings SET passkey_rp_id='stale.example.org' WHERE id=1")
        .execute(&pool)
        .await
        .unwrap();
    let choice = settle(&pool, "ssh.example.org", None).await.unwrap();
    assert_eq!(choice, offered("example.org", "ssh.example.org"));
    assert_eq!(pinned(&pool).await, None);
}

/// An upgraded deployment pins the host its passkeys already use, and keeps it.
#[tokio::test]
async fn settle_pins_the_host_of_an_existing_deployment() {
    let pool = migrated_pool().await;
    add_passkey(&pool).await;
    let choice = settle(&pool, "ssh.example.org", None).await.unwrap();
    assert_eq!(choice, only("ssh.example.org"));
    assert_eq!(pinned(&pool).await.as_deref(), Some("ssh.example.org"));
    assert!(matches!(
        settle(&pool, "ssh.example.org", Some("example.org")).await,
        Err(Error::PasskeyDomain(PasskeyDomainRefusal::Pinned { ref pinned })) if pinned == "ssh.example.org"
    ));
}

/// The first registration pins its RP ID; later registrations of the same RP ID pass, and
/// one of the other RP ID (the loser of a race between the two offered) is refused.
#[tokio::test]
async fn the_first_registration_pins_and_the_pin_never_moves() {
    let pool = migrated_pool().await;
    let mut tx = pool.begin().await.unwrap();
    pin_first(&mut tx, "example.org").await.unwrap();
    pin_first(&mut tx, "example.org").await.unwrap();
    assert!(matches!(
        pin_first(&mut tx, "ssh.example.org").await,
        Err(Error::Webauthn)
    ));
    tx.commit().await.unwrap();
    assert_eq!(pinned(&pool).await.as_deref(), Some("example.org"));
}
