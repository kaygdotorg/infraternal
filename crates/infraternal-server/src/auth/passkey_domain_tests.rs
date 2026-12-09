//! Tests for the passkey domain rules (D416 UI1, #580): the parent candidate, the owner's
//! `--passkey-domain`, and the pin that freezes the choice once a passkey exists.
use super::*;
use crate::auth::Auth;
use sqlx::sqlite::SqlitePoolOptions;

/// A small stand-in for the public-suffix list, with the shapes that matter: one-label
/// suffixes, multi-label suffixes (`co.uk`, `s3.amazonaws.com`), a private suffix
/// (`github.io`) and IDN suffixes in punycode (`公司.cn`, `рф`).
fn fixture_suffixes(domain: &str) -> bool {
    matches!(
        domain,
        "com"
            | "org"
            | "uk"
            | "co.uk"
            | "io"
            | "github.io"
            | "cn"
            | "xn--55qx5d.cn"
            | "xn--p1ai"
            | "s3.amazonaws.com"
            | "test"
    )
}

/// Candidate under the fixture list.
fn parent(host: &str) -> Option<String> {
    parent_candidate(host, fixture_suffixes)
}

/// `ssh.example.org` shares passkeys with everything under `example.org`.
#[test]
fn the_parent_of_a_three_label_host_is_its_domain() {
    assert_eq!(parent("ssh.example.org").as_deref(), Some("example.org"));
    assert_eq!(parent("a.example.test").as_deref(), Some("example.test"));
}

/// A deeper host only climbs one label, never to a wider domain.
#[test]
fn only_the_immediate_parent_is_taken() {
    assert_eq!(
        parent("ssh.lab.example.org").as_deref(),
        Some("lab.example.org")
    );
}

/// A registrable domain already is the widest safe RP ID.
#[test]
fn a_two_label_host_keeps_itself() {
    assert_eq!(parent("example.org"), None);
    assert_eq!(
        choose("example.org", None, fixture_suffixes).unwrap(),
        "example.org"
    );
}

/// Browsers refuse a public suffix as RP ID, so it is never offered.
#[test]
fn a_public_suffix_is_never_a_parent() {
    assert_eq!(parent("foo.github.io"), None);
    assert_eq!(parent("example.co.uk"), None);
    assert_eq!(parent("bucket.s3.amazonaws.com"), None);
    assert_eq!(
        choose("foo.github.io", None, fixture_suffixes).unwrap(),
        "foo.github.io"
    );
}

/// Under a multi-label suffix the parent is still taken when it is registrable.
#[test]
fn multi_label_suffixes_leave_the_registrable_domain() {
    assert_eq!(
        parent("ssh.example.co.uk").as_deref(),
        Some("example.co.uk")
    );
    assert_eq!(
        parent("x.bucket.s3.amazonaws.com").as_deref(),
        Some("bucket.s3.amazonaws.com")
    );
}

/// Internationalised names work in their punycode form, whichever form came in.
#[test]
fn idn_hosts_are_compared_as_punycode() {
    // `url` hands the server `ssh.xn--bcher-kva.example` for `ssh.bücher.example`.
    assert_eq!(
        parent("ssh.xn--bcher-kva.example").as_deref(),
        Some("xn--bcher-kva.example")
    );
    // Unicode input (the owner's flag) is normalised the same way.
    assert_eq!(
        parent("ssh.bücher.example").as_deref(),
        Some("xn--bcher-kva.example")
    );
    // `例子.公司.cn`: the parent `公司.cn` is a public suffix.
    assert_eq!(parent("xn--fsqu00a.xn--55qx5d.cn"), None);
    assert_eq!(
        parent("ssh.xn--fsqu00a.xn--55qx5d.cn").as_deref(),
        Some("xn--fsqu00a.xn--55qx5d.cn")
    );
    // `ssh.пример.рф`.
    assert_eq!(
        parent("ssh.xn--e1afmkfd.xn--p1ai").as_deref(),
        Some("xn--e1afmkfd.xn--p1ai")
    );
}

/// Local and IP hosts keep themselves (no server passkey for a local UI, UI1).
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
        assert_eq!(parent(host), None, "{host}");
        assert_eq!(
            choose(host, None, fixture_suffixes).unwrap(),
            host,
            "{host}"
        );
    }
}

/// Odd DNS spellings are not guessed at.
#[test]
fn a_trailing_dot_or_empty_label_is_left_alone() {
    assert_eq!(parent("ssh.example.org."), None);
    assert_eq!(parent("ssh..example.org"), None);
}

/// Case never changes the answer.
#[test]
fn upper_case_is_folded() {
    assert_eq!(parent("SSH.Example.ORG").as_deref(), Some("example.org"));
}

/// The production default until the suffix-list question is answered.
#[test]
fn without_a_suffix_list_the_host_is_kept() {
    // Production until #580 Q-RP1 is answered: behaviour from before UI1.
    assert_eq!(parent_candidate("ssh.example.org", no_suffix_list), None);
    assert_eq!(
        choose("ssh.example.org", None, no_suffix_list).unwrap(),
        "ssh.example.org"
    );
}

/// `--passkey-domain` accepts the host or any parent, in any spelling.
#[test]
fn the_owner_may_name_the_host_or_a_domain_above_it() {
    let host = "ssh.lab.example.org";
    for (named, expected) in [
        ("example.org", "example.org"),
        ("lab.example.org", "lab.example.org"),
        ("ssh.lab.example.org", "ssh.lab.example.org"),
        ("Example.ORG", "example.org"),
    ] {
        assert_eq!(choose(host, Some(named), no_suffix_list).unwrap(), expected);
    }
    assert_eq!(
        choose(
            "ssh.xn--bcher-kva.example",
            Some("bücher.example"),
            no_suffix_list
        )
        .unwrap(),
        "xn--bcher-kva.example"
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
            choose(host, Some(named), fixture_suffixes),
            Err(refusal),
            "{named:?}"
        );
    }
}

/// Once passkeys exist, only the pinned domain is accepted.
#[test]
fn passkeys_freeze_the_pinned_domain() {
    let host = "ssh.example.org";
    // Pinned and used: kept even though the candidate rule would now say otherwise.
    assert_eq!(
        decide(host, None, Some("example.org"), true, no_suffix_list).unwrap(),
        "example.org"
    );
    assert_eq!(
        decide(host, None, Some(host), true, fixture_suffixes).unwrap(),
        host
    );
    // Naming the pinned domain again is fine; naming another is refused.
    assert_eq!(
        decide(
            host,
            Some("example.org"),
            Some("example.org"),
            true,
            no_suffix_list
        )
        .unwrap(),
        "example.org"
    );
    assert_eq!(
        decide(host, Some(host), Some("example.org"), true, no_suffix_list),
        Err(PasskeyDomainRefusal::Pinned {
            pinned: "example.org".to_owned()
        })
    );
    // An address outside the pinned domain cannot serve these passkeys.
    assert_eq!(
        decide(
            "ssh.other.net",
            None,
            Some("example.org"),
            true,
            no_suffix_list
        ),
        Err(PasskeyDomainRefusal::AddressOutside {
            pinned: "example.org".to_owned()
        })
    );
}

/// A deployment with passkeys and no pin keeps its host (UI1).
#[test]
fn a_deployment_from_before_the_pin_keeps_its_host() {
    let host = "ssh.example.org";
    assert_eq!(
        decide(host, None, None, true, fixture_suffixes).unwrap(),
        host
    );
    assert_eq!(
        decide(host, Some("example.org"), None, true, fixture_suffixes),
        Err(PasskeyDomainRefusal::Pinned {
            pinned: host.to_owned()
        })
    );
}

/// Before setup, a config change still changes the choice.
#[test]
fn before_the_first_passkey_the_choice_follows_the_config() {
    let host = "ssh.example.org";
    assert_eq!(
        decide(host, None, Some(host), false, fixture_suffixes).unwrap(),
        "example.org"
    );
    assert_eq!(
        decide(
            host,
            Some(host),
            Some("example.org"),
            false,
            fixture_suffixes
        )
        .unwrap(),
        host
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

/// The stored pin follows the config until the first passkey, then holds.
#[tokio::test]
async fn settle_pins_the_choice_and_freezes_it_once_a_passkey_exists() {
    let pool = migrated_pool().await;
    assert_eq!(pinned(&pool).await, None);

    // No passkeys yet: the choice is stored and may still change with the config.
    let first = settle(&pool, "ssh.example.org", None, fixture_suffixes)
        .await
        .unwrap();
    assert_eq!(first, "example.org");
    assert_eq!(pinned(&pool).await.as_deref(), Some("example.org"));
    let renamed = settle(
        &pool,
        "ssh.example.org",
        Some("ssh.example.org"),
        fixture_suffixes,
    )
    .await
    .unwrap();
    assert_eq!(renamed, "ssh.example.org");
    let back = settle(&pool, "ssh.example.org", None, fixture_suffixes)
        .await
        .unwrap();
    assert_eq!(back, "example.org");

    // The first passkey freezes it: a later config change is refused and the pin stays.
    add_passkey(&pool).await;
    let refused = settle(
        &pool,
        "ssh.example.org",
        Some("ssh.example.org"),
        fixture_suffixes,
    )
    .await;
    assert!(matches!(
        refused,
        Err(Error::PasskeyDomain(PasskeyDomainRefusal::Pinned { ref pinned })) if pinned == "example.org"
    ));
    assert_eq!(
        settle(&pool, "ssh.example.org", None, no_suffix_list)
            .await
            .unwrap(),
        "example.org"
    );
    assert_eq!(pinned(&pool).await.as_deref(), Some("example.org"));
}

/// An upgraded deployment pins the host its passkeys already use.
#[tokio::test]
async fn settle_pins_the_host_of_an_existing_deployment() {
    let pool = migrated_pool().await;
    add_passkey(&pool).await;
    // Even with a suffix list that would offer `example.org`, existing passkeys win.
    let rp_id = settle(&pool, "ssh.example.org", None, fixture_suffixes)
        .await
        .unwrap();
    assert_eq!(rp_id, "ssh.example.org");
    assert_eq!(pinned(&pool).await.as_deref(), Some("ssh.example.org"));
}
