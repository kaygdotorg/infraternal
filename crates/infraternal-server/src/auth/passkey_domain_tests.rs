//! Tests for the passkey domain rules (D416 UI1, #580; kayg 2026-12-10: a server's passkeys
//! belong to its own address, covering it and everything under it, never a parent or a
//! sibling): the RP ID, the owner's `--passkey-domain`, and the pin that freezes it at the
//! first passkey.
use super::*;
use crate::auth::Auth;
use sqlx::sqlite::SqlitePoolOptions;

/// The hosted account in the owner's rule.
const KAYG: &str = "kayg.my.infraternal.cloud";
/// A sibling hosted account that `KAYG`'s passkey must never reach.
const SIBLING: &str = "not-kayg.my.infraternal.cloud";

/// Whether a page at `page` may ask the browser for a passkey of RP ID `rp_id`: the page's
/// host is the RP ID or under it (the WebAuthn rule the owner's words describe).
fn page_can_use(page: &str, rp_id: &str) -> bool {
    is_at_or_above(page, rp_id)
}

/// The RP ID a fresh server at `host` uses, with no flag and no passkeys yet.
fn fresh(host: &str) -> String {
    decide(host, None, None, false).unwrap()
}

/// A self-hosted server keeps its own address, not its parent: `ssh.kayg.org` keeps
/// `ssh.kayg.org`, so `kayg.org`'s other services cannot use its passkey.
#[test]
fn a_self_hosted_server_keeps_its_own_address() {
    for host in [
        "ssh.kayg.org",
        "ssh.example.org",
        "ssh.lab.example.org",
        "example.org",
    ] {
        assert_eq!(fresh(host), host);
    }
    assert!(!page_can_use("kayg.org", &fresh("ssh.kayg.org")));
    assert!(!page_can_use("mail.kayg.org", &fresh("ssh.kayg.org")));
}

/// The owner's rule, verbatim (kayg 2026-12-10): the `kayg.my.infraternal.cloud` passkey
/// applies to that address and everything under it, and NOT to `NOT-KAYG.my.infraternal.cloud`
/// or anything under it. Before this rule, "immediate parent" offered `my.infraternal.cloud`.
#[test]
fn a_hosted_account_reaches_itself_and_below_never_a_sibling() {
    let rp_id = fresh(KAYG);
    assert_eq!(rp_id, KAYG);
    assert!(page_can_use(KAYG, &rp_id));
    assert!(page_can_use("x.kayg.my.infraternal.cloud", &rp_id));
    assert!(page_can_use("a.b.kayg.my.infraternal.cloud", &rp_id));
    assert!(!page_can_use(SIBLING, &rp_id));
    assert!(!page_can_use("x.not-kayg.my.infraternal.cloud", &rp_id));
    assert!(!page_can_use("my.infraternal.cloud", &rp_id));
    // And the other way round: the sibling's passkey never reaches kayg's pages.
    let sibling = fresh(SIBLING);
    assert!(!page_can_use(KAYG, &sibling));
    assert!(!page_can_use("x.kayg.my.infraternal.cloud", &sibling));
}

/// A server on a sub-address keeps that sub-address too: its passkey covers it and what is
/// under it, never the account's address above it.
#[test]
fn a_server_on_a_sub_address_keeps_the_sub_address() {
    let host = "x.kayg.my.infraternal.cloud";
    assert_eq!(fresh(host), host);
    assert!(!page_can_use(KAYG, &fresh(host)));
}

/// Internationalised and mixed-case hosts arrive from `url` in ASCII lower case and stay
/// themselves; the flag may spell the host any way that folds to it.
#[test]
fn idn_and_case_spellings_name_the_same_host() {
    assert_eq!(
        fresh("ssh.xn--bcher-kva.example"),
        "ssh.xn--bcher-kva.example"
    );
    for named in ["ssh.bücher.example", "SSH.xn--bcher-kva.EXAMPLE"] {
        assert_eq!(
            decide("ssh.xn--bcher-kva.example", Some(named), None, false).unwrap(),
            "ssh.xn--bcher-kva.example",
            "{named}"
        );
    }
}

/// Local and IP hosts keep themselves, as every host does.
#[test]
fn ip_addresses_and_localhost_keep_themselves() {
    for host in ["127.0.0.1", "[::1]", "localhost", "ui.localhost"] {
        assert_eq!(fresh(host), host);
        assert_eq!(decide(host, Some(host), None, false).unwrap(), host);
    }
}

/// `--passkey-domain` accepts only the server's own host. A parent (the old "domain above
/// it"), the hosted zone, a sibling, a sub-address or anything else is refused, with or
/// without passkeys.
#[test]
fn the_flag_accepts_only_the_own_address() {
    let own = |host: &str| PasskeyDomainRefusal::NotOwnAddress {
        host: host.to_owned(),
    };
    for (host, named) in [
        ("ssh.kayg.org", "kayg.org"),
        ("ssh.example.org", "example.org"),
        ("ssh.example.org", "badexample.org"),
        ("ssh.example.org", "a.ssh.example.org"),
        ("ssh.example.org", "localhost"),
        ("ssh.example.org", "127.0.0.1"),
        (KAYG, "my.infraternal.cloud"),
        (KAYG, "infraternal.cloud"),
        (KAYG, SIBLING),
        ("x.kayg.my.infraternal.cloud", KAYG),
    ] {
        for has_passkeys in [false, true] {
            assert_eq!(
                decide(host, Some(named), Some(host), has_passkeys),
                Err(own(host)),
                "{host} {named} {has_passkeys}"
            );
        }
    }
    for named in ["", "exa mple.org", "https://example.org"] {
        assert_eq!(
            decide("ssh.example.org", Some(named), None, false),
            Err(PasskeyDomainRefusal::NotADomain),
            "{named:?}"
        );
    }
    assert_eq!(
        decide(KAYG, Some("KAYG.my.infraternal.cloud"), None, false).unwrap(),
        KAYG
    );
}

/// Once passkeys exist the pin decides. A pin an earlier build set to a parent is kept, so
/// nobody is locked out; the flag on such a deployment is refused, never "set it to the
/// parent", which the flag no longer accepts.
#[test]
fn passkeys_freeze_the_pinned_domain() {
    let host = "ssh.example.org";
    assert_eq!(decide(host, None, Some(host), true).unwrap(), host);
    assert_eq!(decide(host, Some(host), Some(host), true).unwrap(), host);
    assert_eq!(
        decide(host, None, Some("example.org"), true).unwrap(),
        "example.org"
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

/// A deployment with passkeys and no pin keeps its host (UI1: existing deployments keep theirs).
#[test]
fn a_deployment_from_before_the_pin_keeps_its_host() {
    let host = "ssh.example.org";
    assert_eq!(decide(host, None, None, true).unwrap(), host);
    assert_eq!(decide(host, Some(host), None, true).unwrap(), host);
}

/// Before the first passkey a stale pin means nothing: the host is used.
#[test]
fn before_the_first_passkey_a_stale_pin_is_ignored() {
    let host = "ssh.example.org";
    assert_eq!(
        decide(host, None, Some("example.org"), false).unwrap(),
        host
    );
    assert_eq!(
        decide(host, Some(host), Some("example.org"), false).unwrap(),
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
    sqlx::query("INSERT INTO users(id,owner,recovery_hash,username,display_name) VALUES ('owner',1,'private-recovery-verifier','owner','owner')")
        .execute(pool).await.unwrap();
    sqlx::query(
        "INSERT INTO passkeys(id,user_id,credential,prf_input) VALUES ('first','owner','private-credential','fixture-prf-input')",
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
    let rp_id = settle(&pool, "ssh.example.org", None).await.unwrap();
    assert_eq!(rp_id, "ssh.example.org");
    assert_eq!(pinned(&pool).await, None);
}

/// An upgraded deployment pins the host its passkeys already use, and keeps it.
#[tokio::test]
async fn settle_pins_the_host_of_an_existing_deployment() {
    let pool = migrated_pool().await;
    add_passkey(&pool).await;
    let rp_id = settle(&pool, "ssh.example.org", None).await.unwrap();
    assert_eq!(rp_id, "ssh.example.org");
    assert_eq!(pinned(&pool).await.as_deref(), Some("ssh.example.org"));
    assert!(matches!(
        settle(&pool, "ssh.example.org", Some("example.org")).await,
        Err(Error::PasskeyDomain(PasskeyDomainRefusal::NotOwnAddress { ref host })) if host == "ssh.example.org"
    ));
}

/// The first registration pins its RP ID; later registrations of the same RP ID pass, and
/// one for another RP ID is refused.
#[tokio::test]
async fn the_first_registration_pins_and_the_pin_never_moves() {
    let pool = migrated_pool().await;
    let mut tx = pool.begin().await.unwrap();
    pin_first(&mut tx, "ssh.example.org").await.unwrap();
    pin_first(&mut tx, "ssh.example.org").await.unwrap();
    assert!(matches!(
        pin_first(&mut tx, "new.example.org").await,
        Err(Error::Webauthn)
    ));
    tx.commit().await.unwrap();
    assert_eq!(pinned(&pool).await.as_deref(), Some("ssh.example.org"));
}
