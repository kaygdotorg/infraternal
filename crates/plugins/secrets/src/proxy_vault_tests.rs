//! Persistent vault checks for the credential proxy role.

use super::*;

/// Reopening the node vault preserves the key and its exact approved destination.
#[test]
fn reopens_a_node_key_and_keeps_its_destination_binding() {
    let scratch = tempfile::tempdir().unwrap();
    let location = scratch.path().join("vaults");
    let id = VaultId::generate();
    let key = VaultKey::generate();
    let provider_key = VaultKey::generate();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        provider_key.as_bytes(),
    ));
    let allowed = endpoint("GET", "https://api.example.com/status");
    let vault = ProxyVault::new(location.clone(), id.clone(), key.clone()).unwrap();
    vault
        .add(
            "release",
            &KeyPolicy {
                destinations: vec![allowed.clone()],
                injection: Injection::Bearer,
                host_policy: Default::default(),
            },
            &value,
            100,
        )
        .unwrap();
    drop(vault);

    let vault = ProxyVault::new(location, id, key).unwrap();
    let stored = vault
        .for_destination("release", &allowed, None, 101)
        .unwrap();
    assert!(stored.value.as_str() == value.as_str());
    assert_eq!(stored.injection, Injection::Bearer);
    let denied = endpoint("GET", "https://other.example.com/status");
    assert!(matches!(
        vault.for_destination("release", &denied, None, 101),
        Err(VaultFailure::HostApprovalRequired)
    ));
}

/// A key name is write-once so a standing grant cannot pick up a replacement value.
#[test]
fn an_existing_name_cannot_be_reassigned() {
    let scratch = tempfile::tempdir().unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate(),
        VaultKey::generate(),
    )
    .unwrap();
    let key = VaultKey::generate();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key.as_bytes(),
    ));
    let policy = KeyPolicy {
        destinations: vec![endpoint("GET", "https://api.example.com/status")],
        injection: Injection::Bearer,
        host_policy: Default::default(),
    };
    vault.add("release", &policy, &value, 100).unwrap();
    assert_eq!(
        vault.add("release", &policy, &value, 101),
        Err(VaultFailure::Duplicate)
    );
}

/// A policy stores the method and exact HTTPS path alongside the credential.
fn endpoint(method: &str, url: &str) -> Destination {
    Destination {
        method: method.to_owned(),
        url: url.to_owned(),
    }
}

/// A passkey-approved once choice is spent once and never makes its host a reply source.
#[test]
fn once_is_durable_without_trusting_the_hosts_replies() {
    let scratch = tempfile::tempdir().unwrap();
    let location = scratch.path().join("vaults");
    let id = VaultId::generate();
    let key = VaultKey::generate();
    let vault = ProxyVault::new(location.clone(), id.clone(), key.clone()).unwrap();
    let key_value = VaultKey::generate();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key_value.as_bytes(),
    ));
    let stored = endpoint("GET", "https://api.example.com/status");
    let fresh = endpoint("GET", "https://new.example.com/status");
    vault
        .add(
            "release",
            &KeyPolicy {
                destinations: vec![stored],
                injection: Injection::Bearer,
                host_policy: HostPolicy::default(),
            },
            &value,
            100,
        )
        .unwrap();
    assert!(matches!(
        vault.for_destination("release", &fresh, None, 101),
        Err(VaultFailure::HostApprovalRequired)
    ));
    assert!(matches!(
        vault.for_destination("release", &fresh, None, 101),
        Err(VaultFailure::HostApprovalPending)
    ));
    let once = Some(([9; 16], HostChoice::Once));
    assert!(
        !vault
            .for_destination("release", &fresh, once, 102)
            .unwrap()
            .pass_response
    );
    let vault = ProxyVault::new(location, id, key).unwrap();
    assert!(matches!(
        vault.for_destination("release", &fresh, once, 103),
        Err(VaultFailure::HostApprovalRequired)
    ));
    assert!(
        vault
            .for_destination("release", &fresh, Some(([10; 16], HostChoice::Always)), 104)
            .unwrap()
            .pass_response
    );
    assert!(
        vault
            .for_destination("release", &fresh, None, 105)
            .unwrap()
            .pass_response
    );
}

/// The global mode applies to the key after the independent grant and endpoint checks.
#[test]
fn any_and_deny_all_are_per_key_even_for_stored_hosts() {
    let scratch = tempfile::tempdir().unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate(),
        VaultKey::generate(),
    )
    .unwrap();
    let key = VaultKey::generate();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key.as_bytes(),
    ));
    let stored = endpoint("GET", "https://api.example.com/status");
    let other = endpoint("GET", "https://other.example.com/status");
    vault
        .add(
            "release",
            &KeyPolicy {
                destinations: vec![stored.clone()],
                injection: Injection::Bearer,
                host_policy: HostPolicy::default(),
            },
            &value,
            100,
        )
        .unwrap();
    vault.set_mode("release", HostMode::Any, 101).unwrap();
    assert!(
        !vault
            .for_destination("release", &other, None, 102)
            .unwrap()
            .pass_response
    );
    assert!(
        vault
            .for_destination("release", &stored, None, 102)
            .unwrap()
            .pass_response
    );
    vault.set_mode("release", HostMode::DenyAll, 103).unwrap();
    for endpoint in [&stored, &other] {
        assert!(matches!(
            vault.for_destination(
                "release",
                endpoint,
                Some(([1; 16], HostChoice::Always)),
                104
            ),
            Err(VaultFailure::HostDenied)
        ));
    }
}

/// An app denial is durable before a program retries, and an older grant cannot replace it.
#[cfg(target_os = "linux")]
#[test]
fn applying_a_denial_closes_the_pending_host_without_a_retry() {
    use crate::proxy_policy::HostApproval;

    let scratch = tempfile::tempdir().unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate(),
        VaultKey::generate(),
    )
    .unwrap();
    let key = VaultKey::generate();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key.as_bytes(),
    ));
    let fresh = endpoint("GET", "https://new.example.com/status");
    vault
        .add(
            "release",
            &KeyPolicy {
                destinations: Vec::new(),
                injection: Injection::Bearer,
                host_policy: HostPolicy::default(),
            },
            &value,
            100,
        )
        .unwrap();
    assert!(matches!(
        vault.for_destination("release", &fresh, None, 101),
        Err(VaultFailure::HostApprovalRequired)
    ));
    vault
        .apply_host_approval(
            "release",
            &HostApproval {
                host: "new.example.com".into(),
                choice: HostChoice::Deny,
            },
            102,
        )
        .unwrap();
    vault
        .apply_host_approval(
            "release",
            &HostApproval {
                host: "new.example.com".into(),
                choice: HostChoice::Always,
            },
            103,
        )
        .unwrap();
    vault.set_mode("release", HostMode::Any, 104).unwrap();
    assert!(matches!(
        vault.for_destination("release", &fresh, None, 105),
        Err(VaultFailure::HostDenied)
    ));
}
