//! Persistent vault checks for the credential proxy role.

use super::*;
use crate::proxy_policy::Destination;

/// Reopening the node vault preserves the key and its approved hosts.
#[test]
fn reopens_a_node_key_and_keeps_its_destination_binding() {
    let scratch = tempfile::tempdir().unwrap();
    let location = scratch.path().join("vaults");
    let id = VaultId::generate().unwrap();
    let key = VaultKey::generate().unwrap();
    let provider_key = VaultKey::generate().unwrap();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        provider_key.as_bytes(),
    ));
    let allowed = endpoint("GET", "https://api.example.com/status");
    let vault = ProxyVault::new(location.clone(), id.clone(), key.clone()).unwrap();
    vault
        .add("release", &key_policy(Some("api.example.com")), &value, 100)
        .unwrap();
    drop(vault);

    let vault = ProxyVault::new(location, id, key).unwrap();
    let stored = vault
        .for_destination("release", &allowed, None, 101)
        .unwrap();
    let has_saved_value = stored.value.as_str() == value.as_str();
    assert!(has_saved_value);
    assert_eq!(stored.injection, Injection::Bearer);
    let denied = endpoint("GET", "https://other.example.com/status");
    assert!(matches!(
        vault.for_destination("release", &denied, None, 101),
        Err(VaultFailure::HostApprovalRequired)
    ));
}

/// A different HTTPS port needs its own approval before the vault releases a key.
#[test]
fn approval_binds_https_origin() {
    let scratch = tempfile::tempdir().unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate().unwrap(),
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    vault
        .add(
            "release",
            &key_policy(Some("api.example.com")),
            "synthetic",
            100,
        )
        .unwrap();
    let expected = endpoint("GET", "https://api.example.com/status");
    assert!(
        vault
            .for_destination("release", &expected, None, 101)
            .is_ok()
    );
    let other_port = endpoint("GET", "https://api.example.com:8443/status");
    assert!(matches!(
        vault.for_destination("release", &other_port, None, 101),
        Err(VaultFailure::HostApprovalRequired)
    ));
}

/// A caller can ask again after the earlier approval window closes.
#[test]
fn host_review_can_be_retried_after_expiry() {
    let scratch = tempfile::tempdir().unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate().unwrap(),
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    vault
        .add("release", &key_policy(None), "synthetic", 100)
        .unwrap();
    let destination = endpoint("GET", "https://api.example.com/status");
    assert!(matches!(
        vault.for_destination("release", &destination, None, 101),
        Err(VaultFailure::HostApprovalRequired)
    ));
    assert!(matches!(
        vault.for_destination("release", &destination, None, 102),
        Err(VaultFailure::HostApprovalPending)
    ));
    assert!(matches!(
        vault.for_destination("release", &destination, None, 701),
        Err(VaultFailure::HostApprovalRequired)
    ));
}

/// A key name is write-once so a standing grant cannot pick up a replacement value.
#[test]
fn an_existing_name_cannot_be_reassigned() {
    let scratch = tempfile::tempdir().unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate().unwrap(),
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    let key = VaultKey::generate().unwrap();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key.as_bytes(),
    ));
    let policy = key_policy(Some("api.example.com"));
    vault.add("release", &policy, &value, 100).unwrap();
    assert_eq!(
        vault.add("release", &policy, &value, 101),
        Err(VaultFailure::Duplicate)
    );
}

/// Configure the approved host for a synthetic key.
fn key_policy(host: Option<&str>) -> KeyPolicy {
    let mut host_policy = HostPolicy {
        mode: HostMode::Listed,
        ..HostPolicy::default()
    };
    if let Some(host) = host {
        host_policy.hosts.insert(
            host.to_owned(),
            crate::proxy_vault::HostDecision::Initial(true),
        );
    }
    KeyPolicy {
        injection: Injection::Bearer,
        host_policy,
    }
}

/// Construct a request URL without opening an upstream connection.
fn endpoint<'a>(method: &'a str, url: &'a str) -> Destination<'a> {
    Destination {
        method: method.into(),
        url: url.into(),
    }
}

/// A passkey-approved once choice is spent once and never makes its host a reply source.
#[test]
fn once_is_durable_without_trusting_the_hosts_replies() {
    let scratch = tempfile::tempdir().unwrap();
    let location = scratch.path().join("vaults");
    let id = VaultId::generate().unwrap();
    let key = VaultKey::generate().unwrap();
    let vault = ProxyVault::new(location.clone(), id.clone(), key.clone()).unwrap();
    let key_value = VaultKey::generate().unwrap();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key_value.as_bytes(),
    ));
    let fresh = endpoint("GET", "https://new.example.com/status");
    vault
        .add("release", &key_policy(Some("api.example.com")), &value, 100)
        .unwrap();
    assert!(matches!(
        vault.for_destination("release", &fresh, None, 101),
        Err(VaultFailure::HostApprovalRequired)
    ));
    assert!(matches!(
        vault.for_destination("release", &fresh, None, 101),
        Err(VaultFailure::HostApprovalPending)
    ));
    let once = Some(([9; 16], 600));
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
    assert!(matches!(
        vault.for_destination("release", &fresh, Some(([10; 16], 103)), 104),
        Err(VaultFailure::HostApprovalPending)
    ));
}

/// An explicit list and deny-all override the Community default.
#[test]
fn explicit_policy_can_restrict_the_community_default() {
    let scratch = tempfile::tempdir().unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate().unwrap(),
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    let key = VaultKey::generate().unwrap();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key.as_bytes(),
    ));
    let stored = endpoint("GET", "https://api.example.com/status");
    let other = endpoint("GET", "https://other.example.com/status");
    vault
        .add("release", &key_policy(Some("api.example.com")), &value, 100)
        .unwrap();
    let legacy: HostMode = serde_json::from_str(r#""any""#).unwrap();
    assert_eq!(legacy, HostMode::Any);
    assert!(matches!(
        vault.for_destination("release", &other, None, 102),
        Err(VaultFailure::HostApprovalRequired)
    ));
    assert!(
        vault
            .for_destination("release", &stored, None, 102)
            .unwrap()
            .pass_response
    );
    vault.set_mode("release", HostMode::DenyAll, 103).unwrap();
    for endpoint in [&stored, &other] {
        assert!(matches!(
            vault.for_destination("release", endpoint, Some(([1; 16], 600)), 104),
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
        VaultId::generate().unwrap(),
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    let key = VaultKey::generate().unwrap();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key.as_bytes(),
    ));
    let fresh = endpoint("GET", "https://new.example.com/status");
    vault
        .add("release", &key_policy(None), &value, 100)
        .unwrap();
    assert!(matches!(
        vault.for_destination("release", &fresh, None, 101),
        Err(VaultFailure::HostApprovalRequired)
    ));
    vault
        .apply_host_approval(
            "release",
            &HostApproval {
                origin: "https://new.example.com:443".into(),
                choice: HostChoice::Deny,
            },
            2,
            102,
        )
        .unwrap();
    vault
        .apply_host_approval(
            "release",
            &HostApproval {
                origin: "https://new.example.com:443".into(),
                choice: HostChoice::Always,
            },
            1,
            103,
        )
        .unwrap();
    assert!(matches!(
        vault.for_destination("release", &fresh, None, 105),
        Err(VaultFailure::HostDenied)
    ));
    vault
        .apply_host_approval(
            "release",
            &HostApproval {
                origin: "https://new.example.com:443".into(),
                choice: HostChoice::Always,
            },
            3,
            106,
        )
        .unwrap();
    assert!(vault.for_destination("release", &fresh, None, 107).is_ok());
}

/// Spent approvals have a hard limit and an expired approval cannot be spent again.
#[test]
fn spent_review_capacity_recovers_without_replaying_an_expired_choice() {
    let origin = "https://new.example.com:443";
    let mut policy = key_policy(None);
    for index in 0..MAX_SPENT_APPROVALS {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&(index as u64).to_be_bytes());
        assert_eq!(
            policy.use_host(origin, Some((id, 300)), 100),
            Ok((false, Some(HostChoice::Once)))
        );
    }
    assert_eq!(
        policy.use_host(origin, Some(([4; 16], 600)), 100),
        Err(VaultFailure::HostApprovalRequired)
    );
    assert_eq!(
        policy.use_host(origin, Some(([0; 16], 300)), 301),
        Err(VaultFailure::HostApprovalRequired)
    );
    assert_eq!(
        policy.use_host(origin, Some(([4; 16], 600)), 301),
        Ok((false, Some(HostChoice::Once)))
    );
}

/// A new Community key works at private HTTPS origins without an origin review.
#[test]
fn community_key_defaults_to_open_destinations() {
    let scratch = tempfile::tempdir().unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate().unwrap(),
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    let policy = KeyPolicy {
        injection: Injection::Bearer,
        host_policy: HostPolicy::default(),
    };
    vault.add("release", &policy, "synthetic", 100).unwrap();
    for url in [
        "https://nas.example.test/status",
        "https://192.168.4.8:8443/status",
        "https://[fd00::8]/status",
    ] {
        let key = vault
            .for_destination("release", &endpoint("GET", url), None, 101)
            .unwrap();
        assert!(key.pass_response);
    }
}
