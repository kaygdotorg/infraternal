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
    let vault = ProxyVault::new(location.clone(), id.clone(), key.clone());
    vault
        .add(
            "release",
            &KeyPolicy {
                destinations: vec![allowed.clone()],
                injection: Injection::Bearer,
            },
            &value,
            100,
        )
        .unwrap();
    drop(vault);

    let vault = ProxyVault::new(location, id, key);
    let stored = vault.for_destination("release", &allowed, 101).unwrap();
    assert!(stored.value.as_str() == value.as_str());
    assert_eq!(stored.injection, Injection::Bearer);
    for denied in [
        endpoint("GET", "https://other.example.com/status"),
        endpoint("POST", "https://api.example.com/status"),
        endpoint("GET", "https://api.example.com/debug"),
    ] {
        assert!(matches!(
            vault.for_destination("release", &denied, 101),
            Err(VaultFailure::Unavailable)
        ));
    }
}

/// A key name is write-once so a standing grant cannot pick up a replacement value.
#[test]
fn an_existing_name_cannot_be_reassigned() {
    let scratch = tempfile::tempdir().unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate(),
        VaultKey::generate(),
    );
    let key = VaultKey::generate();
    let value = Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key.as_bytes(),
    ));
    let policy = KeyPolicy {
        destinations: vec![endpoint("GET", "https://api.example.com/status")],
        injection: Injection::Bearer,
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
