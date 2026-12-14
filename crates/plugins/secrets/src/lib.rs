//! Secrets plugin: encrypted vault envelopes, scoped transfer grants, and explicit Secrets node storage (#609, D404, D405).
//!
//! Vault files live only on nodes explicitly marked with the `secrets` role
//! (`default_enabled: false`). Storage nodes and the routing server see only
//! opaque vault IDs, monotonic generation numbers, and authenticated ciphertext
//! envelopes; plaintext vault contents and decryption keys stay on authorised
//! clients.

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

/// Scoped HMAC-SHA256 transfer authorisation tokens for Secrets nodes.
pub mod auth;
/// HMAC-SHA256 and P-256 agreement for the browser build, where AWS-LC does not build.
#[cfg(any(all(target_arch = "wasm32", target_os = "unknown"), test))]
pub(crate) mod browser_crypto;
/// Admitting vault creates: `secrets.vault.owner_create`, its admissions and the spent set (#830, D434).
#[cfg(feature = "host")]
pub mod create_admission;
/// Where a host learns which account create keys it trusts: pins nothing until the roster does (#830, D491).
#[cfg(feature = "host")]
pub mod create_keys;
/// Signed vault creates: the account create key and the ISC1 statement it signs (#830, D434).
#[cfg(feature = "codec")]
pub mod create_statement;
/// Opaque vault IDs, AES-256-GCM encrypted file envelopes, and client download verification.
pub mod envelope;
/// KDBX 4.1 vault encoding, item version history, external-change markers, and one-click restore.
#[cfg(feature = "codec")]
pub mod kdbx;
/// The files a Secrets host keeps in its agent state folder: its own authority key and role choice.
#[cfg(feature = "host")]
pub mod node_state;
/// Operating-system random bytes for keys, salts and nonces.
pub(crate) mod os_random;
/// Owner calls that carry no grant; the host mints one with its own key (Q6 seam, #830).
#[cfg(feature = "host")]
pub mod owner;
/// Static plugin descriptor, node-role agent implementation, and CLI action metadata.
#[cfg(feature = "host")]
pub mod plugin;
/// Canonical device approval proof for credential proxy grants.
#[cfg(feature = "credential-proxy")]
pub mod proxy_approval;
/// Reviewed HTTPS delivery and local acknowledgements for the credential proxy.
#[cfg(feature = "credential-proxy")]
pub mod proxy_http;
/// Keeps the credential proxy bound to its assigned Linux mesh node.
#[cfg(all(feature = "credential-proxy", target_os = "linux"))]
pub mod proxy_node;
/// Live grant and short-lived program credential checks for the credential proxy.
#[cfg(feature = "credential-proxy")]
pub mod proxy_policy;
/// Checked upstream reply buffering and credential echo detection.
#[cfg(feature = "credential-proxy")]
pub mod proxy_reply;
/// Runs approved credential proxy requests and records their use.
#[cfg(feature = "credential-proxy")]
pub mod proxy_service;
/// Authenticates the proxy TLS key pinned by the approved grant.
#[cfg(feature = "credential-proxy")]
pub mod proxy_tls;
/// Private, local KDBX vault for keys used by the credential proxy.
#[cfg(feature = "credential-proxy")]
pub mod proxy_vault;
/// Where a host learns whether it holds the `secrets` role: the U5 signed role tag, off until then.
#[cfg(feature = "host")]
pub mod role_source;
/// Ciphertext-only persistent storage for explicit Secrets nodes, with conditional writes and backup/restore.
#[cfg(feature = "host")]
pub mod store;
/// Snapshot-isolated 64 KiB binary stream transfers for Secrets vaults.
#[cfg(feature = "host")]
pub mod stream;
/// Writers that skip the vault checks, for tests only.
#[cfg(any(feature = "test-support", all(test, feature = "host")))]
pub mod test_support;
/// Personal vault unlock via passkey PRF, the recovery key and QR unlock.
pub mod unlock;
/// A person's open vaults on their own device: items, edits and sealed saves (#830).
#[cfg(feature = "codec")]
pub mod vault_client;
/// Account-encrypted workspace sync shared by clients and the coordinator.
pub mod workspace;
/// Per-vault write proofs: only a holder of the vault key can change what a node stores (#830).
#[cfg(any(feature = "codec", feature = "host"))]
pub mod write_proof;

pub use auth::{TransferAction, TransferAuthError, TransferAuthority, TransferGrant};
pub use envelope::{
    ENVELOPE_VERSION_V1, EnvelopeError, MAX_VAULT_CIPHERTEXT_BYTES, VaultEnvelope, VaultId,
    VaultKey, account_key_binding, validate_envelope_structure, verify_and_open_vault_envelope,
};
#[cfg(feature = "host")]
pub use plugin::{DESCRIPTOR, ID, SecretsAgentPlugin, cli_plugin};
#[cfg(feature = "host")]
pub use store::{
    BackupBundle, RestoreReport, SecretsNodeStore, StorageError, VaultHead, WriteReceipt,
};
