//! A stand-in for the server's own host, so a test fixture outside this crate can run the real
//! owner setup to its end (#1171, D26 as amended on 2026-12-12).
//!
//! Since that amendment the setup finishes only in the roster genesis: `roster-genesis-finish`
//! checks the signed genesis, the pending account's signer wrap and its setup token, and makes the
//! account the owner (`roster_genesis.rs`, `setup.rs` `finish_setup_tx`). A genesis start asks the
//! server's own host, through its infraternal agent, for that host's record and possession proof
//! (`crate::genesis_inventory`). A fixture with no agent therefore can never finish a setup.
//!
//! This module gives such a fixture one thing: a host. [`Auth::with_fixture_genesis_host`]
//! installs an inventory whose one host has a composite key drawn fresh for each call, and opens
//! the keeper folder the way a starting server does (`Auth::with_join_keeper`). Nothing else
//! changes. The start, the offer, the signer-wrap match, the admin and keeper checks, the proof
//! checks, the countersignature, the setup token and the promotion all run as in production.
//!
//! It exists only behind the `test-support` feature, which no default, release feature set or
//! other feature enables. The release gates check that no release set carries it and that the
//! release server binary has no [`FIXTURE_GENESIS_HOST`] text.

use std::{path::PathBuf, sync::Arc};

use infraternal_roster::{
    AccountId, CompositeKey, DeploymentId, InstallMode, InstallationId, MachineKind, MachineRecord,
    cutover::{GenesisRoles, InventoryEntry, prove_for_cutover},
};

use super::roster_genesis::{CollectFuture, Collected, GenesisInventory};
use super::{Auth, Error, Result};

/// The line a fixture server logs when it installs the stand-in host. The release gates grep the
/// release server binary for it: finding it there means the seam shipped.
pub const FIXTURE_GENESIS_HOST: &str = "test-support: fixture genesis host installed";

/// The stand-in host: one system-mode host with its own composite key, which answers every
/// genesis start with a record and proof for the account the start names.
struct FixtureHost {
    /// The host's installation ID, drawn once per fixture.
    installation: InstallationId,
    /// The host's composite key, drawn once per fixture and never written anywhere.
    secret: infraternal_sig::SecretKey,
}

impl FixtureHost {
    /// The host's record, owned by `owner`: the account the genesis start binds the server's host
    /// to, as the real inventory passes it on (`Auth::genesis_host_owner`).
    fn record(&self, owner: AccountId) -> MachineRecord {
        MachineRecord {
            installation_id: self.installation,
            owner,
            identity_key: CompositeKey::from_public(self.secret.public_key()),
            // The stand-in never joins a mesh, so it has no WireGuard key.
            wireguard_key: None,
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: Vec::new(),
        }
    }
}

impl GenesisInventory for FixtureHost {
    /// Answer with the one host's record and a real possession proof for `deployment`. The host
    /// is the server's host and has no other role. A proof that cannot be made answers no host,
    /// so the start refuses just as it does when a real host stays silent.
    fn collect(
        &self,
        deployment: DeploymentId,
        host_owner: AccountId,
        reset_server_host: bool,
    ) -> CollectFuture<'_> {
        Box::pin(async move {
            let record = self.record(host_owner);
            let Ok(proof) = prove_for_cutover(&deployment, &record, &self.secret) else {
                return Collected::default();
            };
            Collected {
                roles: GenesisRoles {
                    server_host: Some(record.installation_id),
                    ..GenesisRoles::default()
                },
                inventory: vec![InventoryEntry {
                    proof: Some(proof),
                    record,
                    legacy_fingerprint: None,
                }],
                server_host_reset: reset_server_host,
            }
        })
    }
}

impl Auth {
    /// Give this server a stand-in for its own host and the keeper folder `keeper_dir`, so a
    /// fixture can run the real owner setup, genesis included, with no infraternal agent.
    ///
    /// The host's key and installation ID are drawn here, fresh for every call. The keeper folder
    /// is opened as a starting server opens its own. Only the first inventory installed counts,
    /// as for the real one.
    ///
    /// # Errors
    ///
    /// [`Error::RemoteUnavailable`] when no key could be drawn for the host.
    pub async fn with_fixture_genesis_host(self, keeper_dir: PathBuf) -> Result<Self> {
        let host = FixtureHost {
            installation: InstallationId(rand::random()),
            secret: infraternal_sig::SecretKey::generate().map_err(|_| Error::RemoteUnavailable)?,
        };
        let auth = self.with_join_keeper(keeper_dir).await;
        auth.set_genesis_inventory(Arc::new(host));
        tracing::warn!("{FIXTURE_GENESIS_HOST}");
        Ok(auth)
    }
}
