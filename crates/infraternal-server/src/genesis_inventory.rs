//! The server's own host and its roles, gathered for the roster genesis offer (#801 U5, lane h).
//!
//! The genesis ceremony (`crate::auth::roster_genesis`) asks this source once, when an admin
//! signs in on a deployment with no roster. It:
//!
//! - asks only the server host's own infraternal agent (D436), on its inherited local socket,
//!   for its genesis record and possession proof (`roster.genesis_proof`, built by lane (b)).
//!   The record names the account that set the server up, which owns the server's host. The
//!   server cannot change the returned record: the proof covers all of it;
//! - asks no remote host at all. Join link §9 (owner answer (b)): every host that predates the
//!   roster re-joins by link (`infraternal up --rejoin`), and remote hosts refuse
//!   `roster.genesis_proof` on every remote link anyway;
//! - gives the server host `relay` when this server runs its relay (not `--no-relay`), from the
//!   server's own setting at sign-in. `secrets` comes from the roster crate itself (owner K1).
//!   Nothing is read from the role records of a pre-roster deployment, and no remote host's
//!   role goes into genesis (kayg, 2026-12-12: no backwards compatibility; hosts install fresh).
//!
//! The answer is capped at [`PROOF_CALL`], so a stalled agent cannot hold the sign-in up for
//! long; without it the genesis waits (K1). Mesh addresses are not sent: the roster's join path
//! refuses records with mesh addresses too, so every host record carries none.

use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use infraternal_roster::{
    AccountId, DeploymentId, InstallationId, MachineRecord,
    codec::Reader,
    cutover::{GenesisRoles, InventoryEntry},
    object::RawSignature,
};
use serde::Deserialize;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::auth::{CollectFuture, Collected, GenesisInventory};
use crate::embedded::EmbeddedAgent;

/// The host action that returns a host's genesis record and possession proof (lane (b)).
pub(crate) const PROOF_ACTION: &str = "roster.genesis_proof";

/// The server host's action that drops its old anchor and roster (lane (b)); only for a
/// deliberate re-genesis.
pub(crate) const RESET_ACTION: &str = "roster.genesis_reset";

/// How long one host may take to answer [`PROOF_ACTION`].
pub(crate) const PROOF_CALL: Duration = Duration::from_secs(2);

/// A host's answer to [`PROOF_ACTION`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofAnswer {
    /// Standard base64 of `MachineRecord::to_bytes()`.
    record: String,
    /// Standard base64 of the bare cutover proof.
    proof: String,
}

/// The real inventory source, installed when the server starts.
pub(crate) struct HostInventory {
    /// The server database: the server's owner account.
    pub pool: SqlitePool,
    /// The server host's own infraternal agent (D436).
    pub server_host: EmbeddedAgent,
    /// Whether the server host runs the relay role (not `--no-relay`).
    pub relay: bool,
}

impl HostInventory {
    /// Install this source for the genesis ceremony.
    pub(crate) fn install(self, auth: &crate::auth::Auth) {
        auth.set_genesis_inventory(Arc::new(self));
    }
}

impl GenesisInventory for HostInventory {
    fn collect(&self, deployment: DeploymentId, reset_server_host: bool) -> CollectFuture<'_> {
        Box::pin(async move { self.gather(deployment, reset_server_host).await })
    }

    #[cfg(target_os = "linux")]
    fn admit_genesis(
        &self,
        feed: crate::auth::RosterFeed,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            // The restart follower retries if the local socket is down during finish.
            crate::remote_runtime::admit_embedded_genesis(&self.server_host.downgrade(), &feed)
                .await;
        })
    }
}

impl HostInventory {
    /// See the module docs.
    async fn gather(&self, deployment: DeploymentId, reset_server_host: bool) -> Collected {
        // A deliberate re-genesis first lets the server host drop its old anchor and roster,
        // so it signs for the new deployment; through the weak handle, as for every
        // other lane call to the embedded agent.
        let server_host_reset = reset_server_host && self.reset_server_host().await;
        if reset_server_host && !server_host_reset {
            return Collected::default();
        }
        let server_entry = match self.server_owner().await {
            Some(owner) => {
                let actor = self.server_host.clone();
                ask(
                    |input| actor.call(PROOF_ACTION.to_owned(), input),
                    deployment,
                    owner,
                )
                .await
            }
            None => None,
        };
        let server_host = server_entry
            .as_ref()
            .map(|entry| entry.record.installation_id);
        let inventory = server_entry.into_iter().collect();
        let roles = server_host_roles(server_host, self.relay);
        Collected {
            inventory,
            roles,
            server_host_reset,
        }
    }

    /// Tell the server host's infraternal agent to drop its anchor and roster
    /// ([`RESET_ACTION`]). `true` once it answered, within [`PROOF_CALL`].
    async fn reset_server_host(&self) -> bool {
        let agent = self.server_host.downgrade();
        matches!(
            tokio::time::timeout(PROOF_CALL, agent.call(RESET_ACTION, b"{}".to_vec())).await,
            Ok(Ok(_))
        )
    }

    /// The account that set the server up owns the server's host (as login access says).
    async fn server_owner(&self) -> Option<AccountId> {
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT id FROM users WHERE owner=1 AND removed_at IS NULL ORDER BY rowid LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten();
        let owner = Uuid::parse_str(&owner?).ok()?;
        Some(AccountId(*owner.as_bytes()))
    }
}

/// The role tags genesis gives the server host on top of the roster crate's own `secrets`
/// (owner K1): `relay` when this server runs its relay. Read from the server's current setting,
/// never from role records a pre-roster deployment kept.
fn server_host_roles(server_host: Option<InstallationId>, relay: bool) -> GenesisRoles {
    let mut roles = GenesisRoles {
        server_host,
        ..GenesisRoles::default()
    };
    if let (Some(host), true) = (server_host, relay) {
        roles
            .carried
            .entry(host)
            .or_default()
            .insert(infraternal_roster::HostRole::Relay);
    }
    roles
}

/// Ask one host for its genesis record and proof with `call`, capped at [`PROOF_CALL`]. `None`
/// for no answer, a refusal or an answer that does not decode.
pub(crate) async fn ask<F, Fut, E>(
    call: F,
    deployment: DeploymentId,
    owner: AccountId,
) -> Option<InventoryEntry>
where
    F: FnOnce(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>, E>>,
{
    let input = serde_json::to_vec(&serde_json::json!({
        "deployment": STANDARD.encode(deployment.0),
        "owner": STANDARD.encode(owner.0),
    }))
    .ok()?;
    let reply = tokio::time::timeout(PROOF_CALL, call(input))
        .await
        .ok()?
        .ok()?;
    decode_answer(&reply)
}

/// Decode a [`PROOF_ACTION`] answer into an inventory entry, exactly as the host signed it.
pub(crate) fn decode_answer(reply: &[u8]) -> Option<InventoryEntry> {
    let answer: ProofAnswer = serde_json::from_slice(reply).ok()?;
    let record = STANDARD.decode(answer.record).ok()?;
    let mut reader = Reader::new(&record);
    let record = MachineRecord::read(&mut reader).ok()?;
    reader.finish().ok()?;
    let proof = STANDARD.decode(answer.proof).ok()?;
    let proof: Box<[u8; infraternal_sig::SIGNATURE_BYTES]> =
        proof.into_boxed_slice().try_into().ok()?;
    Some(InventoryEntry {
        record,
        proof: Some(RawSignature(proof)),
        legacy_fingerprint: None,
    })
}

/// Answer decoding and the per-host ask.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use infraternal_roster::{CompositeKey, InstallMode, MachineKind, cutover::prove_for_cutover};

    /// A record and proof for `deployment`, as a host would sign them.
    fn signed(deployment: DeploymentId) -> (MachineRecord, Vec<u8>) {
        let secret = infraternal_sig::SecretKey::generate().unwrap();
        let record = MachineRecord {
            installation_id: InstallationId([3; 16]),
            owner: AccountId([5; 16]),
            identity_key: CompositeKey::from_public(secret.public_key()),
            wireguard_key: None,
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: Vec::new(),
        };
        let proof = prove_for_cutover(&deployment, &record, &secret).unwrap();
        let reply = serde_json::to_vec(&serde_json::json!({
            "record": STANDARD.encode(record.to_bytes()),
            "proof": STANDARD.encode(&proof.0[..]),
        }))
        .unwrap();
        (record, reply)
    }

    /// The host is asked with the deployment and owner, and its answer comes back exactly.
    #[tokio::test]
    async fn a_host_answer_becomes_its_inventory_entry() {
        let deployment = DeploymentId([1; 32]);
        let (record, reply) = signed(deployment);
        let entry = ask(
            |input: Vec<u8>| async move {
                let asked: serde_json::Value = serde_json::from_slice(&input).unwrap();
                assert_eq!(asked["deployment"], STANDARD.encode([1; 32]));
                assert_eq!(asked["owner"], STANDARD.encode([5; 16]));
                Ok::<_, ()>(reply)
            },
            deployment,
            AccountId([5; 16]),
        )
        .await
        .unwrap();
        assert_eq!(entry.record, record);
        assert!(entry.proof.is_some());
    }

    /// A refusal, junk, trailing record bytes or a short proof leave the host out.
    #[tokio::test]
    async fn a_bad_answer_leaves_the_host_out() {
        let deployment = DeploymentId([1; 32]);
        let refused = ask(
            |_| async { Err::<Vec<u8>, ()>(()) },
            deployment,
            AccountId([5; 16]),
        );
        assert!(refused.await.is_none());
        assert!(decode_answer(b"{}").is_none());
        let (record, _) = signed(deployment);
        let mut long = record.to_bytes();
        long.push(0);
        let trailing = serde_json::to_vec(&serde_json::json!({
            "record": STANDARD.encode(long), "proof": STANDARD.encode([0; 3373]),
        }))
        .unwrap();
        assert!(decode_answer(&trailing).is_none());
        let short = serde_json::to_vec(&serde_json::json!({
            "record": STANDARD.encode(record.to_bytes()), "proof": STANDARD.encode([0; 3372]),
        }))
        .unwrap();
        assert!(decode_answer(&short).is_none());
    }

    /// Genesis gives the server host `relay` only when this server runs its relay, and nothing
    /// to any other host; with no server host there is nothing to give.
    #[test]
    fn the_server_host_gets_relay_only_when_it_runs_one() {
        let server = InstallationId([9; 16]);
        let with = server_host_roles(Some(server), true);
        assert_eq!(with.server_host, Some(server));
        assert_eq!(with.carried.keys().copied().collect::<Vec<_>>(), [server]);
        assert_eq!(
            with.carried[&server].iter().copied().collect::<Vec<_>>(),
            [infraternal_roster::HostRole::Relay]
        );
        assert!(server_host_roles(Some(server), false).carried.is_empty());
        assert!(server_host_roles(None, true).carried.is_empty());
    }

    /// A host that never answers is left out after the cap, not waited on.
    #[tokio::test(start_paused = true)]
    async fn a_silent_host_is_left_out_after_the_cap() {
        let started = tokio::time::Instant::now();
        let silent = ask(
            |_| std::future::pending::<Result<Vec<u8>, ()>>(),
            DeploymentId([1; 32]),
            AccountId([5; 16]),
        )
        .await;
        assert!(silent.is_none());
        assert_eq!(started.elapsed(), PROOF_CALL);
    }
}
