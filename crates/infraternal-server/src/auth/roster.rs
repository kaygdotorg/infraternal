//! The signed machine roster and the account's sealed roster anchor, as a browser reads them
//! (D449, D491, #580).
//!
//! A browser checks a host's mesh identity key against the roster before it opens a mesh
//! terminal. The server only carries data here; it can forge none of it:
//! - `roster` returns one page of the keeper's signed chain (genesis, then changes). The tab
//!   verifies every signature from an anchor the server never chooses, so the server can only
//!   withhold pages.
//! - `roster-anchor-save` stores the account's sealed anchor: the deployment, genesis digest and
//!   highest generation the account has seen, sealed in the tab under a key derived from the
//!   account key. Only a passkey sign-in unlocks the account key (owner, 2026-12-09, JPIN A).
//!   It is kept with the account-key envelopes in `wraps` (kind `roster_anchor`) and read back
//!   through `wraps` at sign-in. That way it is erased with them, on account removal and on a
//!   recovery reset, which replaces the account key that sealed it.

use super::{Auth, B64, Engine, Error, Result, hash, require_live_session_tx};
use serde::Deserialize;
use serde_json::{Value, json};

/// The `wraps` kind of the sealed roster anchor. The tab looks for this kind at sign-in.
pub(super) const ANCHOR_KIND: &str = "roster_anchor";

/// The only `key_id` the sealed anchor uses: one anchor per account.
const ANCHOR_KEY: &str = "roster";

/// Exact size of a sealed anchor: a 12-byte AES-GCM nonce, the 108-byte anchor
/// (`infraternal_browser_peer::roster::Anchor::BYTES`) and the 16-byte tag.
const SEALED_ANCHOR_BYTES: usize = 12 + 108 + 16;

/// Changes per `roster` page. A page is at most this many 64 KiB changes; real changes are a few
/// KiB, so a page stays well under a megabyte. A shorter page means the browser reached the head.
#[cfg(feature = "remote")]
pub(super) const ROSTER_PAGE: u32 = 256;

/// The `roster` request: the generation the browser already verified, or none for a fresh
/// browser, which then also gets genesis.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RosterRequest {
    /// The browser's verified generation.
    #[serde(default)]
    pub after: Option<u64>,
}

/// The `roster-anchor-save` request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AnchorSave {
    /// Standard base64 of the sealed anchor (nonce, ciphertext and tag).
    pub sealed: String,
}

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// One page of the signed roster for a signed-in browser.
    ///
    /// Answers `{"available": false}` when this deployment has no roster yet, and otherwise
    /// `{"available": true, "genesis": <base64 or null>, "changes": [<base64>...]}`.
    ///
    /// The pending setup account may read it too (`setup.rs`): its genesis attempt checks an
    /// earlier answer it never heard against this page.
    pub(super) async fn roster_page(
        &self,
        token: &str,
        request: RosterRequest,
        now: i64,
    ) -> Result<Value> {
        self.setup_caller(token, now).await?;
        #[cfg(feature = "remote")]
        if let Some(keeper) = self.join_keeper.get() {
            let (genesis, changes) = keeper.roster_page(request.after).await?;
            return Ok(json!({
                "available": true,
                "genesis": genesis.map(|bytes| B64.encode(bytes)),
                "changes": changes.iter().map(|bytes| B64.encode(bytes)).collect::<Vec<_>>(),
            }));
        }
        let _ = request.after;
        Ok(json!({ "available": false }))
    }

    /// Store this account's sealed roster anchor, replacing the previous one.
    ///
    /// The server cannot open or check the anchor. It checks only the exact size and the one
    /// base64 spelling, and that the session is still live when the write commits.
    pub(super) async fn save_roster_anchor(
        &self,
        token: &str,
        save: AnchorSave,
        now: i64,
    ) -> Result<()> {
        let decoded = B64.decode(&save.sealed).map_err(|_| Error::Invalid)?;
        if decoded.len() != SEALED_ANCHOR_BYTES || B64.encode(&decoded) != save.sealed {
            return Err(Error::Invalid);
        }
        let session = self.session(token, now).await?;
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        // A logout, removal or recovery reset that committed first refuses the write.
        require_live_session_tx(&mut tx, &hash(token), &session.user_id, now).await?;
        sqlx::query(
            "INSERT INTO wraps(user_id,kind,key_id,blob) VALUES (?,?,?,?)
             ON CONFLICT(user_id,kind,key_id) DO UPDATE SET blob=excluded.blob",
        )
        .bind(&session.user_id)
        .bind(ANCHOR_KIND)
        .bind(ANCHOR_KEY)
        .bind(json!({ "sealed": save.sealed }).to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Roster page and sealed anchor tests.
#[cfg(test)]
mod tests {
    use super::super::{Auth, Error, hash};
    use super::{AnchorSave, B64, Engine, RosterRequest, SEALED_ANCHOR_BYTES};
    use serde_json::Value;
    use sqlx::sqlite::SqlitePoolOptions;

    /// The fixed test time; sessions expire 100 s after it.
    const NOW: i64 = 1_800_000_000;

    /// A session token for `user`, as the fixture stores its hash.
    fn token(user: &str) -> String {
        format!("{user:_<43}")
    }

    /// An auth store with two signed-in accounts and no roster keeper.
    async fn fixture() -> Auth {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let auth = Auth::new(
            pool.clone(),
            "auth.example.test",
            "https://auth.example.test",
        )
        .await
        .unwrap();
        auth.set_test_http_time(NOW);
        for (user, owner) in [("one", 1), ("two", 0)] {
            sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,?,?,'unused',?,?)")
                .bind(user).bind(user).bind(owner).bind(user).bind(user).execute(&pool).await.unwrap();
            sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh) VALUES (?,?,'browser',?,?)")
                .bind(hash(&token(user))).bind(user).bind(NOW + 100).bind(NOW).execute(&pool).await.unwrap();
        }
        auth
    }

    /// A deployment without a roster says so, and a signed-out caller gets nothing.
    #[tokio::test]
    async fn no_roster_is_reported_and_needs_a_session() {
        let auth = fixture().await;
        let page = auth
            .roster_page(&token("one"), RosterRequest { after: None }, NOW)
            .await
            .unwrap();
        assert_eq!(page, serde_json::json!({ "available": false }));
        assert!(
            auth.roster_page(&token("nobody"), RosterRequest { after: None }, NOW)
                .await
                .is_err()
        );
    }

    /// The sealed anchor is size-checked, replaced in place, read back through `wraps` for its
    /// own account only, and refused without a live session.
    #[tokio::test]
    async fn the_sealed_anchor_is_kept_per_account() {
        let auth = fixture().await;
        let save = |bytes: Vec<u8>| AnchorSave {
            sealed: B64.encode(bytes),
        };
        assert!(matches!(
            auth.save_roster_anchor(&token("one"), save(vec![1; SEALED_ANCHOR_BYTES - 1]), NOW)
                .await,
            Err(Error::Invalid)
        ));
        assert!(
            auth.save_roster_anchor(&token("nobody"), save(vec![1; SEALED_ANCHOR_BYTES]), NOW)
                .await
                .is_err()
        );
        for fill in [1, 2] {
            auth.save_roster_anchor(&token("one"), save(vec![fill; SEALED_ANCHOR_BYTES]), NOW)
                .await
                .unwrap();
        }
        let anchors = |wraps: Value| -> Vec<String> {
            wraps
                .as_array()
                .unwrap()
                .iter()
                .filter(|wrap| wrap["kind"] == super::ANCHOR_KIND)
                .map(|wrap| wrap["wrap"]["sealed"].as_str().unwrap().to_owned())
                .collect()
        };
        let mine = anchors(auth.wraps(&token("one"), NOW).await.unwrap());
        assert_eq!(mine, vec![B64.encode([2; SEALED_ANCHOR_BYTES])]);
        assert_eq!(
            anchors(auth.wraps(&token("two"), NOW).await.unwrap()),
            Vec::<String>::new()
        );
    }

    /// With a keeper, a fresh browser gets genesis plus the changes, and a browser that already
    /// verified the head gets an empty page; the bytes verify against the genesis pin.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn the_roster_pages_verify_from_the_genesis_pin() {
        use infraternal_roster::keeper::Keeper;
        use infraternal_roster::{
            AccountId, CompositeKey, DeploymentId, GenesisBuilder, InstallMode, InstallationId,
            LocalAdminKey, MachineKind, MachineRecord, Operation, Role, RoleKey, Verifier, propose,
            prove_possession,
        };

        /// A clock with no trusted wall time: ordering reads only monotonic time.
        struct NoWall;
        impl infraternal_roster::keeper::TrustedClock for NoWall {
            fn now(&self) -> Option<u64> {
                None
            }
        }

        let mut auth = fixture().await;
        let deployment = DeploymentId([31; 32]);
        let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
        let role = RoleKey::generate().unwrap();
        let builder = GenesisBuilder::new(deployment)
            .admin(admin.record())
            .delegation(role.delegation(Role::Keeper, 0));
        let pin = builder.pin().unwrap();
        let genesis = builder.sign(&[&admin], &role).unwrap().to_bytes();
        let storage = infraternal_test_support::SocketTempDir::new("roster").unwrap();
        let dir = storage.path().join("keeper");
        {
            let mut keeper = Keeper::create(&dir, &genesis, &pin, role).unwrap();
            let secret = infraternal_sig::SecretKey::generate().unwrap();
            let op = Operation::AddMachine(MachineRecord {
                installation_id: InstallationId([7; 16]),
                owner: admin.record().account_id,
                identity_key: CompositeKey::from_public(secret.public_key()),
                wireguard_key: None,
                kind: MachineKind::Host,
                mode: InstallMode::System,
                execution_uid: None,
                mesh_v4: None,
                mesh_v6: None,
                tags: Vec::new(),
            });
            let proof = prove_possession(&deployment, &op, &secret).unwrap();
            let proposal = propose(&keeper.view(), op, &admin, Some(proof)).unwrap();
            keeper.order(&proposal.to_bytes(), &NoWall).unwrap();
        }
        auth.join_keeper = super::super::join_keys::KeeperSlot::opened(dir).await;
        assert!(auth.join_keeper.get().is_some());

        let page = auth
            .roster_page(&token("two"), RosterRequest { after: None }, NOW)
            .await
            .unwrap();
        assert_eq!(page["available"], true);
        let decode = |value: &Value| B64.decode(value.as_str().unwrap()).unwrap();
        let mut verifier = Verifier::from_genesis(&decode(&page["genesis"]), &pin).unwrap();
        for change in page["changes"].as_array().unwrap() {
            verifier.offer(&decode(change)).unwrap();
        }
        assert!(verifier.view().machine(&InstallationId([7; 16])).is_some());

        let head = auth
            .roster_page(&token("two"), RosterRequest { after: Some(1) }, NOW)
            .await
            .unwrap();
        assert_eq!(head["genesis"], Value::Null);
        assert_eq!(head["changes"], serde_json::json!([]));
    }

    /// The server's own host keeps a roster too (U5, #801, D436): when the server starts, its
    /// embedded infraternal agent is offered the keeper's head through `roster.sync`.
    #[cfg(all(feature = "remote", target_os = "linux"))]
    #[tokio::test]
    async fn the_server_hosts_agent_is_synced_when_the_server_starts() {
        use infraternal_roster::keeper::Keeper;
        use infraternal_roster::{
            AccountId, DeploymentId, GenesisBuilder, LocalAdminKey, Role, RoleKey,
        };

        let mut auth = fixture().await;
        let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
        let role = RoleKey::generate().unwrap();
        let builder = GenesisBuilder::new(DeploymentId([33; 32]))
            .admin(admin.record())
            .delegation(role.delegation(Role::Keeper, 0));
        let pin = builder.pin().unwrap();
        let genesis = builder.sign(&[&admin], &role).unwrap().to_bytes();
        let storage = infraternal_test_support::SocketTempDir::new("roster-embedded").unwrap();
        let dir = storage.path().join("keeper");
        drop(Keeper::create(&dir, &genesis, &pin, role).unwrap());
        auth.join_keeper = super::super::join_keys::KeeperSlot::opened(dir).await;
        let feed = auth.roster_feed().unwrap();

        let (socket, peer) = tokio::net::UnixStream::pair().unwrap();
        let (calls, mut seen) = tokio::sync::mpsc::unbounded_channel();
        let host = tokio::spawn(crate::remote_runtime::roster_call_tests::agent_peer(
            peer, calls,
        ));
        let agent = crate::embedded::EmbeddedAgent::from_test_socket(socket);
        let sync = tokio::spawn(crate::remote_runtime::sync_embedded_roster(
            &agent, feed, None,
        ));
        let (action, _) = tokio::time::timeout(std::time::Duration::from_secs(5), seen.recv())
            .await
            .expect("the server host's agent was never offered the roster")
            .unwrap();
        assert_eq!(action, "roster.sync");
        sync.abort();
        drop(agent);
        host.abort();
    }

    /// Installing the keeper wakes the local link, and the server host takes its anchor from the
    /// setup genesis (#801 L1 slice d): an unanchored host that answers `roster.sync` with no
    /// head is offered `roster.genesis_admit` with the generation-zero head and the exact signed
    /// genesis, and the setup finish's direct admit offers the same. From #994 until slice d
    /// neither offered anything, so the Relay role the genesis gives this host was never in
    /// force: a role holds only on a verified roster.
    #[cfg(all(feature = "remote", target_os = "linux"))]
    #[tokio::test]
    async fn the_server_host_anchors_on_the_setup_genesis() {
        use base64::engine::general_purpose::STANDARD;
        use infraternal_roster::keeper::Keeper;
        use infraternal_roster::{
            AccountId, DeploymentId, GenesisBuilder, HeadTuple, LocalAdminKey, Role, RoleKey,
        };

        let mut auth = fixture().await;
        let storage = infraternal_test_support::SocketTempDir::new("roster-embedded").unwrap();
        let dir = storage.path().join("keeper");
        auth.join_keeper = super::super::join_keys::KeeperSlot::opened(dir.clone()).await;
        let feed = auth.roster_feed().unwrap();
        let feed_for_finish = feed.clone();
        let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
        let role = RoleKey::generate().unwrap();
        let builder = GenesisBuilder::new(DeploymentId([34; 32]))
            .admin(admin.record())
            .delegation(role.delegation(Role::Keeper, 0));
        let pin = builder.pin().unwrap();
        let genesis = builder.sign(&[&admin], &role).unwrap().to_bytes();
        let keeper = Keeper::create(dir, &genesis, &pin, role).unwrap();

        let (socket, peer) = tokio::net::UnixStream::pair().unwrap();
        let (calls, mut seen) = tokio::sync::mpsc::unbounded_channel();
        let host = tokio::spawn(
            crate::remote_runtime::roster_call_tests::agent_peer_with_replies(
                peer,
                calls,
                move |action, input| {
                    if action == "roster.genesis_admit" {
                        let input: Value = serde_json::from_slice(input).unwrap();
                        let bytes =
                            |key: &str| STANDARD.decode(input[key].as_str().unwrap()).unwrap();
                        let head = HeadTuple::from_bytes(&bytes("head")).unwrap();
                        assert_eq!(head.generation, 0);
                        assert_eq!(head.deployment, pin.deployment);
                        assert_eq!(head.digest, pin.digest);
                        assert_eq!(bytes("genesis"), genesis);
                        b"{}"
                    } else {
                        b"{\"head\":null}"
                    }
                },
            ),
        );
        let agent = crate::embedded::EmbeddedAgent::from_test_socket(socket);
        let sync = tokio::spawn(crate::remote_runtime::sync_embedded_roster(
            &agent, feed, None,
        ));
        assert!(
            auth.join_keeper
                .install(super::super::join_keys::JoinKeys::new(keeper))
        );
        let mut next = async || {
            tokio::time::timeout(std::time::Duration::from_secs(5), seen.recv())
                .await
                .expect("the server host was not offered its next call")
                .unwrap()
                .0
        };
        assert_eq!(next().await, "roster.sync");
        assert_eq!(next().await, "roster.genesis_admit");
        sync.abort();
        let _ = sync.await;
        assert!(
            crate::remote_runtime::admit_embedded_genesis(&agent.downgrade(), &feed_for_finish)
                .await,
            "the setup finish offered its host nothing"
        );
        // The follower may still have caught the host up with one more `roster.sync`.
        while next().await != "roster.genesis_admit" {}
        drop(agent);
        host.abort();
    }

    /// The link-time sync (U5 S3, #801) offers the keeper's head, then hands a host that is
    /// behind one change per call until it says it is current. A host already at the head
    /// costs one call with no change, and a host that does not answer ends the walk.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn a_linked_host_is_walked_to_the_keeper_head_one_change_at_a_time() {
        // The link carries roster bytes in standard base64, as the host reads them.
        use base64::engine::general_purpose::STANDARD;
        use infraternal_roster::keeper::Keeper;
        use infraternal_roster::{
            AccountId, CompositeKey, DeploymentId, GenesisBuilder, HeadTuple, InstallMode,
            InstallationId, LocalAdminKey, MachineKind, MachineRecord, Operation, Role, RoleKey,
            Verifier, propose, prove_possession,
        };
        use std::cell::RefCell;

        /// A clock with no trusted wall time: ordering reads only monotonic time.
        struct NoWall;
        impl infraternal_roster::keeper::TrustedClock for NoWall {
            fn now(&self) -> Option<u64> {
                None
            }
        }

        let mut auth = fixture().await;
        let deployment = DeploymentId([32; 32]);
        let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
        let role = RoleKey::generate().unwrap();
        let builder = GenesisBuilder::new(deployment)
            .admin(admin.record())
            .delegation(role.delegation(Role::Keeper, 0));
        let pin = builder.pin().unwrap();
        let genesis = builder.sign(&[&admin], &role).unwrap().to_bytes();
        let storage = infraternal_test_support::SocketTempDir::new("roster-sync").unwrap();
        let dir = storage.path().join("keeper");
        {
            let mut keeper = Keeper::create(&dir, &genesis, &pin, role).unwrap();
            for id in [7, 8] {
                let secret = infraternal_sig::SecretKey::generate().unwrap();
                let op = Operation::AddMachine(MachineRecord {
                    installation_id: InstallationId([id; 16]),
                    owner: admin.record().account_id,
                    identity_key: CompositeKey::from_public(secret.public_key()),
                    wireguard_key: None,
                    kind: MachineKind::Host,
                    mode: InstallMode::System,
                    execution_uid: None,
                    mesh_v4: None,
                    mesh_v6: None,
                    tags: Vec::new(),
                });
                let proof = prove_possession(&deployment, &op, &secret).unwrap();
                let proposal = propose(&keeper.view(), op, &admin, Some(proof)).unwrap();
                keeper.order(&proposal.to_bytes(), &NoWall).unwrap();
            }
        }
        auth.join_keeper = super::super::join_keys::KeeperSlot::opened(dir).await;
        let feed = auth.roster_feed().unwrap();

        // A host at genesis: it verifies what it is given and asks for the next change.
        let host = RefCell::new(Verifier::from_genesis(&genesis, &pin).unwrap());
        let changes_seen = RefCell::new(Vec::new());
        let answer = |input: Vec<u8>| {
            let input: Value = serde_json::from_slice(&input).unwrap();
            let server =
                HeadTuple::from_bytes(&STANDARD.decode(input["head"].as_str().unwrap()).unwrap())
                    .unwrap();
            let mut host = host.borrow_mut();
            if let Some(change) = input["change"].as_str() {
                host.offer(&STANDARD.decode(change).unwrap()).unwrap();
                changes_seen.borrow_mut().push(host.head().generation);
            }
            let own = host.head().generation;
            let after = (own < server.generation).then_some(own);
            std::future::ready(Some(
                serde_json::to_vec(&serde_json::json!({ "head": null, "after": after })).unwrap(),
            ))
        };
        let calls = crate::remote_runtime::sync_roster_steps(&feed, answer).await;
        assert_eq!(calls, 3, "head, then change 1, then change 2");
        assert_eq!(*changes_seen.borrow(), [1, 2]);
        // Read the keeper head first: a RefCell borrow must not live across an await.
        let keeper_head = feed.head().await.unwrap();
        assert_eq!(host.borrow().head(), keeper_head);

        // Already current: one call, no change offered.
        let current = crate::remote_runtime::sync_roster_steps(&feed, |input: Vec<u8>| {
            let input: Value = serde_json::from_slice(&input).unwrap();
            assert_eq!(input["change"], Value::Null);
            std::future::ready(Some(br#"{"head":null,"after":null}"#.to_vec()))
        })
        .await;
        assert_eq!(current, 1);

        // A host that does not answer ends the walk after its first call.
        let silent =
            crate::remote_runtime::sync_roster_steps(&feed, |_| std::future::ready(None)).await;
        assert_eq!(silent, 1);
    }
}
