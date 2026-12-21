//! The genesis ceremony and signer seed wraps on the server (#801 U5, lane h): only an admin
//! starts and finishes, the server countersigns only the keeper it offered and the caller's own
//! admin record, the keeper is installed with no restart, and a passkey's signer wrap is kept
//! once and never replaced.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use infraternal_roster::{
    AccountId, CompositeKey, InstallMode, InstallationId, LocalAdminKey, MachineKind,
    MachineRecord, Verifier,
    ceremony::{GenesisOffer, sign_offer},
    cutover::{GenesisRoles, InventoryEntry, prove_for_cutover},
    roles::HostRole,
};
use serde_json::{Value, json};
use sqlx::sqlite::SqlitePoolOptions;

use super::super::{Auth, B64, Engine, Error, hash};
use super::{
    CollectFuture, Collected, GenesisFinish, GenesisInventory, SIGNER_KIND, SignerSave, Slot,
};

/// The fixed test time; sessions expire 1,000 s after it.
const NOW: i64 = 1_800_000_000;

/// The owner (an admin).
const ADMIN: &str = "6f1c2a3b-4d5e-4f60-8a7b-8c9d0e1f2a3b";
/// A second admin.
const OTHER_ADMIN: &str = "7a2b3c4d-5e6f-4071-8b2c-3d4e5f607182";
/// A member, not an admin.
const MEMBER: &str = "0b1c2d3e-4f50-4162-9a3b-4c5d6e7f8091";

/// The session token of `user` in the fixture.
fn token(user: &str) -> String {
    format!("{:_<43}", &user[..8])
}

/// The roster account ID of `user`.
fn account(user: &str) -> AccountId {
    AccountId(*uuid::Uuid::parse_str(user).unwrap().as_bytes())
}

/// An auth store with an owner, a second admin and a member, each signed in with one passkey.
async fn fixture() -> Auth {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    fixture_on(pool).await
}

/// The [`fixture`] store, on `pool`.
async fn fixture_on(pool: sqlx::SqlitePool) -> Auth {
    let auth = Auth::new(
        pool.clone(),
        "auth.example.test",
        "https://auth.example.test",
    )
    .await
    .unwrap();
    auth.set_test_http_time(NOW);
    for (user, owner, admin) in [(ADMIN, 1, 0), (OTHER_ADMIN, 0, 1), (MEMBER, 0, 0)] {
        sqlx::query("INSERT INTO users(id,owner,admin,recovery_hash,username,display_name) VALUES (?,?,?,'unused',?,?)")
            .bind(user).bind(owner).bind(admin).bind(&user[..8]).bind(&user[..8]).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh) VALUES (?,?,'browser',?,?)")
            .bind(hash(&token(user))).bind(user).bind(NOW + 1_000).bind(NOW).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO passkeys(id,user_id,credential,prf_input) VALUES (?,?,'{}','fixture-prf-input')")
            .bind(format!("key-{}", &user[..8]))
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
    }
    auth
}

/// A sealed seed of the exact size, filled with `fill`.
fn sealed(fill: u8) -> String {
    B64.encode([fill; 124])
}

/// The base64url public key of a fresh roster signer seed (a real composite key).
fn signer_key() -> String {
    B64.encode(
        infraternal_sig::SecretKey::generate()
            .unwrap()
            .public_key()
            .to_bytes(),
    )
}

/// A `roster-signer-save` request for passkey `key_id`.
fn signer_save(key_id: &str, sealed: String, signer_public: &str) -> SignerSave {
    SignerSave {
        key_id: key_id.to_owned(),
        sealed,
        signer_public: signer_public.to_owned(),
    }
}

/// Give `user` one more passkey, `key_id`.
async fn add_passkey(auth: &Auth, user: &str, key_id: &str) {
    sqlx::query("INSERT INTO passkeys(id,user_id,credential,prf_input) VALUES (?,?,'{}','fixture-prf-input')")
        .bind(key_id)
        .bind(user)
        .execute(&auth.pool)
        .await
        .unwrap();
}

/// A passkey's signer wrap is stored once for its own account, never replaced, and comes back
/// through `wraps` beside the other envelopes.
#[tokio::test]
async fn a_signer_wrap_is_kept_once_per_passkey() {
    let auth = fixture().await;
    let mine = format!("key-{}", &ADMIN[..8]);
    let key = signer_key();
    let save = |key_id: &str, sealed: String| signer_save(key_id, sealed, &key);
    // The key must be a real composite key, canonically encoded.
    for bad in [String::new(), B64.encode([7; 1_984]), B64.encode([7; 12])] {
        assert!(matches!(
            auth.save_roster_signer(&token(ADMIN), signer_save(&mine, sealed(1), &bad), NOW)
                .await,
            Err(Error::Invalid)
        ));
    }
    assert!(matches!(
        auth.save_roster_signer(&token(ADMIN), save(&mine, B64.encode([1; 123])), NOW)
            .await,
        Err(Error::Invalid)
    ));
    let theirs = format!("key-{}", &MEMBER[..8]);
    assert!(matches!(
        auth.save_roster_signer(&token(ADMIN), save(&theirs, sealed(1)), NOW)
            .await,
        Err(Error::Denied)
    ));
    assert!(
        auth.save_roster_signer(&token("nobody00"), save(&mine, sealed(1)), NOW)
            .await
            .is_err()
    );
    let first = auth
        .save_roster_signer(&token(ADMIN), save(&mine, sealed(1)), NOW)
        .await
        .unwrap();
    assert_eq!(first, json!({ "saved": true }));
    let second = auth
        .save_roster_signer(&token(ADMIN), save(&mine, sealed(2)), NOW)
        .await
        .unwrap();
    assert_eq!(second, json!({ "saved": false }));

    let wraps = auth.wraps(&token(ADMIN), NOW).await.unwrap();
    let signer: Vec<&Value> = wraps
        .as_array()
        .unwrap()
        .iter()
        .filter(|wrap| wrap["kind"] == SIGNER_KIND)
        .collect();
    assert_eq!(signer.len(), 1);
    assert_eq!(signer[0]["key_id"], mine.as_str());
    assert_eq!(signer[0]["wrap"]["sealed"], sealed(1).as_str());
    assert_eq!(signer[0]["wrap"]["signer_public"], key.as_str());
}

/// One seed per account (JSIGNER r6 review P3-E): two tabs pressing at once with different
/// passkeys, each with a seed of its own, leave exactly one seed stored; the other save is
/// refused, so neither tab signs with a seed the server does not hold.
#[tokio::test]
async fn two_concurrent_saves_of_different_seeds_keep_exactly_one() {
    // A WAL file with several connections, so the two saves really race for the write lock
    // (the in-memory fixture has one connection, which would queue them before they start).
    let folder = infraternal_test_support::SocketTempDir::new("auth.sqlite").unwrap();
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(folder.join("auth.sqlite"))
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = infraternal_test_support::sqlite::fresh_wal_pool(
        SqlitePoolOptions::new().max_connections(4),
        options,
    )
    .await
    .unwrap();
    let auth = fixture_on(pool).await;
    let first_key = format!("key-{}", &ADMIN[..8]);
    add_passkey(&auth, ADMIN, "key-second").await;
    let (one, two) = (signer_key(), signer_key());
    // Bound first: `tokio::join!` keeps both futures past this statement, so a temporary
    // token would be dropped while they still borrow it (E0716).
    let admin = token(ADMIN);
    let (a, b) = tokio::join!(
        auth.save_roster_signer(&admin, signer_save(&first_key, sealed(1), &one), NOW),
        auth.save_roster_signer(&admin, signer_save("key-second", sealed(2), &two), NOW),
    );
    let results = [a, b];
    let won: Vec<usize> = (0..2)
        .filter(|&i| matches!(&results[i], Ok(answer) if *answer == json!({ "saved": true })))
        .collect();
    let refused = results
        .iter()
        .filter(|result| matches!(result, Err(Error::SignerMismatch)))
        .count();
    assert_eq!(won.len(), 1, "exactly one save wins: {results:?}");
    assert_eq!(
        refused, 1,
        "the other is refused as another seed: {results:?}"
    );
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT blob FROM wraps WHERE user_id=? AND kind=?")
            .bind(ADMIN)
            .bind(SIGNER_KIND)
            .fetch_all(&auth.pool)
            .await
            .unwrap();
    assert_eq!(stored.len(), 1);
    let kept: Value = serde_json::from_str(&stored[0]).unwrap();
    let winner = if won[0] == 0 { &one } else { &two };
    assert_eq!(kept["signer_public"], winner.as_str());

    // A late save of the losing seed (it committed nowhere; the page retries) is still refused,
    // for either passkey.
    let loser = if won[0] == 0 { &two } else { &one };
    for key_id in [first_key.as_str(), "key-second"] {
        assert!(matches!(
            auth.save_roster_signer(&token(ADMIN), signer_save(key_id, sealed(3), loser), NOW)
                .await,
            Err(Error::SignerMismatch)
        ));
    }
}

/// D510: the same seed wrapped for another passkey carries the same key and is kept, so a
/// second passkey can open the account's one seed.
#[tokio::test]
async fn the_same_seed_wrapped_for_another_passkey_is_kept() {
    let auth = fixture().await;
    let first_key = format!("key-{}", &ADMIN[..8]);
    add_passkey(&auth, ADMIN, "key-second").await;
    let key = signer_key();
    for (key_id, fill) in [(first_key.as_str(), 1), ("key-second", 2)] {
        let answer = auth
            .save_roster_signer(&token(ADMIN), signer_save(key_id, sealed(fill), &key), NOW)
            .await
            .unwrap();
        assert_eq!(answer, json!({ "saved": true }), "{key_id}");
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM wraps WHERE user_id=? AND kind=?")
        .bind(ADMIN)
        .bind(SIGNER_KIND)
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(count, 2);
    // Another account's seed is its own business: the rule is per account.
    let other = auth
        .save_roster_signer(
            &token(OTHER_ADMIN),
            signer_save(
                &format!("key-{}", &OTHER_ADMIN[..8]),
                sealed(4),
                &signer_key(),
            ),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(other, json!({ "saved": true }));
}

/// A stand-in for the host inventory: one host that answered with a proof, owned by the admin
/// and holding `secrets` as the server's host.
struct OneHost {
    /// The host's composite key.
    secret: infraternal_sig::SecretKey,
}

impl OneHost {
    /// The host's record for the admin's account.
    fn record(&self) -> MachineRecord {
        MachineRecord {
            installation_id: InstallationId([9; 16]),
            owner: account(ADMIN),
            identity_key: CompositeKey::from_public(self.secret.public_key()),
            wireguard_key: Some([4; 32]),
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: Vec::new(),
        }
    }
}

impl GenesisInventory for OneHost {
    fn collect(
        &self,
        deployment: infraternal_roster::DeploymentId,
        _host_owner: AccountId,
        reset_server_host: bool,
    ) -> CollectFuture<'_> {
        Box::pin(async move {
            let record = self.record();
            let mut roles = GenesisRoles {
                server_host: Some(record.installation_id),
                ..GenesisRoles::default()
            };
            // A stale `secrets` hint: genesis leaves it out (#1134).
            roles.carry_named(record.installation_id, ["secrets", "relay"]);
            Collected {
                inventory: vec![InventoryEntry {
                    proof: Some(prove_for_cutover(&deployment, &record, &self.secret).unwrap()),
                    record,
                    legacy_fingerprint: None,
                }],
                roles,
                server_host_reset: reset_server_host,
            }
        })
    }
}

/// A fixture with a keeper folder (and no keeper yet) and the one-host inventory.
async fn with_keeper_folder() -> (Auth, infraternal_test_support::SocketTempDir) {
    let mut auth = fixture().await;
    let storage = infraternal_test_support::SocketTempDir::new("genesis").unwrap();
    auth.join_keeper =
        super::super::join_keys::KeeperSlot::opened(storage.path().join("keeper")).await;
    auth.set_genesis_inventory(Arc::new(OneHost {
        secret: infraternal_sig::SecretKey::generate().unwrap(),
    }));
    (auth, storage)
}

/// Start a genesis as `user` and return the decoded offer.
async fn start(auth: &Auth, user: &str) -> GenesisOffer {
    start_at(auth, user, NOW).await
}

/// [`start`] at the Unix second `now`.
async fn start_at(auth: &Auth, user: &str, now: i64) -> GenesisOffer {
    let started = auth.roster_genesis_start(&token(user), now).await.unwrap();
    assert_eq!(started["state"], "needed");
    GenesisOffer::from_bytes(&B64.decode(started["offer"].as_str().unwrap()).unwrap()).unwrap()
}

/// A server restart: the pending start, held in memory only, is gone.
async fn restart(auth: &Auth) {
    *auth.genesis.pending.lock().await = Slot::Empty;
}

/// Join link §9: a second start while one is pending answers `busy` with the seconds until
/// it lapses, for the same admin and for another, and never replaces it: the first offer
/// still finishes.
#[tokio::test]
async fn a_second_start_while_one_is_pending_is_busy() {
    let (auth, _storage) = with_keeper_folder().await;
    let first = start(&auth, ADMIN).await;
    let again = auth
        .roster_genesis_start(&token(ADMIN), NOW + 10)
        .await
        .unwrap();
    assert_eq!(
        again,
        json!({ "state": "busy", "retry_after": super::PENDING_LIFETIME - 10 + 1 })
    );
    let other = auth
        .roster_genesis_start(&token(OTHER_ADMIN), NOW + 10)
        .await
        .unwrap();
    assert_eq!(other["state"], "busy");
    auth.roster_genesis_finish(
        &token(ADMIN),
        GenesisFinish {
            signed: sign(first, ADMIN),
        },
        NOW + 20,
    )
    .await
    .unwrap();
}

/// An expired offer cannot be replaced while its keeper is being installed.
#[tokio::test]
async fn a_second_start_while_finishing_is_busy() {
    let (auth, _storage) = with_keeper_folder().await;
    *auth.genesis.pending.lock().await = Slot::Finishing;
    let other = auth
        .roster_genesis_start(&token(OTHER_ADMIN), NOW + super::PENDING_LIFETIME + 1)
        .await
        .unwrap();
    assert_eq!(other, json!({ "state": "busy", "retry_after": 1 }));
    assert!(matches!(
        *auth.genesis.pending.lock().await,
        Slot::Finishing
    ));
}

/// Once the pending start lapses, a new start is offered again.
#[tokio::test]
async fn a_lapsed_pending_start_lets_a_new_start_in() {
    let (auth, _storage) = with_keeper_folder().await;
    let first = start(&auth, ADMIN).await;
    let later = start_at(&auth, ADMIN, NOW + super::PENDING_LIFETIME + 1).await;
    assert_eq!(later.deployment, first.deployment);
}

/// `user`'s roster signer seed "on the device": the same for every signature of one account, as
/// the wrapped seed is, so a setup account's saved wrap can name its key ([`device_key`]).
fn device_secret(user: &str) -> infraternal_sig::SecretKey {
    infraternal_sig::SecretKey::from_seed_bytes(zeroize::Zeroizing::new(
        [user.as_bytes()[0]; infraternal_sig::SECRET_KEY_BYTES],
    ))
}

/// The base64url public key of [`device_secret`], as a signer wrap carries it.
fn device_key(user: &str) -> String {
    B64.encode(device_secret(user).public_key().to_bytes())
}

/// Sign `offer` on "the device" with `user`'s signer seed and a fresh admin key ID.
fn sign(offer: GenesisOffer, user: &str) -> String {
    let admin = LocalAdminKey::new(
        infraternal_roster::AdminId::random().unwrap(),
        account(user),
        device_secret(user),
    );
    B64.encode(sign_offer(offer, &admin, admin.record()).unwrap().bytes)
}

/// Sign `offer` for `user`'s account with a fresh key no wrap of theirs carries.
fn sign_with_another_key(offer: GenesisOffer, user: &str) -> String {
    let admin = LocalAdminKey::generate(account(user)).unwrap();
    B64.encode(sign_offer(offer, &admin, admin.record()).unwrap().bytes)
}

/// The whole ceremony: an admin starts, the device signs, the server countersigns and installs
/// the keeper at once; roster pages and host feeds serve it, the server's host holds `secrets`
/// and `relay`, and a second start says the roster exists.
#[tokio::test]
async fn an_admin_creates_the_genesis_and_the_keeper_serves_at_once() {
    let (auth, _storage) = with_keeper_folder().await;
    let feed = auth.roster_feed().unwrap();
    assert!(feed.head().await.is_none(), "no roster yet");

    let offer = start(&auth, ADMIN).await;
    assert_eq!(offer.inventory.len(), 1);
    let finished = auth
        .roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, ADMIN),
            },
            NOW,
        )
        .await
        .unwrap();

    let page = auth
        .roster_page(
            &token(MEMBER),
            super::super::roster::RosterRequest { after: None },
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(page["available"], true);
    let genesis = B64.decode(page["genesis"].as_str().unwrap()).unwrap();
    let pin = infraternal_roster::GenesisPin {
        deployment: infraternal_roster::DeploymentId(
            B64.decode(finished["deployment"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
        digest: infraternal_roster::Digest(
            B64.decode(finished["digest"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
    };
    let view = Verifier::from_genesis(&genesis, &pin).unwrap().view();
    let host = view.machine(&InstallationId([9; 16])).unwrap();
    assert_eq!(
        host.tags,
        [HostRole::Relay.tag()],
        "relay only, never secrets (#1134)"
    );
    assert_eq!(view.admins().next().unwrap().account_id, account(ADMIN));

    assert_eq!(feed.head().await.unwrap().generation, 0, "hosts see it too");

    // Every admin gets the "<host> joined" note for the host genesis carried in.
    for admin in [ADMIN, OTHER_ADMIN] {
        let mut tx = auth.pool.begin().await.unwrap();
        let joined = super::super::roster_joined::unread(&mut tx, admin, NOW)
            .await
            .unwrap();
        assert_eq!(joined.len(), 1);
        assert_eq!(
            joined[0].host_id,
            format!("{:032x}", u128::from_be_bytes([9; 16]))
        );
        assert_eq!(joined[0].source, "genesis");
    }
    let again = auth.roster_genesis_start(&token(ADMIN), NOW).await.unwrap();
    assert_eq!(again, json!({ "state": "exists" }));
}

/// Only admins start; only the admin who started finishes, before the offer lapses; a genesis
/// naming another account's admin, or altered after signing, is refused and creates nothing.
#[tokio::test]
async fn only_the_starting_admin_finishes_their_own_genesis() {
    let (auth, _storage) = with_keeper_folder().await;
    assert!(matches!(
        auth.roster_genesis_start(&token(MEMBER), NOW).await,
        Err(Error::Denied)
    ));

    let offer = start(&auth, ADMIN).await;
    let signed = sign(offer.clone(), ADMIN);
    let finish = |signed: String| GenesisFinish { signed };
    assert!(matches!(
        auth.roster_genesis_finish(&token(OTHER_ADMIN), finish(signed.clone()), NOW)
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            finish(signed.clone()),
            NOW + super::PENDING_LIFETIME + 1
        )
        .await,
        Err(Error::Denied)
    ));

    // The device signed for another account: refused, and the offer is spent. (The first
    // start is still pending until it lapses, so this one comes later.)
    let offer = start_at(&auth, ADMIN, NOW + super::PENDING_LIFETIME + 1).await;
    assert!(matches!(
        auth.roster_genesis_finish(&token(ADMIN), finish(sign(offer, OTHER_ADMIN)), NOW)
            .await,
        Err(Error::Invalid)
    ));
    assert!(matches!(
        auth.roster_genesis_finish(&token(ADMIN), finish(signed.clone()), NOW)
            .await,
        Err(Error::Denied)
    ));

    // One flipped byte in the signed bytes.
    let offer = start(&auth, ADMIN).await;
    let mut bytes = B64.decode(sign(offer, ADMIN)).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    assert!(matches!(
        auth.roster_genesis_finish(&token(ADMIN), finish(B64.encode(bytes)), NOW)
            .await,
        Err(Error::Invalid)
    ));
    assert!(auth.join_keeper.get().is_none(), "nothing was created");

    // The second admin may run the ceremony themselves.
    let offer = start(&auth, OTHER_ADMIN).await;
    auth.roster_genesis_finish(&token(OTHER_ADMIN), finish(sign(offer, OTHER_ADMIN)), NOW)
        .await
        .unwrap();
    assert!(auth.join_keeper.get().is_some());
}

/// A server with no keeper folder says genesis is unavailable instead of offering one.
#[tokio::test]
async fn no_keeper_folder_means_no_offer() {
    let auth = fixture().await;
    let started = auth.roster_genesis_start(&token(ADMIN), NOW).await.unwrap();
    assert_eq!(started, json!({ "state": "unavailable" }));
}

/// An inventory whose server host never answered (K1 needs the server's host record).
struct NoServerHost;

impl GenesisInventory for NoServerHost {
    fn collect(
        &self,
        _deployment: infraternal_roster::DeploymentId,
        _host_owner: AccountId,
        _reset_server_host: bool,
    ) -> CollectFuture<'_> {
        Box::pin(async { Collected::default() })
    }
}

/// Without the server's host the start fails loudly instead of offering a genesis without the
/// server's host record; nothing is pending afterwards. The refusal is the
/// K1 gate's own error, so the owner page can say the server's own device isn't answering.
#[tokio::test]
async fn no_server_host_means_no_offer() {
    let mut auth = fixture().await;
    let storage = infraternal_test_support::SocketTempDir::new("genesis").unwrap();
    auth.join_keeper =
        super::super::join_keys::KeeperSlot::opened(storage.path().join("keeper")).await;
    auth.set_genesis_inventory(Arc::new(NoServerHost));
    assert!(matches!(
        auth.roster_genesis_start(&token(ADMIN), NOW).await,
        Err(Error::ServerHostSilent)
    ));
    assert!(matches!(*auth.genesis.pending.lock().await, Slot::Empty));
}

/// A host whose infraternal agent signs genesis proofs for the first deployment it is asked
/// about and refuses every other, restarts included (lane (b), `roster.genesis_proof`).
struct LockingHost {
    /// The host, as [`OneHost`].
    host: OneHost,
    /// The deployment it locked to.
    locked: std::sync::Mutex<Option<infraternal_roster::DeploymentId>>,
}

impl GenesisInventory for LockingHost {
    fn collect(
        &self,
        deployment: infraternal_roster::DeploymentId,
        host_owner: AccountId,
        reset_server_host: bool,
    ) -> CollectFuture<'_> {
        let first = *self.locked.lock().unwrap().get_or_insert(deployment);
        if first == deployment {
            self.host.collect(deployment, host_owner, reset_server_host)
        } else {
            Box::pin(async { Collected::default() })
        }
    }
}

/// A genesis that fails, and one whose pending keeper is lost (a server restart), is retried
/// with the same deployment and keeper, so the server host signs the same statement and the retry
/// succeeds.
#[tokio::test]
async fn a_retried_genesis_keeps_its_deployment() {
    let mut auth = fixture().await;
    let storage = infraternal_test_support::SocketTempDir::new("genesis").unwrap();
    auth.join_keeper =
        super::super::join_keys::KeeperSlot::opened(storage.path().join("keeper")).await;
    auth.set_genesis_inventory(Arc::new(LockingHost {
        host: OneHost {
            secret: infraternal_sig::SecretKey::generate().unwrap(),
        },
        locked: std::sync::Mutex::new(None),
    }));

    // The device signed for another account: refused, and the offer is spent.
    let first = start(&auth, ADMIN).await;
    let deployment = first.deployment;
    let keeper = first.keeper.clone();
    assert!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(first, OTHER_ADMIN)
            },
            NOW
        )
        .await
        .is_err()
    );

    // The retry offers the same deployment, with the host in it.
    let second = start(&auth, ADMIN).await;
    assert_eq!(second.deployment, deployment);
    // The keeper delegation stays too.
    assert_eq!(second.keeper, keeper);
    assert_eq!(second.inventory.len(), 1);

    // A restart forgets the pending keeper; the deployment survives in the database.
    *auth.genesis.pending.lock().await = Slot::Empty;
    let third = start(&auth, ADMIN).await;
    assert_eq!(third.deployment, deployment);
    assert_eq!(third.keeper, keeper);
    let done = auth
        .roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(third, ADMIN),
            },
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(done["deployment"], B64.encode(deployment.0));

    // Done: the kept ID is dropped, so a deliberate re-genesis (owner R1 (a): the keeper folder
    // reset after a recovery) draws a new deployment. Remote hosts re-join by link.
    let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM roster_genesis_deployment")
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(kept, 0);
}

/// The two sides of the kept deployment ID (owner R1 (a)): retries reuse it (see
/// [`a_retried_genesis_keeps_its_deployment`]), but once a genesis finished, a deliberate
/// re-genesis on a reset keeper folder offers a new deployment.
#[tokio::test]
async fn a_regenesis_after_a_keeper_reset_draws_a_new_deployment() {
    let (mut auth, storage) = with_keeper_folder().await;
    let first = start(&auth, ADMIN).await;
    let old = first.deployment;
    auth.roster_genesis_finish(
        &token(ADMIN),
        GenesisFinish {
            signed: sign(first, ADMIN),
        },
        NOW,
    )
    .await
    .unwrap();

    // The deliberate reset: the keeper folder is replaced by an empty one.
    auth.join_keeper =
        super::super::join_keys::KeeperSlot::opened(storage.path().join("keeper-reset")).await;
    let again = start(&auth, ADMIN).await;
    assert_ne!(again.deployment, old);
}

/// A server that stopped after creating the keeper but before dropping the kept ID drops it at
/// the next start, when it opens that keeper, so a later re-genesis cannot reuse it.
#[tokio::test]
async fn a_start_with_a_keeper_drops_a_left_over_deployment() {
    let (mut auth, storage) = with_keeper_folder().await;
    let first = start(&auth, ADMIN).await;
    auth.roster_genesis_finish(
        &token(ADMIN),
        GenesisFinish {
            signed: sign(first, ADMIN),
        },
        NOW,
    )
    .await
    .unwrap();
    // As if the server stopped between creating the keeper and dropping the ID.
    sqlx::query(
        "INSERT INTO roster_genesis_deployment(singleton,deployment,keeper_delegation,keeper_seed,chosen_at)
         VALUES(1,?,?,?,?)",
    )
    .bind([7u8; 32].as_slice())
    .bind([7u8; 16].as_slice())
    .bind([7u8; 64].as_slice())
    .bind(NOW)
    .execute(&auth.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO roster_regenesis_requested(singleton,requested_at) VALUES(1,?)")
        .bind(NOW)
        .execute(&auth.pool)
        .await
        .unwrap();

    auth.join_keeper = Arc::default();
    let auth = auth.with_join_keeper(storage.path().join("keeper")).await;
    assert!(auth.join_keeper.get().is_some(), "the keeper opened");
    assert_eq!(regenesis_markers(&auth).await, 0);
    let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM roster_genesis_deployment")
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(kept, 0);
}

/// A one-host inventory that records every reset it is asked for, and can fail the first one.
struct ResetRecorder {
    /// The host, as [`OneHost`].
    host: OneHost,
    /// `reset_server_host` of every collect, in order.
    asked: std::sync::Mutex<Vec<bool>>,
    /// Whether the next reset fails (the infraternal agent did not answer).
    fail_next: std::sync::atomic::AtomicBool,
}

impl GenesisInventory for ResetRecorder {
    fn collect(
        &self,
        deployment: infraternal_roster::DeploymentId,
        host_owner: AccountId,
        reset_server_host: bool,
    ) -> CollectFuture<'_> {
        self.asked.lock().unwrap().push(reset_server_host);
        let failed = reset_server_host
            && self
                .fail_next
                .swap(false, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            let mut collected = self
                .host
                .collect(deployment, host_owner, reset_server_host)
                .await;
            collected.server_host_reset = reset_server_host && !failed;
            collected
        })
    }
}

/// What `infraternal server roster regenesis` leaves in the database: the marker, and no kept
/// deployment.
async fn mark_regenesis(auth: &Auth) {
    sqlx::query("DELETE FROM roster_genesis_deployment")
        .execute(&auth.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO roster_regenesis_requested(singleton,requested_at) VALUES(1,?)")
        .bind(NOW)
        .execute(&auth.pool)
        .await
        .unwrap();
}

/// Count the records that mark a deliberate re-genesis.
async fn regenesis_markers(auth: &Auth) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM roster_regenesis_requested")
        .fetch_one(&auth.pool)
        .await
        .unwrap()
}

/// Only a marked re-genesis resets the server host, once: the start that draws the new
/// deployment resets it, a retry does not, a reset that failed is tried again, and the finish
/// drops the marker.
#[tokio::test]
async fn a_marked_regenesis_resets_the_server_host_once() {
    let mut auth = fixture().await;
    let storage = infraternal_test_support::SocketTempDir::new("genesis").unwrap();
    auth.join_keeper =
        super::super::join_keys::KeeperSlot::opened(storage.path().join("keeper")).await;
    let recorder = Arc::new(ResetRecorder {
        host: OneHost {
            secret: infraternal_sig::SecretKey::generate().unwrap(),
        },
        asked: std::sync::Mutex::new(Vec::new()),
        fail_next: std::sync::atomic::AtomicBool::new(true),
    });
    auth.set_genesis_inventory(recorder.clone());

    // No marker: an ordinary first genesis never resets.
    let unmarked = start(&auth, ADMIN).await;
    // The operator's command runs with the server stopped: marker set, kept deployment
    // dropped.
    restart(&auth).await;
    mark_regenesis(&auth).await;
    // A proof is available even when the reset fails, but no offer is issued.
    assert!(matches!(
        auth.roster_genesis_start(&token(ADMIN), NOW).await,
        Err(Error::RemoteUnavailable)
    ));
    let reset: i64 = sqlx::query_scalar("SELECT reset_done FROM roster_regenesis_requested")
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(reset, 0);
    let second = start(&auth, ADMIN).await;
    assert_ne!(second.deployment, unmarked.deployment, "a new deployment");
    restart(&auth).await;
    let third = start(&auth, ADMIN).await;
    assert_eq!(third.deployment, second.deployment);
    assert_eq!(*recorder.asked.lock().unwrap(), [false, true, true, false]);

    auth.roster_genesis_finish(
        &token(ADMIN),
        GenesisFinish {
            signed: sign(third, ADMIN),
        },
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(regenesis_markers(&auth).await, 0);
}

// The setup ceremony's genesis (D26 as amended by kayg on 2026-12-12, `setup.rs`): the token is
// spent, and the account made the owner, only in the finish's own transaction.

/// The setup token of [`pending_setup`].
const SETUP_TOKEN: &str = "setup-token-for-the-genesis-tests-000000000";

/// A server whose only account is a pending setup account (with `ADMIN`'s ID, which the test
/// host names as its owner), signed in with a session stamped for the setup, holding a live
/// setup token and, with `wrapped`, a roster signer wrap. It has a keeper folder and one host.
async fn pending_setup(wrapped: bool) -> (Auth, infraternal_test_support::SocketTempDir) {
    pending_setup_with(
        wrapped,
        Arc::new(OneHost {
            secret: infraternal_sig::SecretKey::generate().unwrap(),
        }),
    )
    .await
}

/// [`pending_setup`] with `inventory` standing in for the server's host.
async fn pending_setup_with(
    wrapped: bool,
    inventory: Arc<dyn GenesisInventory>,
) -> (Auth, infraternal_test_support::SocketTempDir) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let mut auth = Auth::new(
        pool.clone(),
        "auth.example.test",
        "https://auth.example.test",
    )
    .await
    .unwrap();
    auth.set_test_http_time(NOW);
    seed_pending_setup(&auth, wrapped).await;
    let storage = infraternal_test_support::SocketTempDir::new("setup-genesis").unwrap();
    auth.join_keeper =
        super::super::join_keys::KeeperSlot::opened(storage.path().join("keeper")).await;
    auth.set_genesis_inventory(inventory);
    (auth, storage)
}

/// A stand-in for the server's host that records the account each collect binds the host to,
/// and otherwise answers as [`OneHost`].
struct AskedFor {
    /// The answering host.
    host: OneHost,
    /// `host_owner` of every collect, in order.
    asked: std::sync::Mutex<Vec<AccountId>>,
}

impl AskedFor {
    /// A recorder in front of a fresh [`OneHost`].
    fn new() -> Arc<Self> {
        Arc::new(Self {
            host: OneHost {
                secret: infraternal_sig::SecretKey::generate().unwrap(),
            },
            asked: std::sync::Mutex::default(),
        })
    }

    /// The accounts asked for so far.
    fn asked(&self) -> Vec<AccountId> {
        self.asked.lock().unwrap().clone()
    }
}

impl GenesisInventory for AskedFor {
    fn collect(
        &self,
        deployment: infraternal_roster::DeploymentId,
        host_owner: AccountId,
        reset_server_host: bool,
    ) -> CollectFuture<'_> {
        self.asked.lock().unwrap().push(host_owner);
        self.host.collect(deployment, host_owner, reset_server_host)
    }
}

/// A stand-in for an offer an earlier setup account kept: the server's host comes back bound to
/// `owner`, whatever account the start asked for.
struct BoundElsewhere {
    /// The answering host.
    host: OneHost,
    /// The account its record names.
    owner: AccountId,
}

impl GenesisInventory for BoundElsewhere {
    fn collect(
        &self,
        deployment: infraternal_roster::DeploymentId,
        host_owner: AccountId,
        reset_server_host: bool,
    ) -> CollectFuture<'_> {
        Box::pin(async move {
            let mut collected = self
                .host
                .collect(deployment, host_owner, reset_server_host)
                .await;
            for entry in &mut collected.inventory {
                entry.record.owner = self.owner;
                entry.proof =
                    Some(prove_for_cutover(&deployment, &entry.record, &self.host.secret).unwrap());
            }
            collected
        })
    }
}

/// A setup finish refuses a genesis whose server host is bound to another account than the one
/// the start asked for: the shape of an offer kept from a setup account the token's rotation
/// removed, which shares the deployment and keeper (narrow review of 34c08f5008, P2). Nothing is
/// spent and no keeper is made.
#[tokio::test]
async fn a_setup_finish_refuses_a_host_bound_to_another_account() {
    let (auth, storage) = pending_setup_with(
        true,
        Arc::new(BoundElsewhere {
            host: OneHost {
                secret: infraternal_sig::SecretKey::generate().unwrap(),
            },
            owner: account(OTHER_ADMIN),
        }),
    )
    .await;
    let offer = start(&auth, ADMIN).await;
    let finished = auth
        .roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, ADMIN),
            },
            NOW,
        )
        .await;
    assert!(
        matches!(finished, Err(Error::Invalid)),
        "a host bound to another account is refused"
    );
    assert!(!storage.path().join("keeper").join("keeper.db").exists());
}

/// The setup's genesis binds the server's host to the calling pending account (jsetup8y,
/// #801): with no owner yet, the start still asks the host, for the caller's own account, and
/// answers an offer. Before, the host was asked only for an owner, never during the setup, and
/// every start answered 503.
#[tokio::test]
async fn a_pending_setup_start_asks_the_host_for_the_calling_account() {
    let inventory = AskedFor::new();
    let (auth, _storage) = pending_setup_with(true, inventory.clone()).await;
    let owners: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE owner=1")
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(owners, 0, "the setup has no owner yet");
    let started = auth
        .roster_genesis_start(&token(ADMIN), NOW)
        .await
        .expect("the pending setup's start gets an offer, not a refusal");
    assert_eq!(started["state"], "needed");
    assert_eq!(
        inventory.asked(),
        vec![account(ADMIN)],
        "the host was asked for the calling pending account"
    );
}

/// A signed-in admin who is not the owner may start a genesis, but the server's host stays
/// bound to the owner, never to the admin who called.
#[tokio::test]
async fn a_signed_in_start_binds_the_host_to_the_owner_not_the_caller() {
    let mut auth = fixture().await;
    let storage = infraternal_test_support::SocketTempDir::new("genesis").unwrap();
    auth.join_keeper =
        super::super::join_keys::KeeperSlot::opened(storage.path().join("keeper")).await;
    let inventory = AskedFor::new();
    auth.set_genesis_inventory(inventory.clone());
    start(&auth, OTHER_ADMIN).await;
    assert_eq!(
        inventory.asked(),
        vec![account(ADMIN)],
        "the host was bound to the owner"
    );
}

/// The database half of [`pending_setup`]: the live token, the pending account, its stamped
/// session, its passkey and, with `wrapped`, its roster signer wrap. A test calls it again
/// after a restart, which purges the pending account, as running the setup command again does.
async fn seed_pending_setup(auth: &Auth, wrapped: bool) {
    let pool = &auth.pool;
    sqlx::query("INSERT INTO setup(singleton,token_hash,expires) VALUES (1,?,?)")
        .bind(hash(SETUP_TOKEN))
        .bind(NOW + super::super::setup::SETUP_TOKEN_LIFE)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users(id,owner,admin,recovery_hash,username,display_name) VALUES (?,0,0,'unused','owner','owner')")
        .bind(ADMIN).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO setup_pending(singleton,user_id,token_hash) VALUES (1,?,?)")
        .bind(ADMIN)
        .bind(hash(SETUP_TOKEN))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,address) VALUES (?,?,'enrollment',?,?,?)")
        .bind(hash(&token(ADMIN))).bind(ADMIN).bind(NOW + 1_000).bind(NOW)
        .bind(super::super::setup::SETUP_ADDRESS).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO passkeys(id,user_id,credential,prf_input) VALUES ('key-setup',?,'{}','fixture-prf-input')")
        .bind(ADMIN)
        .execute(pool)
        .await
        .unwrap();
    if wrapped {
        let saved = auth
            .save_roster_signer(
                &token(ADMIN),
                signer_save("key-setup", sealed(7), &device_key(ADMIN)),
                NOW,
            )
            .await
            .unwrap();
        assert_eq!(
            saved,
            json!({ "saved": true }),
            "the setup account saves its wrap"
        );
    }
}

/// What the setup has spent and made: whether the token is still stored, how many owners
/// exist, whether the pending row is still there, and whether a keeper serves.
async fn setup_state(auth: &Auth) -> (bool, i64, bool, bool) {
    let token: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM setup)")
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    let owners: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE owner=1")
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    let pending: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM setup_pending)")
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    (token, owners, pending, auth.join_keeper.get().is_some())
}

/// A failed genesis leaves the token live, nobody owner and no keeper; a retry with the same
/// token then finishes, and only that finish spends the token, in the same transaction that
/// makes the account the owner, gives it the owner's defaults and lets its session sign in.
#[tokio::test]
async fn the_setup_token_is_spent_only_by_the_genesis_finish() {
    let (auth, storage) = pending_setup(true).await;
    let consumed = auth.subscribe_setup_consumed();
    assert!(matches!(
        auth.session(&token(ADMIN), NOW).await,
        Err(Error::Denied)
    ));

    // A genesis signed for another account fails: nothing is spent or made.
    let offer = start(&auth, ADMIN).await;
    assert!(matches!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, OTHER_ADMIN)
            },
            NOW
        )
        .await,
        Err(Error::Invalid)
    ));
    assert_eq!(setup_state(&auth).await, (true, 0, true, false));
    assert!(!storage.path().join("keeper").join("keeper.db").exists());
    assert!(!consumed.has_changed().unwrap());

    // The retry with the same token finishes the setup.
    let offer = start(&auth, ADMIN).await;
    auth.roster_genesis_finish(
        &token(ADMIN),
        GenesisFinish {
            signed: sign(offer, ADMIN),
        },
        NOW + 1,
    )
    .await
    .unwrap();
    assert_eq!(setup_state(&auth).await, (false, 1, false, true));
    let session = auth.session(&token(ADMIN), NOW + 1).await.unwrap();
    assert!(session.owner, "the setup session is the owner's now");
    let ca: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_administrators WHERE user_id=? AND active=1")
            .bind(ADMIN)
            .fetch_one(&auth.pool)
            .await
            .unwrap();
    assert_eq!(ca, 1);
    let defaults: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_rules WHERE subject=?")
        .bind(ADMIN)
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(defaults, 1);
    assert!(
        consumed.has_changed().unwrap(),
        "the setup socket is told to close"
    );
}

/// A token that expired (or was replaced) before the finish spends nothing: the finish is
/// refused, no keeper is left on disk and nobody is the owner. The transaction's own check
/// refuses too when the token goes between the caller check and the finish.
#[tokio::test]
async fn a_finish_after_the_token_went_spends_nothing() {
    let (auth, storage) = pending_setup(true).await;
    let offer = start(&auth, ADMIN).await;
    sqlx::query("UPDATE setup SET expires=?")
        .bind(NOW)
        .execute(&auth.pool)
        .await
        .unwrap();
    assert!(matches!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, ADMIN)
            },
            NOW + 1
        )
        .await,
        Err(Error::Denied)
    ));
    assert_eq!(setup_state(&auth).await, (true, 0, true, false));
    assert!(!storage.path().join("keeper").join("keeper.db").exists());

    let mut tx = auth.pool.begin().await.unwrap();
    assert!(matches!(
        super::super::setup::finish_setup_tx(&mut tx, ADMIN, &device_key(ADMIN), NOW + 1).await,
        Err(Error::SetupUnfinished)
    ));
    drop(tx);
    assert_eq!(setup_state(&auth).await, (true, 0, true, false));
}

/// The folders a keeper folder `folder` was moved aside to.
fn set_aside_folders(folder: &std::path::Path) -> Vec<std::path::PathBuf> {
    let prefix = format!(
        "{}.unfinished-",
        folder.file_name().unwrap().to_str().unwrap()
    );
    std::fs::read_dir(folder.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix))
        })
        .collect()
}

/// A server killed after writing the keeper folder and before the finish commits leaves a
/// keeper no committed record speaks for. The restart, finding no owner, moves the folder
/// aside unopened (nothing deleted), and the next setup (a new token and account: the restart
/// purged the old) finishes with no manual fix (#801 JSETUP review P2-1, orch ruling).
#[tokio::test]
async fn a_setup_killed_before_its_commit_finishes_after_a_restart() {
    let (mut auth, storage) = pending_setup(true).await;
    let folder = storage.path().join("keeper");
    let offer = start(&auth, ADMIN).await;
    super::crash::arm();
    assert!(matches!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, ADMIN)
            },
            NOW
        )
        .await,
        Err(Error::RemoteUnavailable)
    ));
    assert!(
        folder.join("keeper.db").exists(),
        "the crash left the folder"
    );
    assert_eq!(setup_state(&auth).await, (true, 0, true, false));

    // The restart: the folder is moved aside, not served; the setup is reset.
    restart(&auth).await;
    auth.join_keeper = Arc::default();
    let auth = auth.with_join_keeper(folder.clone()).await;
    auth.reset_setup_on_start().await.unwrap();
    assert_eq!(setup_state(&auth).await, (false, 0, false, false));
    assert!(!folder.exists());
    let aside = set_aside_folders(&folder);
    assert_eq!(aside.len(), 1);
    assert!(aside[0].join("keeper.key").exists(), "nothing is deleted");

    // The setup command runs again, and this setup finishes.
    seed_pending_setup(&auth, true).await;
    let offer = start(&auth, ADMIN).await;
    auth.roster_genesis_finish(
        &token(ADMIN),
        GenesisFinish {
            signed: sign(offer, ADMIN),
        },
        NOW + 1,
    )
    .await
    .unwrap();
    assert_eq!(setup_state(&auth).await, (false, 1, false, true));
    assert!(auth.session(&token(ADMIN), NOW + 1).await.unwrap().owner);
}

/// A crash leaves the folder in the same process too (no restart, the next start of the same
/// setup): the genesis start moves it aside while no account is the owner, and the retry
/// finishes.
#[tokio::test]
async fn a_genesis_start_with_no_owner_moves_a_left_keeper_aside() {
    let (auth, storage) = pending_setup(true).await;
    let folder = storage.path().join("keeper");
    let offer = start(&auth, ADMIN).await;
    super::crash::arm();
    assert!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, ADMIN)
            },
            NOW
        )
        .await
        .is_err()
    );
    let offer = start(&auth, ADMIN).await;
    assert_eq!(set_aside_folders(&folder).len(), 1);
    auth.roster_genesis_finish(
        &token(ADMIN),
        GenesisFinish {
            signed: sign(offer, ADMIN),
        },
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(setup_state(&auth).await, (false, 1, false, true));
}

/// Once a genesis committed, nothing moves or replaces its keeper: a normal restart serves it
/// and a start answers `exists`. Even a server that failed to serve it (a slot that only names
/// the folder) and offers a different genesis is refused by the folder, which keeps the
/// committed genesis and stays where it is.
#[tokio::test]
async fn a_different_genesis_after_a_committed_one_is_refused() {
    let (mut auth, storage) = pending_setup(true).await;
    let folder = storage.path().join("keeper");
    let offer = start(&auth, ADMIN).await;
    let first = auth
        .roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, ADMIN),
            },
            NOW,
        )
        .await
        .unwrap();

    // A normal restart serves the committed keeper.
    restart(&auth).await;
    auth.join_keeper = Arc::default();
    let mut auth = auth.with_join_keeper(folder.clone()).await;
    assert!(auth.join_keeper.get().is_some());
    assert_eq!(set_aside_folders(&folder), Vec::<std::path::PathBuf>::new());
    let started = auth
        .roster_genesis_start(&token(ADMIN), NOW + 1)
        .await
        .unwrap();
    assert_eq!(started["state"], "exists");

    // A slot that names the folder but does not serve its keeper.
    auth.join_keeper = Arc::default();
    let pin = || {
        infraternal_roster::keeper::Keeper::open(&folder)
            .unwrap()
            .genesis_pin()
            .unwrap()
    };
    let before = pin();
    assert_eq!(
        before.deployment.0.to_vec(),
        B64.decode(first["deployment"].as_str().unwrap()).unwrap()
    );
    auth.join_keeper = super::super::join_keys::KeeperSlot::naming(folder.clone());
    let offer = start(&auth, ADMIN).await;
    assert_ne!(
        offer.deployment, before.deployment,
        "a fresh deployment is drawn"
    );
    assert!(matches!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, ADMIN)
            },
            NOW + 1
        )
        .await,
        Err(Error::RemoteUnavailable)
    ));
    assert_eq!(pin(), before, "the committed genesis is unchanged");
    assert!(set_aside_folders(&folder).is_empty(), "nothing was moved");
}

/// The genesis admin key must be the key the account's signer wrap carries (JSIGNER r6 review
/// P3-E): a genesis signed with another seed (a replanned page, a second tab) is refused and
/// nothing is spent; the same setup then finishes with the wrapped seed.
#[tokio::test]
async fn a_setup_genesis_signed_by_another_key_than_the_wrap_is_refused() {
    let (auth, storage) = pending_setup(true).await;
    let offer = start(&auth, ADMIN).await;
    assert!(matches!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign_with_another_key(offer, ADMIN)
            },
            NOW
        )
        .await,
        Err(Error::Denied)
    ));
    assert_eq!(setup_state(&auth).await, (true, 0, true, false));
    assert!(!storage.path().join("keeper").join("keeper.db").exists());

    let offer = start(&auth, ADMIN).await;
    auth.roster_genesis_finish(
        &token(ADMIN),
        GenesisFinish {
            signed: sign(offer, ADMIN),
        },
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(setup_state(&auth).await, (false, 1, false, true));
}

/// The setup account must hold a saved roster signer wrap: a genesis signed with a seed the
/// server never stored is refused, and nothing is spent (#801 JSIGNER r4 P2-1, second guard).
#[tokio::test]
async fn a_setup_finish_without_a_saved_signer_wrap_is_refused() {
    let (auth, storage) = pending_setup(false).await;
    let offer = start(&auth, ADMIN).await;
    assert!(matches!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, ADMIN)
            },
            NOW
        )
        .await,
        Err(Error::Denied)
    ));
    assert_eq!(setup_state(&auth).await, (true, 0, true, false));
    assert!(!storage.path().join("keeper").join("keeper.db").exists());
}

/// The keeper refuses a second genesis for its deployment: once a keeper serves, a finish
/// for a fresh offer (as a replayed or forged pending start would give) is refused and the
/// keeper's genesis is unchanged. Only `infraternal server roster regenesis` moves it aside.
#[tokio::test]
async fn the_keeper_refuses_a_second_genesis() {
    let (auth, _storage) = with_keeper_folder().await;
    let offer = start(&auth, ADMIN).await;
    let first = auth
        .roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer.clone(), ADMIN),
            },
            NOW,
        )
        .await
        .unwrap();
    // A second pending start, put back by hand: the server would never offer one now.
    *auth.genesis.pending.lock().await = Slot::Pending(Box::new(super::Pending {
        user: ADMIN.to_owned(),
        deployment: offer.deployment,
        keeper: Box::new(infraternal_roster::RoleKey::generate().unwrap()),
        host_owner: account(ADMIN),
        expires: NOW + super::PENDING_LIFETIME,
    }));
    assert!(matches!(
        auth.roster_genesis_finish(
            &token(ADMIN),
            GenesisFinish {
                signed: sign(offer, ADMIN)
            },
            NOW
        )
        .await,
        Err(Error::Denied)
    ));
    let page = auth
        .roster_page(
            &token(ADMIN),
            super::super::roster::RosterRequest { after: None },
            NOW,
        )
        .await
        .unwrap();
    let genesis = B64.decode(page["genesis"].as_str().unwrap()).unwrap();
    let pin = infraternal_roster::GenesisPin {
        deployment: infraternal_roster::DeploymentId(
            B64.decode(first["deployment"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
        digest: infraternal_roster::Digest(
            B64.decode(first["digest"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
    };
    Verifier::from_genesis(&genesis, &pin).expect("the first genesis still serves");
}
