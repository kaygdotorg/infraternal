//! Random capabilities, hashed storage and bounded off-executor Argon2 recovery checks.
use super::{B64, Engine, Error, Result};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use sha2::{Digest, Sha256};

pub(crate) fn random() -> String {
    B64.encode(rand::random::<[u8; 32]>())
}
pub(crate) fn hash(value: &str) -> String {
    B64.encode(Sha256::digest(value.as_bytes()))
}
/// Domain-separated public session label. It is neither the bearer nor its database lookup hash.
pub(crate) fn session_incarnation(token: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"infraternal/layout/session-incarnation/v1\0");
    digest.update(token.as_bytes());
    B64.encode(digest.finalize())
}
pub(super) fn prf_salt(user: Option<&str>) -> String {
    // Stored v1/v2 envelopes keep their original input; never relabel ciphertext.
    let context = user.map_or_else(
        || "infraternal/keywrap/prf/v1".to_owned(),
        |user| format!("infraternal/keywrap/prf/v2|{user}"),
    );
    B64.encode(Sha256::digest(context.as_bytes()))
}
/// Stable public input [D108]: credential PRF secrets remain distinct; envelope AAD is unchanged.
pub(super) fn constant_prf_input() -> String {
    B64.encode(Sha256::digest(b"infraternal/keywrap/prf/v3"))
}
/// The Argon2 work budget of one [`super::Auth`]: how many recovery hashes and checks may run at once.
///
/// Capacity is account and version independent, and running out of it is retryable: callers get
/// [`Error::Throttled`] (429), never a credential denial. Only independent verifier material is admitted.
///
/// The budget lives in the `Auth` value, and every clone of that value shares it. A server process
/// builds exactly one `Auth` (`runtime::serve`) and clones it into every router and task, so the
/// whole process still has [`KdfBudget::SLOTS`] hashes in flight at most, the same limit the old
/// process-wide semaphore gave. A second `Auth` (only tests build one) gets its own slots, so tests
/// no longer queue behind each other for this budget (#798).
#[derive(Clone)]
pub(crate) struct KdfBudget {
    /// Admission for production hashing and checks; a full budget refuses instead of queueing.
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    /// Test fixtures hash one at a time per budget, so one production slot always stays free.
    #[cfg(test)]
    fixtures: std::sync::Arc<tokio::sync::Semaphore>,
}

impl KdfBudget {
    /// Concurrent Argon2 runs one `Auth` admits. Each run costs about 19 MiB and one blocking thread.
    pub(crate) const SLOTS: usize = 2;

    /// A fresh, empty budget. Called once per [`super::Auth::new`].
    pub(super) fn new() -> Self {
        Self {
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(Self::SLOTS)),
            #[cfg(test)]
            fixtures: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    /// Free slots right now (tests only), to prove the limit and which values share it.
    #[cfg(test)]
    pub(crate) fn available(&self) -> usize {
        self.slots.available_permits()
    }

    /// Take every slot until the returned permit drops (tests only), to model a busy server.
    #[cfg(test)]
    pub(crate) async fn exhaust(&self) -> tokio::sync::OwnedSemaphorePermit {
        let slots = u32::try_from(Self::SLOTS).unwrap();
        self.slots.clone().acquire_many_owned(slots).await.unwrap()
    }

    /// Hash a new recovery verifier, or refuse with [`Error::Throttled`] when the budget is full.
    pub(super) async fn recovery_hash(&self, words: String) -> Result<String> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Throttled)?;
        hash_with_permit(words, permit).await
    }

    /// Fixtures wait for bounded work rather than turning scheduler contention into
    /// a credential failure. Production admission above deliberately remains retryable.
    #[cfg(test)]
    pub(super) async fn recovery_hash_fixture(&self, words: String) -> Result<String> {
        // Parallel fixture creation must leave one production verifier slot free;
        // otherwise a recovery test can receive 429 before reaching its pause hook.
        let _fixture = self.fixtures.acquire().await.map_err(|_| Error::Invalid)?;
        let permit = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::Invalid)?;
        hash_with_permit(words, permit).await
    }

    /// Check a legacy 24-word phrase against its stored hash (test fixtures for old accounts only).
    #[cfg(test)]
    pub(super) async fn verify_recovery(&self, words: String, stored: String) -> Result<()> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Throttled)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, &words)
                .map_err(|_| Error::Denied)?;
            if mnemonic.word_count() != 24 {
                return Err(Error::Denied);
            }
            let hash = PasswordHash::new(&stored).map_err(|_| Error::Denied)?;
            Argon2::default()
                .verify_password(mnemonic.to_string().as_bytes(), &hash)
                .map_err(|_| Error::Denied)
        })
        .await
        .map_err(|_| Error::Denied)?
    }

    /// Verify the domain-separated browser authentication secret, never a mnemonic or wrap key.
    pub(super) async fn verify_secret(&self, secret: String, stored: String) -> Result<()> {
        valid_secret(&secret)?;
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Throttled)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let hash = PasswordHash::new(&stored).map_err(|_| Error::Denied)?;
            Argon2::default()
                .verify_password(secret.as_bytes(), &hash)
                .map_err(|_| Error::Denied)
        })
        .await
        .map_err(|_| Error::Denied)?
    }
}

/// Hash an admitted verifier off the async executor with a fresh 128-bit salt.
async fn hash_with_permit(
    words: String,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<String> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let salt = rand::random::<[u8; 16]>();
        Argon2::default()
            .hash_password_with_salt(words.as_bytes(), &salt)
            .map(|hash: PasswordHash| hash.to_string())
            .map_err(|_| Error::Invalid)
    })
    .await
    .map_err(|_| Error::Invalid)?
}

pub(super) fn valid_secret(secret: &str) -> Result<()> {
    let bytes = B64.decode(secret).map_err(|_| Error::Denied)?;
    if bytes.len() != 32 || B64.encode(bytes) != secret {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Checks that existing recovery verifier hashes remain usable.
#[cfg(test)]
mod verifier_tests {
    use super::*;
    /// A full budget answers 429 for both checks and new hashes, never a credential denial.
    #[tokio::test]
    async fn recovery_capacity_denial_is_not_a_legacy_credential_signal() {
        let budget = KdfBudget::new();
        let secret = B64.encode(rand::random::<[u8; 32]>());
        let stored = budget.recovery_hash(secret.clone()).await.unwrap();
        let _slots = budget.exhaust().await;
        // A 401 makes an explicitly selected older-key browser try phrase migration.
        // Server capacity is independent of account/version and must be retryable 429.
        assert!(matches!(
            budget.verify_secret(secret.clone(), stored).await,
            Err(Error::Throttled)
        ));
        assert!(matches!(
            budget.recovery_hash(secret).await,
            Err(Error::Throttled)
        ));
    }

    /// Fixtures queue for a slot while production callers on the same budget are refused.
    #[tokio::test]
    async fn fixture_waits_while_production_hashing_refuses_capacity() {
        let budget = KdfBudget::new();
        let slots = budget.exhaust().await;
        let fixture_budget = budget.clone();
        let mut fixture =
            tokio::spawn(async move { fixture_budget.recovery_hash_fixture(random()).await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut fixture)
                .await
                .is_err()
        );
        assert!(matches!(
            budget.recovery_hash(random()).await,
            Err(Error::Throttled)
        ));
        drop(slots);
        assert!(fixture.await.unwrap().is_ok());
    }

    /// Previously persisted 0.5 PHC verifiers remain valid after the library upgrade.
    #[tokio::test]
    async fn legacy_phc_verifier_accepts_only_its_original_secret() {
        let budget = KdfBudget::new();
        // Public all-zero bytes and a public salt exercise persistence without real credentials.
        let stored = "$argon2id$v=19$m=19456,t=2,p=1$cHVibGljIHRlc3Qgc2FsdA$RJzrBDHss/p8ABiDXO8jxIfUSvRAPW1Hdm9yclCypDE".to_owned();
        assert!(
            budget
                .verify_secret(B64.encode([0u8; 32]), stored.clone())
                .await
                .is_ok()
        );
        assert!(matches!(
            budget.verify_secret(B64.encode([1u8; 32]), stored).await,
            Err(Error::Denied)
        ));
    }

    /// A hash verifies its own secret only, and a non-canonical secret is refused before hashing.
    #[tokio::test]
    async fn browser_secret_hashing_is_canonical_and_bounded() {
        let budget = KdfBudget::new();
        let secret = B64.encode(rand::random::<[u8; 32]>());
        let stored = budget.recovery_hash(secret.clone()).await.unwrap();
        assert!(budget.verify_secret(secret, stored.clone()).await.is_ok());
        assert!(
            budget
                .verify_secret(B64.encode(rand::random::<[u8; 32]>()), stored.clone())
                .await
                .is_err()
        );
        assert!(
            budget
                .verify_secret("not-a-secret".into(), stored)
                .await
                .is_err()
        );
    }

    /// Build an `Auth` on a private in-memory database, as a test server would.
    async fn auth() -> super::super::Auth {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        super::super::Auth::new(pool, "auth.example.test", "https://auth.example.test")
            .await
            .unwrap()
    }

    /// The production limit is unchanged: one `Auth` has two slots, and every clone of it (the
    /// server clones its single `Auth` into each router and task) draws from those same two.
    #[tokio::test]
    async fn one_auth_and_its_clones_share_two_argon_slots() {
        let auth = auth().await;
        assert_eq!(KdfBudget::SLOTS, 2);
        assert_eq!(auth.kdf.available(), 2);
        let clone = auth.clone();
        let busy = clone.kdf.exhaust().await;
        assert_eq!(auth.kdf.available(), 0);
        assert!(matches!(
            auth.kdf.recovery_hash(random()).await,
            Err(Error::Throttled)
        ));
        assert!(matches!(
            auth.kdf.verify_secret(random(), "unused".into()).await,
            Err(Error::Throttled)
        ));
        drop(busy);
        assert_eq!(auth.kdf.available(), 2);
        assert!(auth.kdf.recovery_hash(random()).await.is_ok());
    }

    /// Two separate `Auth` values never share slots: a full budget in one leaves the other whole.
    #[tokio::test]
    async fn two_auth_instances_do_not_share_argon_slots() {
        let first = auth().await;
        let second = auth().await;
        let _busy = first.kdf.exhaust().await;
        assert_eq!(first.kdf.available(), 0);
        assert_eq!(second.kdf.available(), 2);
        assert!(matches!(
            first.kdf.recovery_hash(random()).await,
            Err(Error::Throttled)
        ));
        let secret = random();
        let stored = second.kdf.recovery_hash(secret.clone()).await.unwrap();
        assert!(second.kdf.verify_secret(secret, stored).await.is_ok());
    }
}
