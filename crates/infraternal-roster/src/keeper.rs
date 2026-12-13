//! The roster keeper: orders roster changes and counts setup uses.
//!
//! Owner choice Q1 a (2026-12-05): the keeper is a built-in role of the
//! infraternal server. It runs in the server process by default, with its
//! own small key and its own database, and it holds no admin power.
//!
//! What it does:
//!
//! - **Ordering.** [`Keeper::order`] commits at most one child per parent.
//!   It checks a proposal approved by an admin, by a person for their own
//!   host, or by a host for its own key rotation, against the head, countersigns it, and stores it in one
//!   durable transaction. A proposal for an old parent loses the
//!   compare-and-swap ([`KeeperError::Conflict`]) and the approver signs a
//!   new proposal on the new head. A retry of a committed proposal
//!   returns its exact receipt.
//! - **Setup uses.** [`Keeper::claim_setup_use`] checks a join key's bearer
//!   secret against the committed policy, the machine's possession proof,
//!   and its own trusted clock, then commits the use count and the machine
//!   in one transaction keyed by (policy ID, request ID). A retry with the
//!   same record returns the same receipt; another record under that request
//!   ID is refused. No use is ever given back: a lost reply cannot spend a
//!   second use, and removing a machine does not restore one.
//!
//! What it cannot do: sign an admin change, add a machine outside a
//! committed setup policy's scope, or change a committed generation. Every
//! peer checks the keeper's work with the same rules
//! ([`crate::Verifier::offer`]).
//!
//! **Fail closed.** The keeper refuses writes ([`KeeperError::Unproven`])
//! when it cannot show that its state continued from its last committed
//! head:
//!
//! - after each commit it replaces a small continuity record (`keeper.head`)
//!   next to the database; on open, the database head must equal that record
//!   (or be exactly one commit ahead of it, the crash window between the two
//!   writes). A database restored from an older backup is behind the record
//!   and stays read-only;
//! - [`Keeper::observe`] takes any change seen in gossip. A change this
//!   keeper's key ordered that its database does not hold proves a rollback
//!   or a second writer: the keeper halts for good (the halt is stored, so a
//!   restart does not clear it). Recovery is an explicit admin action:
//!   [`Keeper::recover`] with a [`KeeperRecovery`] an admin signed for the
//!   head the keeper resumes from (#763 F11).
//!
//! - after an admin replaces the keeper delegation, this keeper refuses
//!   every write ([`KeeperError::Replaced`]): its key no longer orders
//!   changes peers accept. Committed receipts stay readable.
//!
//! - after a restart with machines in the roster, the keeper waits for peers
//!   ([`Continuity::AwaitingPeers`], #763 J1828f). A disk or VM snapshot
//!   restores the database and the continuity record together, and a cloned
//!   VM copies both, so its own files cannot show that it is behind. Live
//!   peers can: they hold the newest head it signed. Writes are refused with
//!   the retryable [`KeeperError::AwaitingPeers`] until [`PEER_QUORUM`]
//!   members (or every member, when there are fewer) report exactly its head
//!   through [`Keeper::peer_head`], no member reports a higher or conflicting
//!   head, and both have held for [`PEER_SETTLE`]. A blocking report outlives
//!   its peer's link by [`PEER_BLOCK_GRACE`] only, so a member that claims a
//!   higher head and leaves delays the keeper but cannot stop it. A higher head makes the
//!   caller fetch that peer's changes and pass them to [`Keeper::observe`],
//!   which halts on proof. With no peer reachable, an admin's
//!   [`Keeper::recover`] for the keeper's own head ends the wait.
//!
//! Why two peers and a settle window, not the first peer: every commit is
//! gossiped to live peers and every reconnect fetches the roster, so the
//! hosts that were online until the restore hold the true head and
//! reconnect within seconds. A stale peer at an older generation is one that
//! stayed offline through every lost change. One such peer reconnecting
//! first would confirm a rolled-back head at once; two of them would have
//! to arrive before any up-to-date peer, and the window gives the
//! up-to-date hosts time to report. A majority is not required: offline
//! laptops and removed-on-idle machines would block joins after every
//! restart. What no head check can catch: a clone made at the true head
//! confirms like the original. Peers that see both keepers' children halt
//! on the fork ([`crate::Verifier::offer`]).
//!
//! Setup claims also need trustworthy time: a [`TrustedClock`] that reports
//! no trusted time, or a time below the stored high-water mark, refuses the
//! claim. There is no automatic failover and one writer per deployment.
//!
//! **Host key rotations** (operation 16, U5 #801) carry the host's own
//! `accepted_at`. The keeper refuses one more than
//! [`ROTATION_CLOCK_SKEW_SECS`] from its trusted clock
//! ([`KeeperError::RotationClock`]), and a second rotation of one host less
//! than [`ROTATION_MIN_INTERVAL_SECS`] after the previous one's
//! `accepted_at` ([`KeeperError::RotationTooSoon`]), so a stolen key cannot
//! rotate the real host out in a loop. Peers cannot check either limit (they
//! have no trusted clock), so the keeper is where they hold. The previous
//! rotation times come from the keeper's own committed chain, read again on
//! every open, so a restart never resets the limit and no extra table is
//! needed. A recovery (operation 14) is limited by neither.
//!
//! **One process.** The keeper holds an exclusive lock on `keeper.lock` in
//! its directory for its whole life. A second keeper on the same directory,
//! in this or another process, is refused with [`KeeperError::Busy`]
//! (#763 F6), so the continuity record and its temporary file have one
//! writer.
//!
//! The keeper is a library in slice 1: the server will open it once a
//! genesis exists. It runs no timer and no background task: the settle
//! window is checked when a peer reports and when a write arrives.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::fsutil::{create_private_dir, private_file, sync_dir, write_atomic};
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::apply::{check_change, check_order};
use crate::build::RoleKey;
use crate::error::RosterError;
use crate::gossip::HeadTuple;
use crate::host_statement::{self, Body, Statement};
use crate::ids::{DelegationId, Digest, InstallationId, PolicyId, RequestId};
use crate::object::{
    Approver, Delta, GenesisPin, Header, ObjectType, OfflineSetupRemoval, Operation, RawSignature,
    SetupClaimOp, claim_statement, contexts, verify_with,
};
use crate::record::MachineRecord;
use crate::roles::{
    HostRole, ROTATE_HOST_KEY_OP, ROTATION_CLOCK_SKEW_SECS, ROTATION_MIN_INTERVAL_SECS, SetHostTags,
};
use crate::setup::SetupSecret;
use crate::state::RosterState;
use crate::verify::{Offer, Verifier};

/// True when a peer's reported head is not the keeper's `head` and is not
/// behind it: a higher generation or a same-generation fork. Such a report
/// blocks confirmation after a restart.
fn blocks(reported: &HeadTuple, head: &HeadTuple) -> bool {
    reported != head && reported.generation >= head.generation
}

/// Halt reason for an admin-signed change built on a head the keeper lacks.
const ADMIN_SAW_OTHER_HEAD: &str =
    "an admin signed a change on a roster head this keeper does not hold";

/// Schema version of the keeper database. There are no migrations (owner,
/// 2026-12-02): a different version is refused.
const SCHEMA_VERSION: i64 = 4;

/// Upper bound on the private server projection attached to a setup claim.
const MAX_SETUP_PROJECTION_BYTES: usize = 4 * 1024;

/// The keeper's source of trustworthy wall time and uninterrupted elapsed time.
pub trait TrustedClock {
    /// Current Unix time in seconds, or `None` when the time is not
    /// trustworthy (for example after a reboot without a time source).
    fn now(&self) -> Option<u64>;

    /// Monotonic time used for offline intervals. Wall clock jumps cannot shorten an interval.
    fn monotonic_now(&self) -> Instant {
        Instant::now()
    }
}

/// Whether the keeper may write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Continuity {
    /// The database continues from the last committed head.
    Proven,
    /// Continuity is not shown; writes are refused, reads still work.
    Unproven(&'static str),
    /// A rollback or second writer was proven; writes stop for good.
    Halted(&'static str),
    /// The files continue, but the keeper restarted with machines in its
    /// roster and live peers have not confirmed its head yet. Writes wait;
    /// reads, receipt retries and existing machines keep working.
    AwaitingPeers,
}

/// Why the keeper refused a request.
#[derive(Debug, thiserror::Error)]
pub enum KeeperError {
    /// Continuity is not proven; nothing is written.
    #[error("roster keeper continuity is not proven: {0}")]
    Unproven(&'static str),
    /// The keeper restarted and waits for live peers to confirm its head.
    /// Nothing is written; retry in a few seconds.
    #[error("roster keeper is waiting for peers to confirm its head")]
    AwaitingPeers,
    /// The keeper halted after proof of a rollback or second writer.
    #[error("roster keeper halted: {0}")]
    Halted(&'static str),
    /// The roster names another keeper delegation or key: this keeper was
    /// replaced and never orders again. Its committed receipts stay
    /// readable.
    #[error("this roster keeper was replaced and no longer orders changes")]
    Replaced,
    /// The proposal's parent is not the head. Sign again on this head.
    #[error("roster head moved; propose again on the current head")]
    Conflict {
        /// The current head.
        head: HeadTuple,
    },
    /// The change breaks a roster rule.
    #[error(transparent)]
    Refused(#[from] RosterError),
    /// The keeper has no trustworthy time.
    #[error("roster keeper clock is not trustworthy")]
    ClockUntrusted,
    /// The clock is below a time already used.
    #[error("roster keeper clock went back")]
    ClockWentBack,
    /// No active setup policy has this ID (unknown, revoked or cancelled).
    #[error("join key is not active")]
    UnknownPolicy,
    /// The bearer secret does not match the policy.
    #[error("join key secret does not match")]
    WrongSecret,
    /// The machine's possession proof does not verify.
    #[error("machine possession proof does not verify")]
    BadProof,
    /// The request ID was already used with another record.
    #[error("request ID already used with other machine keys")]
    RequestReused,
    /// The keeper's database failed.
    #[error("roster keeper database failed: {0}")]
    Database(#[from] rusqlite::Error),
    /// A keeper file operation failed.
    #[error("roster keeper file failed: {0}")]
    Io(#[from] io::Error),
    /// Another keeper holds this directory's lock.
    #[error("another roster keeper has this directory open")]
    Busy,
    /// The key file is missing, malformed or readable by others.
    #[error("roster keeper key refused: {0}")]
    Key(&'static str),
    /// This keeper database was written with another schema.
    #[error("unsupported roster keeper schema version {0}")]
    UnsupportedSchema(i64),
    /// A host key rotation's `accepted_at` is more than
    /// [`ROTATION_CLOCK_SKEW_SECS`] from the keeper's trusted clock. The
    /// host fixes its clock and proposes again.
    #[error("host key rotation time is more than 300 s from the roster keeper's clock")]
    RotationClock,
    /// The host already rotated its keys within
    /// [`ROTATION_MIN_INTERVAL_SECS`]. A host that lost its key uses a
    /// recovery instead, which this limit does not cover.
    #[error("this host rotated its keys less than a day ago; it may rotate again at {next_at}")]
    RotationTooSoon {
        /// Unix seconds from which the next rotation of this host is
        /// accepted.
        next_at: u64,
    },
    /// A generation at or below the head has no stored change ([`Keeper::head_at`]). The
    /// keeper keeps every committed change, so this means the database lost rows.
    #[error("roster keeper has no stored change at generation {0}")]
    MissingGeneration(u64),
}

/// The committed change returned to the requester and gossiped to peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Generation the change produced.
    pub generation: u64,
    /// Its generation ID.
    pub digest: Digest,
    /// The exact change bytes, keeper countersignature included.
    pub change: Vec<u8>,
}

/// An admitted setup claim and the original server projection, if supplied.
pub struct SetupProjectionReceipt {
    /// Signed roster change that proves the admission.
    pub receipt: Receipt,
    /// Bounded server metadata stored with the claim to recover its app projection.
    pub projection: Option<Vec<u8>>,
}

/// Claim data written atomically with the signed admission.
struct ClaimJournal<'a> {
    /// The verified claim whose policy and request index the receipt.
    claim: &'a SetupClaim,
    /// The canonical record used for exact retry checks.
    record: &'a [u8],
    /// The original server projection, when supplied.
    projection: Option<&'a [u8]>,
}

/// One setup claim as an installer submits it (with the bearer secret
/// passed separately).
#[derive(Debug, Clone)]
pub struct SetupClaim {
    /// The join key's policy.
    pub policy_id: PolicyId,
    /// The installer's request ID; retries reuse it.
    pub request_id: RequestId,
    /// The record the machine asks to be admitted with.
    pub record: MachineRecord,
    /// The machine's signature over [`claim_statement`].
    pub proof: RawSignature,
}

/// An admin's signed confirmation of the head an Unproven or Halted keeper
/// resumes from. See [`Keeper::recover`].
///
/// The admin checks the head against an independent source (another
/// admin device or peers' pins) before signing. The signature covers
/// [`recovery_statement`] under [`contexts::KEEPER_RECOVERY`], so it cannot
/// be replayed as any other roster signature, for another keeper, or for
/// another head.
#[derive(Debug, Clone)]
pub struct KeeperRecovery {
    /// The admin key that signed; it must be live at `head`.
    pub admin_id: crate::ids::AdminId,
    /// The keeper delegation that resumes.
    pub keeper_id: DelegationId,
    /// The confirmed head.
    pub head: HeadTuple,
    /// The admin's signature over [`recovery_statement`].
    pub signature: RawSignature,
}

impl KeeperRecovery {
    /// Sign a recovery for `keeper_id` at `head` with an admin key.
    ///
    /// # Errors
    ///
    /// The signer's error (locked, cancelled, failed).
    pub fn sign(
        admin: &dyn crate::admin::AdminSigner,
        keeper_id: DelegationId,
        head: HeadTuple,
    ) -> Result<Self, crate::admin::SignError> {
        let statement = recovery_statement(&keeper_id, &head);
        Ok(Self {
            admin_id: admin.admin_id(),
            keeper_id,
            head,
            signature: admin.sign(contexts::KEEPER_RECOVERY, &statement.0)?,
        })
    }
}

/// The digest an admin signs to recover a keeper: deployment, keeper
/// delegation ID, head generation and head digest.
#[must_use]
pub fn recovery_statement(keeper_id: &DelegationId, head: &HeadTuple) -> Digest {
    Digest::of(
        crate::object::domains::KEEPER_RECOVERY,
        &[
            &head.deployment.0,
            &keeper_id.0,
            &head.generation.to_be_bytes(),
            &head.digest.0,
        ],
    )
}

/// How many members must confirm the keeper's head after a restart (or
/// every member, when the roster has fewer). See the module docs for why
/// two.
pub const PEER_QUORUM: usize = 2;

/// How long the quorum must hold, with no member reporting a higher or
/// conflicting head, before the keeper writes again after a restart.
pub const PEER_SETTLE: Duration = Duration::from_secs(5);

/// How long a member that reported a higher or conflicting head keeps
/// blocking confirmation after its last link closed.
///
/// Long enough for an up-to-date peer that dropped mid-fetch to reconnect
/// (every reconnect reports its head again) or for other up-to-date peers to
/// report; short enough that one member that claims a higher head and
/// leaves cannot keep the keeper waiting for good (#763 REVIEW-K re-review).
/// A bare head claim is unsigned, so it buys a delay, never a halt.
pub const PEER_BLOCK_GRACE: Duration = Duration::from_secs(30);

/// The roster keeper for one deployment.
pub struct Keeper {
    /// The keeper directory (database, key, continuity record).
    dir: PathBuf,
    /// The keeper database.
    db: Connection,
    /// The keeper's role key.
    key: RoleKey,
    /// Public half of `key`, compared with the roster's keeper delegation.
    public: crate::record::CompositeKey,
    /// Verified state at the committed head.
    verifier: Verifier,
    /// Whether writes are allowed.
    continuity: Continuity,
    /// Open `keeper.lock`, holding the exclusive lock until drop.
    _lock: File,
    /// Offline observations live only until restart or authenticated reconnection.
    ///
    /// They are not persisted on purpose (#763 J1828f): "offline" means the
    /// keeper saw the machine go quiet while it ran. During server downtime a
    /// healthy machine cannot connect either, so counting downtime would
    /// remove healthy machines after any outage longer than their window,
    /// and the monotonic clock does not survive a reboot. A restart starts a
    /// full window again ([`Keeper::begin_setup_presence`]): a removal comes
    /// at most one window later per restart and never early.
    offline: HashMap<InstallationId, OfflineObservation>,
    /// The last head each live peer reported while the keeper waits after a
    /// restart. Only members of the keeper's roster count.
    peers: HashMap<InstallationId, HeadTuple>,
    /// When each blocking member in `peers` closed its last link. Its report
    /// expires [`PEER_BLOCK_GRACE`] later.
    departed: HashMap<InstallationId, Instant>,
    /// When a member last reported a head while the keeper waited. A
    /// confirmation never counts from before it arrived.
    last_report: Option<Instant>,
    /// When the current unbroken quorum of confirmations began.
    confirmed_since: Option<Instant>,
    /// The `accepted_at` of each host's newest committed key rotation, for
    /// [`ROTATION_MIN_INTERVAL_SECS`]. Derived from the committed chain on
    /// open and after a recovery, and kept in step by each commit, so it is
    /// exactly as durable as the changes themselves.
    rotations: HashMap<InstallationId, u64>,
}

/// One observation from the server's trusted roster link lifecycle.
struct OfflineObservation {
    /// Wall time for the signed audit record.
    since: Option<u64>,
    /// Earliest monotonic time at which removal may be attempted.
    deadline: Instant,
}

impl Keeper {
    /// Create a keeper directory for a newly signed genesis.
    ///
    /// The genesis must name `key` as its keeper. The directory must not
    /// already hold a keeper.
    ///
    /// # Errors
    ///
    /// [`KeeperError::Refused`] when genesis does not verify or names
    /// another keeper, or a file or database error.
    pub fn create(
        dir: impl Into<PathBuf>,
        genesis: &[u8],
        pin: &GenesisPin,
        key: RoleKey,
    ) -> Result<Self, KeeperError> {
        let dir = dir.into();
        create_private_dir(&dir)?;
        let lock = lock_dir(&dir)?;
        if dir.join("keeper.db").exists() || dir.join("keeper.key").exists() {
            return Err(KeeperError::Key("keeper directory is already in use"));
        }
        let verifier = Verifier::from_genesis(genesis, pin)?;
        let public = crate::record::CompositeKey::from_public(key.secret.public_key());
        if !is_current_keeper(&verifier.view(), &key, &public) {
            return Err(RosterError::Signature("genesis names another keeper").into());
        }
        write_key(&dir, &key)?;
        let db = open_db(&dir)?;
        db.execute(
            "INSERT INTO meta (name, value) VALUES ('genesis', ?1), ('genesis_digest', ?2), ('deployment', ?3)",
            params![genesis, &pin.digest.0[..], &pin.deployment.0[..]],
        )?;
        let keeper = Self {
            dir,
            db,
            key,
            public,
            verifier,
            continuity: Continuity::Proven,
            _lock: lock,
            offline: HashMap::new(),
            peers: HashMap::new(),
            departed: HashMap::new(),
            last_report: None,
            confirmed_since: None,
            rotations: HashMap::new(),
        };
        keeper.write_continuity()?;
        Ok(keeper)
    }

    /// Move the keeper folder `dir` to `aside`, holding its lock while it
    /// moves, and say whether there was a folder to move.
    ///
    /// For a server that knows from its own records that no genesis was
    /// ever committed for this folder: a crash between writing the folder
    /// and committing the genesis, or a `create` that failed part way,
    /// leaves one that would refuse every later genesis. Nothing is
    /// deleted; the folder keeps its name under `aside` for a person to
    /// inspect. A keeper this or another process holds open is never moved.
    ///
    /// # Errors
    ///
    /// [`KeeperError::Busy`] while a keeper holds the folder, a file error,
    /// or [`KeeperError::Key`] when `aside` already exists.
    pub fn set_aside(dir: &Path, aside: &Path) -> Result<bool, KeeperError> {
        if !dir.try_exists()? {
            return Ok(false);
        }
        let _lock = lock_dir(dir)?;
        if aside.try_exists()? {
            return Err(KeeperError::Key("the place to move the keeper to is taken"));
        }
        fs::rename(dir, aside)?;
        if let Some(parent) = aside.parent() {
            sync_dir(parent)?;
        }
        Ok(true)
    }

    /// Open an existing keeper, replay its chain and check continuity.
    ///
    /// With machines in the roster the keeper opens
    /// [`Continuity::AwaitingPeers`] and writes once peers confirm its head
    /// ([`Keeper::peer_head`]).
    ///
    /// # Errors
    ///
    /// A file, key or database error, or [`KeeperError::Refused`] when the
    /// stored chain does not verify. A continuity problem does not fail the
    /// open: the keeper opens read-only and [`Keeper::continuity`] says why.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, KeeperError> {
        let dir = dir.into();
        if !dir.is_dir() {
            return Err(KeeperError::Key("keeper directory is missing"));
        }
        let lock = lock_dir(&dir)?;
        let key = read_key(&dir)?;
        let db = open_db(&dir)?;
        let genesis: Vec<u8> =
            meta(&db, "genesis")?.ok_or(KeeperError::Key("keeper has no genesis"))?;
        let pin = read_genesis_pin(&db)?;
        let mut verifier = Verifier::from_genesis(&genesis, &pin)?;
        let mut rotations = HashMap::new();
        {
            let mut stmt = db.prepare("SELECT bytes FROM changes ORDER BY generation")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let bytes: Vec<u8> = row.get(0)?;
                if verifier.offer(&bytes)? != Offer::Applied {
                    return Err(RosterError::Refused("keeper chain is not contiguous").into());
                }
                note_rotation(&mut rotations, &bytes);
            }
        }
        let public = crate::record::CompositeKey::from_public(key.secret.public_key());
        let mut keeper = Self {
            dir,
            db,
            key,
            public,
            verifier,
            continuity: Continuity::Proven,
            _lock: lock,
            offline: HashMap::new(),
            peers: HashMap::new(),
            departed: HashMap::new(),
            last_report: None,
            confirmed_since: None,
            rotations,
        };
        keeper.continuity = keeper.check_continuity()?;
        // Its own files cannot show a snapshot restore or a clone; live
        // peers confirm the head first. A roster without machines has no
        // peer to ask (accepted: a snapshot older than the first machine).
        if keeper.continuity == Continuity::Proven && keeper.view().machine_count() > 0 {
            keeper.continuity = Continuity::AwaitingPeers;
        }
        Ok(keeper)
    }

    /// Whether the keeper may write, and why not.
    #[must_use]
    pub fn continuity(&self) -> &Continuity {
        &self.continuity
    }

    /// The committed head.
    #[must_use]
    pub fn head(&self) -> HeadTuple {
        self.verifier.head()
    }

    /// The head digest the roster had at `generation`, for any generation up to the committed
    /// head: the genesis digest at 0, otherwise the digest of the change committed at that
    /// generation. `None` means `generation` is past the head (a future generation).
    ///
    /// The server's first-anchor relay (#897 FA3) uses it to check a browser anchor record from
    /// an approver that may be several generations behind: its `head` must equal the head this
    /// keeper had at the record's generation. It costs one primary-key read on `changes` (or on
    /// `meta` at generation 0); no replay and no schema change. It reads only rows the keeper
    /// never deletes, so it answers while writes are refused too ([`Continuity`]).
    ///
    /// # Errors
    ///
    /// A database error, or [`KeeperError::MissingGeneration`] when a generation at or below
    /// the head has no stored change. That cannot happen while every committed change is kept;
    /// a pruned `changes` table would refuse every approver behind the head.
    pub fn head_at(&self, generation: u64) -> Result<Option<Digest>, KeeperError> {
        if generation > self.head().generation {
            return Ok(None);
        }
        if generation == 0 {
            let digest = meta(&self.db, "genesis_digest")?
                .ok_or(KeeperError::Key("keeper has no genesis digest"))?;
            return Ok(Some(Digest(fixed(&digest)?)));
        }
        // At or below the head, so it fits: the head generation came from an i64 row.
        let key =
            i64::try_from(generation).map_err(|_| KeeperError::MissingGeneration(generation))?;
        let digest: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT digest FROM changes WHERE generation = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        let digest = digest.ok_or(KeeperError::MissingGeneration(generation))?;
        Ok(Some(Digest(fixed(&digest)?)))
    }

    /// The verified state at the committed head.
    #[must_use]
    pub fn view(&self) -> Arc<RosterState> {
        self.verifier.view()
    }

    /// Take the head an authenticated peer reported and say what gossip
    /// does next.
    ///
    /// Call it for every head a machine sends on its verified roster link
    /// (on connect and after a commit). While the keeper waits after a
    /// restart, a member's report counts towards confirmation, and a higher
    /// or conflicting one blocks it. For [`crate::Next::RequestSuffix`] and
    /// [`crate::Next::Conflict`], fetch the peer's changes for the keeper's
    /// head ([`crate::Verifier::changes_for_peer`] with [`Keeper::head`]),
    /// which include the sibling on a fork, and pass each to
    /// [`Keeper::observe`]. A bare head claim never halts the keeper, and a
    /// head from a machine outside its roster never confirms it.
    pub fn peer_head(
        &mut self,
        peer: InstallationId,
        head: HeadTuple,
        clock: &dyn TrustedClock,
    ) -> crate::gossip::Next {
        let next = crate::gossip::compare(&self.head(), &head);
        if self.continuity == Continuity::AwaitingPeers
            && next != crate::gossip::Next::ForeignDeployment
            && self.view().machine(&peer).is_some()
        {
            let now = clock.monotonic_now();
            self.peers.insert(peer, head);
            self.departed.remove(&peer);
            self.last_report = Some(now);
            self.settle(now);
        }
        next
    }

    /// Forget a peer's report when its last verified link closes.
    ///
    /// A report of a higher or conflicting head stays for
    /// [`PEER_BLOCK_GRACE`]: that peer showed the keeper may be behind, and
    /// leaving before the caller fetched its changes must not let stale
    /// peers confirm a rolled-back head at once. A newer report from the
    /// same peer or [`Keeper::recover`] clears it sooner, and
    /// [`Keeper::observe`] halts on fetched proof. After the grace the
    /// unproven claim expires, so a member that claims a higher head and
    /// leaves cannot keep the keeper waiting for good. The settle window
    /// restarts only when the remaining reports no longer make a quorum, so
    /// ordinary churn among extra confirmers does not delay the keeper
    /// (#763 REVIEW-K).
    pub fn peer_gone(&mut self, peer: InstallationId, clock: &dyn TrustedClock) {
        let now = clock.monotonic_now();
        let head = self.head();
        match self.peers.get(&peer) {
            Some(reported) if blocks(reported, &head) => {
                self.departed.entry(peer).or_insert(now);
            }
            Some(_) => {
                self.peers.remove(&peer);
            }
            None => {}
        }
        self.settle(now);
    }

    /// Drop the reports of blocking members that left more than
    /// [`PEER_BLOCK_GRACE`] before `now`, and return when the last of them
    /// expired: the earliest the remaining reports could make a quorum.
    fn expire_departed(&mut self, now: Instant) -> Option<Instant> {
        let peers = &mut self.peers;
        let mut expired = None;
        self.departed.retain(|id, gone| {
            let until = *gone + PEER_BLOCK_GRACE;
            if now < until {
                return true;
            }
            peers.remove(id);
            expired = expired.max(Some(until));
            false
        });
        expired
    }

    /// True when enough member reports confirm the head and none is ahead or
    /// forked: the condition the settle window measures.
    fn quorum_holds(&self) -> bool {
        let view = self.view();
        let head = view.head_tuple();
        let mut confirmed = 0;
        for (id, reported) in &self.peers {
            if view.machine(id).is_none() {
                continue;
            }
            if *reported == head {
                confirmed += 1;
            } else if blocks(reported, &head) {
                return false;
            }
        }
        confirmed >= PEER_QUORUM.min(view.machine_count())
    }

    /// Move from [`Continuity::AwaitingPeers`] to Proven once enough members
    /// confirmed the head, none is ahead or forked, and that has held for
    /// [`PEER_SETTLE`] up to `now`.
    fn settle(&mut self, now: Instant) {
        if self.continuity != Continuity::AwaitingPeers {
            return;
        }
        let expired = self.expire_departed(now);
        if !self.quorum_holds() {
            self.confirmed_since = None;
            return;
        }
        // A blocker that expired between calls stopped blocking when its
        // grace ended, not when this call noticed: the settle window counts
        // from then (or from the newest report, if later), so an expiry
        // costs no extra PEER_SETTLE (#763 REVIEW-K).
        let start = expired.map_or(now, |until| until.max(self.last_report.unwrap_or(until)));
        let since = *self.confirmed_since.get_or_insert(start);
        if now.saturating_duration_since(since) >= PEER_SETTLE {
            self.continuity = Continuity::Proven;
            self.peers.clear();
            self.departed.clear();
            self.confirmed_since = None;
        }
    }

    /// The keeper's delegation ID.
    #[must_use]
    pub fn delegation_id(&self) -> DelegationId {
        self.key.delegation_id
    }

    /// Order a proposal approved by an admin, a person or, for its own key
    /// rotation, a host (a [`Delta`] without the keeper signature) and
    /// commit it.
    ///
    /// A key replacement for a setup host that is being watched as offline
    /// starts its offline window again: the reinstalled host gets a full
    /// window to connect with its new key before the old install's timer
    /// could retire it.
    ///
    /// `clock` supplies the monotonic time that ends the settle window
    /// after a restart ([`PEER_SETTLE`]). Its wall time is used only for a
    /// host key rotation, which needs it trusted (see the module docs).
    ///
    /// # Errors
    ///
    /// [`KeeperError::Conflict`] when the head moved,
    /// [`KeeperError::Refused`] for a rule violation,
    /// [`KeeperError::ClockUntrusted`], [`KeeperError::RotationClock`] or
    /// [`KeeperError::RotationTooSoon`] for a rotation outside its limits,
    /// or a continuity, database or file error.
    pub fn order(
        &mut self,
        proposal: &[u8],
        clock: &dyn TrustedClock,
    ) -> Result<Receipt, KeeperError> {
        self.order_with_report(proposal, clock, None)
    }

    /// Order a proposal with the signed capability report named by a role addition.
    /// The report is evidence to the keeper and is not part of the ordered roster wire.
    ///
    /// # Errors
    /// The same ordering errors as [`Self::order`], or refusal when capability evidence
    /// is missing, names another parent or host, or does not approve every added role.
    pub fn order_with_report(
        &mut self,
        proposal: &[u8],
        clock: &dyn TrustedClock,
        signed_report: Option<&[u8]>,
    ) -> Result<Receipt, KeeperError> {
        let mut delta = Delta::from_bytes(proposal).map_err(RosterError::from)?;
        if !delta.op.needs_approver() {
            return Err(
                RosterError::Refused("setup changes require their scoped keeper method").into(),
            );
        }
        if delta.keeper_sig.is_some() {
            return Err(RosterError::Refused("proposal is already ordered").into());
        }
        let digest = delta.digest();
        if let Some(receipt) = self.receipt_by_digest(&digest)? {
            return Ok(receipt);
        }
        // An admin proposal built on a head this keeper lacks proves it is
        // behind: halt rather than answer a plain conflict. The proposal is
        // unordered, so it proves only its parent (generation - 1) exists;
        // its own generation was never committed anywhere, and a floor there
        // would refuse recovery to the real head for good (#763 REVIEW-K).
        if self.admin_saw_other_head(&delta, &digest) {
            self.halt_at(
                delta.header.generation.saturating_sub(1),
                ADMIN_SAW_OTHER_HEAD,
            )?;
            return Err(KeeperError::Halted(ADMIN_SAW_OTHER_HEAD));
        }
        self.check_writable(clock.monotonic_now())?;
        if delta.header.parent != self.verifier.view().head() {
            return Err(KeeperError::Conflict { head: self.head() });
        }
        {
            let state = self.verifier.view();
            check_change(&state, &delta, &digest)?;
            match &delta.op {
                Operation::RotateHostKey(rotation) => {
                    self.check_rotation_limits(rotation, clock)?;
                }
                Operation::SetHostTags(set) => check_capability_report(&state, set, signed_report)?,
                _ => {}
            }
        }
        let receipt = self.commit(&mut delta, digest, None)?;
        if let Operation::ReplaceMachineKey(replacement) = &delta.op
            && self.offline.remove(&replacement.installation_id).is_some()
        {
            self.observe_setup_offline(replacement.installation_id, clock)?;
        }
        Ok(receipt)
    }

    /// Refuse a host key rotation whose `accepted_at` is off the keeper's
    /// trusted clock by more than [`ROTATION_CLOCK_SKEW_SECS`], or that
    /// comes less than [`ROTATION_MIN_INTERVAL_SECS`] after this host's
    /// previous committed rotation.
    fn check_rotation_limits(
        &self,
        rotation: &crate::roles::HostKeyRotation,
        clock: &dyn TrustedClock,
    ) -> Result<(), KeeperError> {
        let now = clock.now().ok_or(KeeperError::ClockUntrusted)?;
        if now.abs_diff(rotation.accepted_at) > ROTATION_CLOCK_SKEW_SECS {
            return Err(KeeperError::RotationClock);
        }
        let next_at = self.rotation_not_before(&rotation.installation_id);
        if rotation.accepted_at < next_at {
            return Err(KeeperError::RotationTooSoon { next_at });
        }
        Ok(())
    }

    /// Earliest allowed timestamp for an installation's next rotation. This
    /// lets a host skip a premature proposal. Ordering still checks the limit.
    #[must_use]
    pub fn rotation_not_before(&self, installation: &InstallationId) -> u64 {
        self.rotations.get(installation).map_or(0, |previous| {
            previous.saturating_add(ROTATION_MIN_INTERVAL_SECS)
        })
    }

    /// Begin an offline window after the last verified link and watched terminal close.
    /// A repeated close leaves an existing observation in place.
    ///
    /// # Errors
    ///
    /// The monotonic clock cannot represent the deadline.
    pub fn observe_setup_offline(
        &mut self,
        installation: InstallationId,
        clock: &dyn TrustedClock,
    ) -> Result<(), KeeperError> {
        let view = self.view();
        let Some(admission) = view.offline_admissions.get(&installation) else {
            return Ok(());
        };
        if let std::collections::hash_map::Entry::Vacant(entry) = self.offline.entry(installation) {
            let since = clock.now().filter(|now| *now >= admission.admitted_at);
            let window = Duration::from_secs(u64::from(admission.offline_seconds.get()));
            let deadline = clock
                .monotonic_now()
                .checked_add(window)
                .ok_or(KeeperError::ClockUntrusted)?;
            entry.insert(OfflineObservation { since, deadline });
        }
        Ok(())
    }

    /// Cancel removal when a verified link opens or a terminal counts as online.
    pub fn observe_setup_online(&mut self, installation: InstallationId) {
        self.offline.remove(&installation);
    }

    /// Begin full offline windows once the server starts tracking roster links after a restart.
    ///
    /// # Errors
    ///
    /// The clock cannot establish a new offline window.
    pub fn begin_setup_presence(
        &mut self,
        online: &HashSet<InstallationId>,
        clock: &dyn TrustedClock,
    ) -> Result<(), KeeperError> {
        let view = self.view();
        self.offline.clear();
        for id in view.offline_admissions.keys() {
            if !online.contains(id) {
                self.observe_setup_offline(*id, clock)?;
            }
        }
        Ok(())
    }

    /// The next wakeup for the server, or none when every ephemeral machine is online.
    #[must_use]
    pub fn next_setup_removal(&self) -> Option<(Instant, PolicyId, InstallationId)> {
        let view = self.view();
        self.offline
            .iter()
            .filter_map(|(id, offline)| {
                let admission = view.offline_admissions.get(id)?;
                Some((offline.deadline, admission.policy_id, *id))
            })
            .min()
    }

    /// Attempt one due removal. If wall time lags, wait out its shortfall.
    /// An untrusted clock or another refusal defers the observation and leaves
    /// the next deadline available to the server.
    ///
    /// # Errors
    ///
    /// A storage, continuity or other keeper error. Retry at the new deadline.
    pub fn process_due_setup_removal(
        &mut self,
        clock: &dyn TrustedClock,
    ) -> Result<bool, KeeperError> {
        let instant = clock.monotonic_now();
        let Some((_, policy, id)) = self
            .next_setup_removal()
            .filter(|(deadline, _, _)| *deadline <= instant)
        else {
            return Ok(false);
        };
        let result = self.wall_shortfall(id, clock).and_then(|shortfall| {
            if shortfall.is_zero() {
                self.remove_offline_setup_machine(policy, id, clock)
                    .map(|_| true)
            } else {
                self.defer_setup_removal(id, instant, shortfall);
                Ok(false)
            }
        });
        match result {
            Ok(committed) => Ok(committed),
            Err(error) => {
                self.defer_setup_removal(id, instant, Duration::from_mins(1));
                match error {
                    KeeperError::ClockUntrusted
                    | KeeperError::ClockWentBack
                    | KeeperError::AwaitingPeers
                    | KeeperError::Refused(_) => Ok(false),
                    other => Err(other),
                }
            }
        }
    }

    /// Establish the first trustworthy wall sample or measure the remaining wall interval.
    fn wall_shortfall(
        &mut self,
        id: InstallationId,
        clock: &dyn TrustedClock,
    ) -> Result<Duration, KeeperError> {
        let wall = clock.now().ok_or(KeeperError::ClockUntrusted)?;
        let view = self.view();
        let admission = view
            .offline_admissions
            .get(&id)
            .ok_or(RosterError::Refused("missing offline admission"))?;
        let floor = self.time_high_water()?.max(view.last_accepted_at());
        let observation = self
            .offline
            .get_mut(&id)
            .ok_or(RosterError::Refused("missing offline observation"))?;
        let since = *observation
            .since
            .get_or_insert(wall.max(admission.admitted_at));
        let due = since
            .saturating_add(u64::from(admission.offline_seconds.get()))
            .max(floor);
        Ok(Duration::from_secs(due.saturating_sub(wall)))
    }

    /// Reschedule an offline machine without discarding its original observation.
    fn defer_setup_removal(&mut self, id: InstallationId, now: Instant, delay: Duration) {
        if let Some(observation) = self.offline.get_mut(&id) {
            observation.deadline = now
                .checked_add(delay)
                .unwrap_or(now + Duration::from_mins(1));
        }
    }

    /// Order the offline removal and return its durable audit receipt.
    /// Exact repeats return the same receipt for the server's Inbox projection.
    ///
    /// # Errors
    ///
    /// The installation is outside this policy, is online, or has been offline too briefly.
    /// Clock, continuity, database and file errors can also refuse the write.
    pub fn remove_offline_setup_machine(
        &mut self,
        policy_id: PolicyId,
        installation_id: InstallationId,
        clock: &dyn TrustedClock,
    ) -> Result<Receipt, KeeperError> {
        let committed: Option<i64> = self
            .db
            .query_row(
                "SELECT generation FROM setup_removals WHERE installation_id=?1 AND policy_id=?2",
                params![installation_id.0.as_slice(), policy_id.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(generation) = committed {
            return self
                .receipt_by_generation(generation)?
                .ok_or(KeeperError::Key("setup removal row without its change"));
        }
        self.check_writable(clock.monotonic_now())?;
        let view = self.view();
        if view
            .offline_admissions
            .get(&installation_id)
            .is_none_or(|admission| admission.policy_id != policy_id)
        {
            return Err(RosterError::Refused(
                "host has no offline removal permission under this policy",
            )
            .into());
        }
        let offline = self
            .offline
            .get(&installation_id)
            .filter(|observation| clock.monotonic_now() >= observation.deadline)
            .ok_or(RosterError::Refused("setup offline window has not elapsed"))?;
        let now = clock.now().ok_or(KeeperError::ClockUntrusted)?;
        if now < self.time_high_water()? || now < view.last_accepted_at() {
            return Err(KeeperError::ClockWentBack);
        }
        let mut delta = Delta {
            header: Header {
                deployment: view.deployment(),
                generation: view.generation().saturating_add(1),
                parent: view.head(),
                object_type: ObjectType::Delta,
            },
            op: Operation::RemoveOfflineSetupMachine(OfflineSetupRemoval {
                policy_id,
                installation_id,
                offline_since: offline.since.ok_or(KeeperError::ClockUntrusted)?,
                removed_at: now,
            }),
            approver: None,
            keeper_id: self.key.delegation_id,
            subject_sig: None,
            approver_sig: None,
            keeper_sig: None,
        };
        let digest = delta.digest();
        check_change(&view, &delta, &digest)?;
        drop(view);
        self.commit(&mut delta, digest, None)
    }

    /// Commit one setup use for a join key. Receipt recovery also requires
    /// the active policy's bearer and the machine proof.
    ///
    /// # Errors
    ///
    /// [`KeeperError::UnknownPolicy`], [`KeeperError::WrongSecret`],
    /// [`KeeperError::BadProof`], [`KeeperError::RequestReused`], clock
    /// errors, [`KeeperError::Refused`] for a scope, window, limit or key
    /// rule, or a continuity, database or file error.
    pub fn claim_setup_use(
        &mut self,
        claim: &SetupClaim,
        secret: &SetupSecret,
        clock: &dyn TrustedClock,
    ) -> Result<Receipt, KeeperError> {
        self.claim_setup(claim, secret, clock, None)
            .map(|stored| stored.receipt)
    }

    /// Commit a setup use together with its private server projection.
    /// An authenticated retry returns the original projection.
    ///
    /// # Errors
    ///
    /// The projection is too large or the keeper refuses the claim.
    pub fn claim_setup_use_with_projection(
        &mut self,
        claim: &SetupClaim,
        secret: &SetupSecret,
        clock: &dyn TrustedClock,
        projection: Vec<u8>,
    ) -> Result<SetupProjectionReceipt, KeeperError> {
        if projection.len() > MAX_SETUP_PROJECTION_BYTES {
            return Err(RosterError::OverLimit("setup projection").into());
        }
        self.claim_setup(claim, secret, clock, Some(projection))
    }

    /// Authenticate a claim and journal its original projection with the ordered change.
    fn claim_setup(
        &mut self,
        claim: &SetupClaim,
        secret: &SetupSecret,
        clock: &dyn TrustedClock,
        projection: Option<Vec<u8>>,
    ) -> Result<SetupProjectionReceipt, KeeperError> {
        let view = self.verifier.view();
        let policy = view
            .policy(&claim.policy_id)
            .ok_or(KeeperError::UnknownPolicy)?;
        if !secret.matches(&claim.policy_id, &policy.policy.secret_commitment) {
            return Err(KeeperError::WrongSecret);
        }
        let record_bytes = claim.record.to_bytes();
        let existing: Option<(Vec<u8>, i64, Option<Vec<u8>>)> = self
            .db
            .query_row(
                "SELECT record,generation,projection FROM claims WHERE policy_id = ?1 AND request_id = ?2",
                params![&claim.policy_id.0[..], &claim.request_id.0[..]],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if existing
            .as_ref()
            .is_some_and(|(stored, _, _)| stored != &record_bytes)
        {
            return Err(KeeperError::RequestReused);
        }
        let statement = claim_statement(
            &view.deployment(),
            &claim.policy_id,
            &claim.request_id,
            &claim.record,
        );
        verify_with(
            &claim.record.identity_key,
            contexts::CLAIM,
            &statement.0,
            &claim.proof,
            "claim",
        )
        .map_err(|_| KeeperError::BadProof)?;
        if let Some((_, generation, projection)) = existing {
            let receipt = self
                .receipt_by_generation(generation)?
                .ok_or(KeeperError::Key("claim row without its change"))?;
            return Ok(SetupProjectionReceipt {
                receipt,
                projection,
            });
        }
        self.check_writable(clock.monotonic_now())?;
        let now = clock.now().ok_or(KeeperError::ClockUntrusted)?;
        let high_water = self.time_high_water()?;
        if now < high_water || now < view.last_accepted_at() {
            return Err(KeeperError::ClockWentBack);
        }
        let deadline = policy.deadline();
        if now >= deadline {
            // Remember the boundary once. A rollback must not revive an expired key.
            if deadline > high_water {
                set_time_high_water(&self.db, deadline)?;
            }
            return Err(RosterError::Refused("setup claim outside the policy window").into());
        }
        let mut delta = Delta {
            header: Header {
                deployment: view.deployment(),
                generation: view.generation().saturating_add(1),
                parent: view.head(),
                object_type: ObjectType::Delta,
            },
            op: Operation::ClaimSetupUse(SetupClaimOp {
                policy_id: claim.policy_id,
                request_id: claim.request_id,
                use_number: policy.uses.saturating_add(1),
                accepted_at: now,
                record: claim.record.clone(),
            }),
            approver: None,
            keeper_id: self.key.delegation_id,
            subject_sig: Some(claim.proof.clone()),
            approver_sig: None,
            keeper_sig: None,
        };
        let digest = delta.digest();
        check_change(&view, &delta, &digest)?;
        drop(view);
        let receipt = self.commit(
            &mut delta,
            digest,
            Some(ClaimJournal {
                claim,
                record: &record_bytes,
                projection: projection.as_deref(),
            }),
        )?;
        Ok(SetupProjectionReceipt {
            receipt,
            projection,
        })
    }

    /// Changes after `generation`, oldest first, for a peer catching up.
    /// The keeper keeps its full chain, so any peer can catch up from it.
    ///
    /// # Errors
    ///
    /// A database error.
    pub fn changes_after(&self, generation: u64) -> Result<Vec<Vec<u8>>, KeeperError> {
        let mut stmt = self
            .db
            .prepare("SELECT bytes FROM changes WHERE generation > ?1 ORDER BY generation")?;
        let rows = stmt.query_map([i64::try_from(generation).unwrap_or(i64::MAX)], |row| {
            row.get(0)
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Up to `limit` changes after `generation`, oldest first: one page for a peer that pages
    /// through the chain (a browser catching up through the server, #580). A short page means
    /// the peer reached the head.
    ///
    /// # Errors
    ///
    /// A database error.
    pub fn changes_page(&self, generation: u64, limit: u32) -> Result<Vec<Vec<u8>>, KeeperError> {
        let mut stmt = self.db.prepare(
            "SELECT bytes FROM changes WHERE generation > ?1 ORDER BY generation LIMIT ?2",
        )?;
        let after = i64::try_from(generation).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![after, limit], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The signed genesis this keeper started from. A peer with only the genesis pin (a fresh
    /// browser) verifies it, then the changes after it.
    ///
    /// # Errors
    ///
    /// A database error, or a keeper directory without its genesis.
    pub fn genesis(&self) -> Result<Vec<u8>, KeeperError> {
        meta(&self.db, "genesis")?.ok_or(KeeperError::Key("keeper has no genesis"))
    }

    /// The generation-zero pin stored with this keeper's signed genesis.
    ///
    /// # Errors
    /// Missing or malformed metadata, or a database read failure.
    pub fn genesis_pin(&self) -> Result<GenesisPin, KeeperError> {
        read_genesis_pin(&self.db)
    }

    /// The next page of committed offline removals, ordered by generation.
    /// The server uses the last projected generation to recover after a crash.
    ///
    /// # Errors
    ///
    /// A database error or malformed stored digest.
    pub fn setup_removals_after(&self, generation: u64) -> Result<Vec<Receipt>, KeeperError> {
        let mut statement = self.db.prepare(
            "SELECT c.generation,c.digest,c.bytes FROM setup_removals r
             JOIN changes c ON c.generation=r.generation
             WHERE r.generation>?1 ORDER BY r.generation LIMIT 64",
        )?;
        let mut rows = statement.query([i64::try_from(generation).unwrap_or(i64::MAX)])?;
        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            receipts.push(Receipt {
                generation: u64::try_from(row.get::<_, i64>(0)?)
                    .map_err(|_| KeeperError::Key("invalid removal generation"))?,
                digest: Digest(fixed(&row.get::<_, Vec<u8>>(1)?)?),
                change: row.get(2)?,
            });
        }
        Ok(receipts)
    }

    /// Read the next page of original app projections in roster order.
    ///
    /// # Errors
    ///
    /// A database error or malformed stored receipt.
    pub fn setup_projections_after(
        &self,
        generation: u64,
    ) -> Result<Vec<SetupProjectionReceipt>, KeeperError> {
        let mut statement = self.db.prepare(
            "SELECT c.generation,c.digest,c.bytes,r.projection FROM claims r
             JOIN changes c ON c.generation=r.generation
             WHERE r.generation>?1 AND r.projection IS NOT NULL ORDER BY r.generation LIMIT 64",
        )?;
        let mut rows = statement.query([i64::try_from(generation).unwrap_or(i64::MAX)])?;
        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            receipts.push(SetupProjectionReceipt {
                receipt: Receipt {
                    generation: u64::try_from(row.get::<_, i64>(0)?)
                        .map_err(|_| KeeperError::Key("invalid setup generation"))?,
                    digest: Digest(fixed(&row.get::<_, Vec<u8>>(1)?)?),
                    change: row.get(2)?,
                },
                projection: row.get(3)?,
            });
        }
        Ok(receipts)
    }

    /// Check a change seen in gossip for proof that this keeper's history
    /// was rolled back or forked. Returns `true` when the keeper halted.
    ///
    /// Two kinds of change count as proof; a bare head claim from a peer
    /// proves nothing:
    ///
    /// - a change ordered with this keeper's own key that its database
    ///   lacks, at any generation (a suffix, a sibling, or the newest
    ///   changes a compacted peer still has);
    /// - a change signed by an admin live in this keeper's roster and built
    ///   on a head it does not hold: a generation above head + 1, or head +
    ///   1 on another parent. An admin signs only on a head it saw, so this
    ///   covers changes ordered after an admin replaced this keeper, whose
    ///   new key this keeper cannot check.
    ///
    /// # Errors
    ///
    /// A database or file error while recording the halt.
    pub fn observe(&mut self, change: &[u8]) -> Result<bool, KeeperError> {
        let Ok(delta) = Delta::from_bytes(change) else {
            return Ok(false);
        };
        if delta.header.deployment != self.verifier.view().deployment() {
            return Ok(false);
        }
        let digest = delta.digest();
        if self.admin_saw_other_head(&delta, &digest) {
            self.halt_at(
                self.proven_generation(&delta, &digest),
                ADMIN_SAW_OTHER_HEAD,
            )?;
            return Ok(true);
        }
        if delta.keeper_id != self.key.delegation_id {
            return Ok(false);
        }
        let Some(sig) = &delta.keeper_sig else {
            return Ok(false);
        };
        if verify_with(&self.public, contexts::ORDER, &digest.0, sig, "keeper").is_err() {
            return Ok(false);
        }
        if self.receipt_by_digest(&digest)?.is_some() {
            return Ok(false);
        }
        self.halt_at(
            delta.header.generation,
            "a change ordered by this keeper is missing from its database",
        )?;
        Ok(true)
    }

    /// True when `delta` carries a valid signature by an admin live in this
    /// keeper's roster and was built on a head the keeper does not hold.
    fn admin_saw_other_head(&self, delta: &Delta, digest: &Digest) -> bool {
        let view = self.verifier.view();
        let next = view.generation().saturating_add(1);
        let other_head = delta.header.generation > next
            || (delta.header.generation == next && delta.header.parent != view.head());
        if !other_head || delta.header.deployment != view.deployment() {
            return false;
        }
        // Only an admin signature counts as proof of another head. A person
        // key is narrower and there may be many: letting one halt the keeper
        // would let any person's key stop every roster change by signing a
        // change on an invented head.
        let (Some(Approver::Admin(admin_id)), Some(sig)) = (&delta.approver, &delta.approver_sig)
        else {
            return false;
        };
        view.admin(admin_id).is_some_and(|admin| {
            verify_with(&admin.key, contexts::CHANGE, &digest.0, sig, "admin").is_ok()
        })
    }

    /// The highest generation an admin-signed change built on another head
    /// proves was committed somewhere.
    ///
    /// The admin signature proves only that the admin saw the change's
    /// parent, one generation lower. The keeper signature is not covered by
    /// the change digest, so anyone can attach one: it counts only when it
    /// names this keeper and verifies under this keeper's key. A change
    /// ordered by another (replacement) keeper cannot be checked here,
    /// because that key is not in this keeper's roster, so it floors at its
    /// parent too. That still halts this keeper, and at that parent it is
    /// already replaced. A floor above any committed generation would refuse
    /// recovery to the real head for good (#763 REVIEW-K, re-review).
    fn proven_generation(&self, delta: &Delta, digest: &Digest) -> u64 {
        let ordered_here = delta.keeper_id == self.key.delegation_id
            && delta.keeper_sig.as_ref().is_some_and(|sig| {
                verify_with(&self.public, contexts::ORDER, &digest.0, sig, "keeper").is_ok()
            });
        if ordered_here {
            delta.header.generation
        } else {
            delta.header.generation.saturating_sub(1)
        }
    }

    /// Store the highest generation the halting evidence proves was
    /// committed (the recovery floor) and halt for good.
    ///
    /// The floor must never exceed a generation that exists: [`Keeper::recover`]
    /// refuses any head below it, so a floor one too high bricks the keeper.
    fn halt_at(&mut self, generation: u64, why: &'static str) -> Result<(), KeeperError> {
        self.db.execute(
            "INSERT INTO meta (name, value) VALUES ('halt_generation', ?1)
             ON CONFLICT(name) DO UPDATE SET value = max(value, excluded.value)",
            params![&generation.to_be_bytes()[..]],
        )?;
        self.halt(why)
    }

    /// Resume an Unproven, Halted or waiting keeper from an admin-confirmed
    /// head. A keeper waiting for peers that cannot reach any resumes from
    /// its own head with no `missing` changes.
    ///
    /// `missing` are the changes after the database head, oldest first,
    /// that the keeper lacks (for example fetched from peers after a
    /// restore); pass none when the database already holds the confirmed
    /// head. Each one is verified like any peer would. The result must be
    /// exactly `recovery.head`, signed by an admin live at that head.
    ///
    /// The keeper never resumes below a generation it may already have
    /// signed: the head must be at least the generation in its continuity
    /// record and the generation of the change that halted it. Resuming
    /// lower could make it sign a second child of a parent, a fork.
    ///
    /// On success the changes and their setup claims are stored in one
    /// transaction, the halt is cleared, the continuity record is
    /// rewritten, and the keeper may write again.
    ///
    /// # Errors
    ///
    /// [`KeeperError::Refused`] when the keeper is already proven, a change
    /// does not extend the head, the head or keeper differs from the
    /// statement, the admin or signature is wrong, or the head is too old;
    /// or a database or file error (nothing is cleared then).
    pub fn recover(
        &mut self,
        recovery: &KeeperRecovery,
        missing: &[Vec<u8>],
    ) -> Result<HeadTuple, KeeperError> {
        if self.continuity == Continuity::Proven {
            return Err(RosterError::Refused("keeper continuity is already proven").into());
        }
        if recovery.keeper_id != self.key.delegation_id {
            return Err(RosterError::Refused("recovery names another keeper").into());
        }
        let mut candidate = self.verifier.clone();
        for change in missing {
            if candidate.offer(change)? != Offer::Applied {
                return Err(RosterError::Refused("recovery changes must extend the head").into());
            }
        }
        let head = candidate.head();
        if recovery.head != head {
            return Err(RosterError::Refused("recovery statement names another head").into());
        }
        let view = candidate.view();
        let admin = view
            .admin(&recovery.admin_id)
            .ok_or(RosterError::Signature(
                "recovery admin is not in the roster",
            ))?;
        let statement = recovery_statement(&recovery.keeper_id, &head);
        verify_with(
            &admin.key,
            contexts::KEEPER_RECOVERY,
            &statement.0,
            &recovery.signature,
            "keeper recovery",
        )?;
        if head.generation < self.signed_floor()? {
            return Err(RosterError::Refused(
                "recovery head is below a generation this keeper may have signed",
            )
            .into());
        }
        let tx = self.db.transaction()?;
        for change in missing {
            let delta = Delta::from_bytes(change).map_err(RosterError::from)?;
            let generation = i64::try_from(delta.header.generation)
                .map_err(|_| RosterError::Refused("generation overflow"))?;
            tx.execute(
                "INSERT INTO changes (generation, digest, bytes) VALUES (?1, ?2, ?3)",
                params![generation, &delta.digest().0[..], change],
            )?;
            // The same journal rows and time floor as `commit`, so retries
            // find their receipts and a rolled-back clock stays refused.
            let time = match &delta.op {
                Operation::ClaimSetupUse(claim) => {
                    tx.execute(
                        "INSERT INTO claims (policy_id, request_id, record, generation) VALUES (?1, ?2, ?3, ?4)",
                        params![
                            &claim.policy_id.0[..],
                            &claim.request_id.0[..],
                            claim.record.to_bytes(),
                            generation
                        ],
                    )?;
                    Some(claim.accepted_at)
                }
                Operation::RemoveOfflineSetupMachine(removal) => {
                    tx.execute(
                        "INSERT INTO setup_removals (installation_id, policy_id, generation) VALUES (?1, ?2, ?3)",
                        params![
                            removal.installation_id.0.as_slice(),
                            removal.policy_id.0.as_slice(),
                            generation
                        ],
                    )?;
                    Some(removal.removed_at)
                }
                _ => None,
            };
            if let Some(time) = time {
                tx.execute(
                    "INSERT INTO meta (name, value) VALUES ('time_high_water', ?1)
                     ON CONFLICT(name) DO UPDATE SET value = max(value, excluded.value)",
                    params![&time.to_be_bytes()[..]],
                )?;
            }
        }
        tx.execute(
            "DELETE FROM meta WHERE name IN ('halted', 'halt_generation')",
            [],
        )?;
        tx.commit()?;
        drop(view);
        self.verifier = candidate;
        for change in missing {
            note_rotation(&mut self.rotations, change);
        }
        self.write_continuity()?;
        self.continuity = Continuity::Proven;
        self.peers.clear();
        self.departed.clear();
        self.confirmed_since = None;
        Ok(head)
    }

    /// The lowest head this keeper may resume from: the generation in its
    /// continuity record (when readable) and the generation of the change
    /// that halted it, whichever is higher.
    fn signed_floor(&self) -> Result<u64, KeeperError> {
        let recorded = match fs::read(self.dir.join("keeper.head")) {
            Ok(bytes) => HeadTuple::from_bytes(&bytes).map_or(0, |h| h.generation),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        };
        let halted = meta(&self.db, "halt_generation")?
            .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .map_or(0, u64::from_be_bytes);
        Ok(recorded.max(halted))
    }

    /// Countersign, store and apply one checked change.
    ///
    /// The countersigned change is checked against the head state
    /// ([`check_order`]) before the transaction commits, so a change peers
    /// would refuse never reaches the database (#763 F1).
    fn commit(
        &mut self,
        delta: &mut Delta,
        digest: Digest,
        claim: Option<ClaimJournal<'_>>,
    ) -> Result<Receipt, KeeperError> {
        delta.keeper_sig = Some(
            self.key
                .sign(contexts::ORDER, &digest.0)
                .map_err(|_| RosterError::Signature("keeper could not sign"))?,
        );
        check_order(&self.verifier.view(), delta, &digest)?;
        let bytes = delta.to_bytes();
        let generation = i64::try_from(delta.header.generation)
            .map_err(|_| RosterError::Refused("generation overflow"))?;
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO changes (generation, digest, bytes) VALUES (?1, ?2, ?3)",
            params![generation, &digest.0[..], &bytes],
        )?;
        if let Some(journal) = claim {
            tx.execute(
                "INSERT INTO claims (policy_id,request_id,record,generation,projection) VALUES (?1,?2,?3,?4,?5)",
                params![&journal.claim.policy_id.0[..], &journal.claim.request_id.0[..], journal.record, generation, journal.projection],
            )?;
        }
        if let Operation::RemoveOfflineSetupMachine(removal) = &delta.op {
            tx.execute(
                "INSERT INTO setup_removals (installation_id, policy_id, generation) VALUES (?1, ?2, ?3)",
                params![removal.installation_id.0.as_slice(), removal.policy_id.0.as_slice(), generation],
            )?;
        }
        let time = match &delta.op {
            Operation::ClaimSetupUse(claim) => Some(claim.accepted_at),
            Operation::RemoveOfflineSetupMachine(removal) => Some(removal.removed_at),
            _ => None,
        };
        if let Some(now) = time {
            set_time_high_water(&tx, now)?;
        }
        tx.commit()?;
        if !matches!(self.verifier.offer(&bytes), Ok(Offer::Applied)) {
            // Unreachable for a change check_change accepted; halt rather
            // than serve a head the database and memory disagree on.
            self.halt("committed change did not apply")?;
            return Err(KeeperError::Halted("committed change did not apply"));
        }
        note_rotation(&mut self.rotations, &bytes);
        match &delta.op {
            Operation::RemoveMachine(id) => self.observe_setup_online(*id),
            Operation::RemoveOfflineSetupMachine(removal) => {
                self.observe_setup_online(removal.installation_id);
            }
            _ => {}
        }
        self.write_continuity()?;
        Ok(Receipt {
            generation: delta.header.generation,
            digest,
            change: bytes,
        })
    }

    /// Refuse writes unless continuity is proven and the roster still
    /// names this keeper's delegation and key. After a keeper replacement
    /// the old keeper would sign with a key peers no longer accept.
    ///
    /// A keeper waiting for peers first checks whether the settle window
    /// ended by `now`.
    fn check_writable(&mut self, now: Instant) -> Result<(), KeeperError> {
        self.settle(now);
        match self.continuity {
            Continuity::Proven => {}
            Continuity::Unproven(why) => return Err(KeeperError::Unproven(why)),
            Continuity::Halted(why) => return Err(KeeperError::Halted(why)),
            Continuity::AwaitingPeers => return Err(KeeperError::AwaitingPeers),
        }
        if !is_current_keeper(&self.verifier.view(), &self.key, &self.public) {
            return Err(KeeperError::Replaced);
        }
        Ok(())
    }

    /// Record a permanent halt in the database and in memory.
    fn halt(&mut self, why: &'static str) -> Result<(), KeeperError> {
        self.db.execute(
            "INSERT INTO meta (name, value) VALUES ('halted', ?1)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![why.as_bytes()],
        )?;
        self.continuity = Continuity::Halted(why);
        Ok(())
    }

    /// Compare the database head with the continuity record.
    fn check_continuity(&self) -> Result<Continuity, KeeperError> {
        if meta(&self.db, "halted")?.is_some() {
            return Ok(Continuity::Halted(
                "a rollback or second writer was detected",
            ));
        }
        let record = match fs::read(self.dir.join("keeper.head")) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Continuity::Unproven("continuity record is missing"));
            }
            Err(e) => return Err(e.into()),
        };
        let Ok(recorded) = HeadTuple::from_bytes(&record) else {
            return Ok(Continuity::Unproven("continuity record is malformed"));
        };
        let head = self.head();
        if recorded.deployment != head.deployment {
            return Ok(Continuity::Unproven(
                "continuity record names another deployment",
            ));
        }
        if recorded == head {
            return Ok(Continuity::Proven);
        }
        // The crash window: the database committed one change and the
        // record was not replaced yet.
        if recorded.generation.saturating_add(1) == head.generation
            && let Some(last) = self.verifier.retained().last()
            && last.parent == recorded.digest
        {
            self.write_continuity()?;
            return Ok(Continuity::Proven);
        }
        if recorded.generation > head.generation {
            return Ok(Continuity::Unproven(
                "database is behind its continuity record",
            ));
        }
        Ok(Continuity::Unproven(
            "database and continuity record disagree",
        ))
    }

    /// Replace the continuity record with the current head.
    fn write_continuity(&self) -> Result<(), KeeperError> {
        write_atomic(&self.dir, "keeper.head", &self.head().to_bytes())?;
        Ok(())
    }

    /// The stored time high-water mark.
    fn time_high_water(&self) -> Result<u64, KeeperError> {
        Ok(meta(&self.db, "time_high_water")?
            .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .map_or(0, u64::from_be_bytes))
    }

    /// A committed change by its generation ID.
    fn receipt_by_digest(&self, digest: &Digest) -> Result<Option<Receipt>, KeeperError> {
        let row: Option<(i64, Vec<u8>)> = self
            .db
            .query_row(
                "SELECT generation, bytes FROM changes WHERE digest = ?1",
                params![&digest.0[..]],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(generation, change)| Receipt {
            generation: u64::try_from(generation).unwrap_or(0),
            digest: *digest,
            change,
        }))
    }

    /// A committed change by generation.
    fn receipt_by_generation(&self, generation: i64) -> Result<Option<Receipt>, KeeperError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .db
            .query_row(
                "SELECT digest, bytes FROM changes WHERE generation = ?1",
                params![generation],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(digest, change)| {
            Ok(Receipt {
                generation: u64::try_from(generation).unwrap_or(0),
                digest: Digest(fixed(&digest)?),
                change,
            })
        })
        .transpose()
    }
}

/// Read the durable pin used to verify this deployment's genesis.
fn read_genesis_pin(db: &Connection) -> Result<GenesisPin, KeeperError> {
    let digest =
        meta(db, "genesis_digest")?.ok_or(KeeperError::Key("keeper has no genesis digest"))?;
    let deployment = meta(db, "deployment")?.ok_or(KeeperError::Key("keeper has no deployment"))?;
    Ok(GenesisPin {
        deployment: crate::ids::DeploymentId(fixed(&deployment)?),
        digest: Digest(fixed(&digest)?),
    })
}

/// Trust capability evidence only from the target host at the proposal's parent.
fn check_capability_report(
    state: &RosterState,
    set: &SetHostTags,
    signed: Option<&[u8]>,
) -> Result<(), RosterError> {
    let host = state
        .machine(&set.installation_id)
        .ok_or(RosterError::Refused("host is not in the roster"))?;
    let mut added = set
        .tags
        .iter()
        .filter(|tag| HostRole::from_tag(tag).is_some() && host.tags.binary_search(tag).is_err());
    let Some(first) = added.next() else {
        return Ok(());
    };
    let signed = signed.ok_or(RosterError::Refused(
        "the signed capability report is missing",
    ))?;
    let max_size = host_statement::HEAD_BYTES
        + 2
        + 18 * host_statement::MAX_CAPABILITY_ENTRIES
        + infraternal_sig::SIGNATURE_BYTES;
    if signed.len() > max_size
        || set.capability_report != Some(host_statement::signed_digest(signed))
    {
        return Err(RosterError::Refused(
            "the capability report does not match its digest",
        ));
    }
    let report = Statement::verify(signed, &host.identity_key)?;
    if report.deployment != state.deployment()
        || report.host != set.installation_id
        || report.roster_generation != state.head()
    {
        return Err(RosterError::Refused(
            "the capability report does not match the host and parent",
        ));
    }
    let Body::Capability(lines) = report.body else {
        return Err(RosterError::Refused(
            "the signed statement is not a capability report",
        ));
    };
    for tag in std::iter::once(first).chain(added) {
        let allowed = lines
            .binary_search_by_key(tag, |line| line.role)
            .is_ok_and(|index| lines[index].refusal.is_none());
        if !allowed {
            return Err(RosterError::Refused(
                "the capability report does not allow the new role",
            ));
        }
    }
    Ok(())
}

/// Record the `accepted_at` of a committed host key rotation in `rotations`.
/// Other changes are skipped by their operation byte without a decode, so
/// replaying a long chain on open costs one byte read per change.
fn note_rotation(rotations: &mut HashMap<InstallationId, u64>, change: &[u8]) {
    if change.get(crate::object::HEADER_BYTES) != Some(&ROTATE_HOST_KEY_OP) {
        return;
    }
    if let Ok(Delta {
        op: Operation::RotateHostKey(rotation),
        ..
    }) = Delta::from_bytes(change)
    {
        // Chain order: a later rotation of the same host replaces it.
        rotations.insert(rotation.installation_id, rotation.accepted_at);
    }
}

/// Open `keeper.lock` in `dir` and take its exclusive lock without
/// waiting. The lock is released when the returned file is dropped, also
/// when the process dies, so a crash never leaves the directory locked.
fn lock_dir(dir: &Path) -> Result<File, KeeperError> {
    let path = dir.join("keeper.lock");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(KeeperError::Busy),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// True when `state` names `key`'s delegation ID and public key as its
/// keeper.
fn is_current_keeper(
    state: &RosterState,
    key: &RoleKey,
    public: &crate::record::CompositeKey,
) -> bool {
    let keeper = state.keeper();
    keeper.delegation_id == key.delegation_id && keeper.key == *public
}

/// Open the keeper database and create its schema on first use.
fn open_db(dir: &Path) -> Result<Connection, KeeperError> {
    let path = dir.join("keeper.db");
    if !path.exists() {
        private_file(&path)?;
    }
    let db = Connection::open(path)?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    // Every commit must survive power loss before the receipt leaves.
    db.pragma_update(None, "synchronous", "FULL")?;
    let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    match version {
        0 => {
            db.execute_batch(
                "BEGIN;
                 CREATE TABLE meta (name TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
                 CREATE TABLE changes (generation INTEGER PRIMARY KEY, digest BLOB NOT NULL UNIQUE, bytes BLOB NOT NULL) STRICT;
                 CREATE TABLE claims (policy_id BLOB NOT NULL, request_id BLOB NOT NULL, record BLOB NOT NULL, generation INTEGER NOT NULL UNIQUE, projection BLOB, PRIMARY KEY (policy_id, request_id)) STRICT;
                 CREATE TABLE setup_removals (installation_id BLOB PRIMARY KEY, policy_id BLOB NOT NULL, generation INTEGER NOT NULL UNIQUE) STRICT;
                 PRAGMA user_version = 4;
                 COMMIT;",
            )?;
        }
        SCHEMA_VERSION => {}
        _ => return Err(KeeperError::UnsupportedSchema(version)),
    }
    Ok(db)
}

/// Save a trusted clock reading after the caller checks it against the previous floor.
fn set_time_high_water(db: &Connection, now: u64) -> Result<(), KeeperError> {
    db.execute(
        "INSERT INTO meta (name, value) VALUES ('time_high_water', ?1)
         ON CONFLICT(name) DO UPDATE SET value = excluded.value",
        params![&now.to_be_bytes()[..]],
    )?;
    Ok(())
}

/// Read one meta value.
fn meta(db: &Connection, name: &str) -> Result<Option<Vec<u8>>, KeeperError> {
    Ok(db
        .query_row("SELECT value FROM meta WHERE name = ?1", [name], |row| {
            row.get(0)
        })
        .optional()?)
}

/// Convert a stored blob to a fixed array.
fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], KeeperError> {
    <[u8; N]>::try_from(bytes).map_err(|_| KeeperError::Key("keeper metadata is malformed"))
}

/// Key file layout: delegation ID, then the two composite seeds.
const KEY_FILE_BYTES: usize = 16 + infraternal_sig::SECRET_KEY_BYTES;

/// Write the keeper key file (owner-only, never overwritten).
fn write_key(dir: &Path, key: &RoleKey) -> Result<(), KeeperError> {
    let mut bytes = Zeroizing::new([0u8; KEY_FILE_BYTES]);
    bytes[..16].copy_from_slice(&key.delegation_id.0);
    bytes[16..].copy_from_slice(key.secret.seed_bytes());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(dir.join("keeper.key"))?;
    file.write_all(&bytes[..])?;
    file.sync_all()?;
    sync_dir(dir)?;
    Ok(())
}

/// Read the keeper key file, refusing one other users can read or write.
fn read_key(dir: &Path) -> Result<RoleKey, KeeperError> {
    let path = dir.join("keeper.key");
    let mut file = File::open(&path).map_err(|_| KeeperError::Key("keeper key is missing"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(KeeperError::Key("keeper key is accessible to other users"));
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_FILE_BYTES + 1));
    Read::by_ref(&mut file)
        .take(KEY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() != KEY_FILE_BYTES {
        return Err(KeeperError::Key("keeper key file has the wrong size"));
    }
    let mut id = [0; 16];
    id.copy_from_slice(&bytes[..16]);
    let mut seeds = Zeroizing::new([0; infraternal_sig::SECRET_KEY_BYTES]);
    seeds.copy_from_slice(&bytes[16..]);
    Ok(RoleKey {
        delegation_id: DelegationId(id),
        secret: infraternal_sig::SecretKey::from_seed_bytes(seeds),
    })
}
