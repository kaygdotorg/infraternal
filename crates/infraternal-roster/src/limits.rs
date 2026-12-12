//! Fixed limits for every count and size the roster parser accepts.
//!
//! The parser checks these before it allocates, so a hostile peer cannot make
//! a verifier allocate more than [`MAX_SNAPSHOT_BYTES`] for one snapshot or
//! [`MAX_DELTA_BYTES`] for one change. The values leave headroom over the
//! measured 10,000-machine case (20.3 MB, #763) and the transient overlap of
//! old and new views at publication.

/// Most machines one roster admits.
pub const MAX_MACHINES: usize = 16_384;
/// Most administrator device keys.
pub const MAX_ADMINS: usize = 64;
/// Most person signing keys, one per account (R1-N (b)).
pub const MAX_PEOPLE: usize = 4_096;
/// Most service delegations (keeper, permit publishers).
pub const MAX_DELEGATIONS: usize = 16;
/// Most active setup policies.
pub const MAX_SETUP_POLICIES: usize = 1_024;
/// Most tags on one machine record or setup policy.
pub const MAX_TAGS: usize = 64;
/// Most installations a roster ever holds, live plus retired, plus one per
/// replaced host key (each keeps a 112-byte retirement entry). At 112 bytes
/// per entry the retired lists stay under 23 MB. Adds are refused at
/// the limit, never removals, so a stolen machine can always be removed; a
/// deployment that reaches it re-pairs with a fresh genesis (#763 F8).
pub const MAX_RETIRED_MACHINES: usize = 200_000;
/// Most IDs or signing keys of one kind a roster ever holds, live plus
/// retired: admin IDs, policy IDs, delegation IDs, and admin plus
/// delegation keys. Like machines, only adds are refused at the limit.
pub const MAX_RETIRED_IDS: usize = 65_536;
/// Most host changes (adds, removals, key replacements) one person's key
/// may approve over its lifetime. Every such change leaves a permanent
/// entry in the shared retired lists or chain, so without a per-person
/// bound one account could use up what every account shares
/// (docs/ENGINEERING.md P1): the live host limit, the retired host limit,
/// or the chain a fresh browser downloads. 1,024 changes at about 12 KB
/// each is at most 12 MB of chain per person. An admin can give a person a
/// fresh allowance by replacing their person key; admins' own changes are
/// not counted.
pub const MAX_PERSON_HOST_CHANGES: u32 = 1_024;
/// Most deltas the verifier keeps in memory to serve suffixes and detect
/// forks. A peer farther behind re-pairs through a trusted checkpoint.
pub const RETAINED_DELTAS: usize = 512;

/// Smallest possible machine record: ID, owner, key, an absent `WireGuard`
/// key, kind, mode, three absent options and an empty tag count.
pub const MACHINE_RECORD_MIN_BYTES: usize =
    16 + 16 + crate::record::COMPOSITE_KEY_BYTES + 1 + 1 + 1 + 1 + 1 + 1 + 2;
/// Encoded person record size: account ID and key.
pub const PERSON_RECORD_BYTES: usize = 16 + crate::record::COMPOSITE_KEY_BYTES;
/// Encoded admin record size.
pub const ADMIN_RECORD_BYTES: usize = 16 + 16 + crate::record::COMPOSITE_KEY_BYTES;
/// Smallest delegation encoding.
pub const DELEGATION_BYTES: usize = 1 + 16 + 8 + crate::record::COMPOSITE_KEY_BYTES;
/// Smallest setup policy encoding (no tags) plus its use counter.
pub const SETUP_POLICY_MIN_BYTES: usize =
    16 + 16 + 8 + 8 + 4 + 8 + 4 + 1 + 1 + 2 + 32 + 4 + 64 + 4 + 8;

/// Each offline admission in a checkpoint carries an installation, policy, time and window.
pub const OFFLINE_ADMISSION_BYTES: usize = 16 + 16 + 8 + 4;

/// Check the offline windows available when an administrator reviews a join key.
#[must_use]
pub const fn setup_offline_window(seconds: u32) -> bool {
    matches!(seconds, 600 | 3_600 | 86_400 | 604_800)
}

/// Largest snapshot (genesis or checkpoint) a verifier reads.
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
/// Largest single change. One machine record with every tag plus three
/// signatures fits with room to spare.
pub const MAX_DELTA_BYTES: usize = 64 * 1024;
