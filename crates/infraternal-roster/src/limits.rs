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
/// Most service delegations (keeper, permit publishers).
pub const MAX_DELEGATIONS: usize = 16;
/// Most active setup policies.
pub const MAX_SETUP_POLICIES: usize = 1_024;
/// Most tags on one machine record or setup policy.
pub const MAX_TAGS: usize = 64;
/// Most installations a roster ever holds, live plus retired. At 112 bytes
/// per retirement the retired list stays under 23 MB. Adds are refused at
/// the limit, never removals, so a stolen machine can always be removed; a
/// deployment that reaches it re-pairs with a fresh genesis (#763 F8).
pub const MAX_RETIRED_MACHINES: usize = 200_000;
/// Most IDs or signing keys of one kind a roster ever holds, live plus
/// retired: admin IDs, policy IDs, delegation IDs, and admin plus
/// delegation keys. Like machines, only adds are refused at the limit.
pub const MAX_RETIRED_IDS: usize = 65_536;
/// Most deltas the verifier keeps in memory to serve suffixes and detect
/// forks. A peer farther behind re-pairs through a trusted checkpoint.
pub const RETAINED_DELTAS: usize = 512;

/// Smallest possible machine record: ID, key, three absent options, kind,
/// mode, two absent options and an empty tag count.
pub const MACHINE_RECORD_MIN_BYTES: usize =
    16 + crate::record::COMPOSITE_KEY_BYTES + 1 + 1 + 1 + 1 + 1 + 1 + 2;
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
