//! The records a roster holds: administrator keys, person keys, machines,
//! service delegations, setup policies and retirements.
//!
//! Each record has one canonical encoding (see [`crate::codec`]). Public
//! keys are kept as raw bytes. A composite key's Ed25519 half is checked for
//! canonical form when the key first enters the roster through a change;
//! snapshots are trusted by signature or digest pin and are not re-parsed
//! key by key, which keeps a 10,000-machine snapshot check fast.

use crate::codec::{Reader, Writer, check_ascending};
use crate::error::{DecodeError, RosterError};
use crate::ids::{AccountId, AdminId, DelegationId, InstallationId, PolicyId, TagId};
use crate::limits;

/// Raw composite ML-DSA-65 + Ed25519 public key length (D434).
pub const COMPOSITE_KEY_BYTES: usize = infraternal_sig::PUBLIC_KEY_BYTES;
/// Raw composite signature length (D434).
pub const SIGNATURE_BYTES: usize = infraternal_sig::SIGNATURE_BYTES;

/// A raw D434 composite public key: ML-DSA-65 bytes, then Ed25519 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct CompositeKey(pub Box<[u8; COMPOSITE_KEY_BYTES]>);

impl CompositeKey {
    /// Wrap the public half of a signing key.
    #[must_use]
    pub fn from_public(key: &infraternal_sig::PublicKey) -> Self {
        Self(Box::new(key.to_bytes()))
    }

    /// The Ed25519 half. Composite keys are exclusive to one composite use
    /// (RFC 10073 §9.3), so this half alone identifies the key in the
    /// reverse index and in duplicate checks.
    #[must_use]
    pub fn ed25519_half(&self) -> [u8; 32] {
        let mut out = [0; 32];
        out.copy_from_slice(&self.0[COMPOSITE_KEY_BYTES - 32..]);
        out
    }

    /// The ML-DSA-65 public seed rho: the first 32 bytes of the ML-DSA half
    /// (FIPS 204 `pkEncode` writes rho first).
    ///
    /// Every copy of one ML-DSA public key has the same rho, so the roster
    /// uses it to recognise a reused ML-DSA half without hashing 1,952
    /// bytes per key at snapshot load. Two different keys share rho only
    /// when one was built on purpose to do so; refusing that key costs its
    /// maker nothing legitimate (#763 F9).
    #[must_use]
    pub fn mldsa_rho(&self) -> [u8; 32] {
        let mut out = [0; 32];
        out.copy_from_slice(&self.0[..32]);
        out
    }

    /// Both identifying halves, `[Ed25519 half, ML-DSA rho]`. A key that
    /// shares either one with a live or retired key is refused.
    #[must_use]
    pub fn halves(&self) -> [[u8; 32]; 2] {
        [self.ed25519_half(), self.mldsa_rho()]
    }

    /// The 64-byte form kept in the retired signing-key list: the Ed25519
    /// half, then the ML-DSA rho.
    #[must_use]
    pub fn retired_form(&self) -> [u8; 64] {
        let mut out = [0; 64];
        out[..32].copy_from_slice(&self.ed25519_half());
        out[32..].copy_from_slice(&self.mldsa_rho());
        out
    }

    /// Parse the key for verification, which also enforces a canonical,
    /// non-weak Ed25519 half.
    ///
    /// # Errors
    ///
    /// [`RosterError::Refused`] for an invalid key.
    pub fn parse(&self) -> Result<infraternal_sig::PublicKey, RosterError> {
        infraternal_sig::PublicKey::from_bytes(&self.0)
            .map_err(|_| RosterError::Refused("invalid composite public key"))
    }

    /// The key's short form: SHA-256 over the raw 1,984 key bytes, with no
    /// label and no length (U5 contract, #801). Secrets write keys use the
    /// same form in `owner_list` (D434 layout (b), #830), and save receipts
    /// name a write key by it. One form everywhere, so a hash taken in one
    /// place compares equal in another.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        use sha2::Digest as _;
        sha2::Sha256::digest(&self.0[..]).into()
    }

    /// Append the raw key.
    pub(crate) fn write(&self, w: &mut Writer) {
        w.raw(&self.0[..]);
    }

    /// Read a raw key without parsing it.
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let bytes = r.take(COMPOSITE_KEY_BYTES)?;
        let mut boxed = Box::new([0; COMPOSITE_KEY_BYTES]);
        boxed.copy_from_slice(bytes);
        Ok(Self(boxed))
    }
}

/// Short debug form: the key's Ed25519 half in hex.
impl std::fmt::Debug for CompositeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let half = self.ed25519_half();
        write!(f, "CompositeKey(ed25519 ")?;
        for byte in &half[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…)")
    }
}

/// What kind of machine a record admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MachineKind {
    /// A host running the infraternal agent.
    Host = 1,
    /// A person's device (phone, laptop app, browser peer).
    Device = 2,
}

impl MachineKind {
    /// Bit of this kind in a setup policy's allowed-kinds mask.
    #[must_use]
    pub fn mask_bit(self) -> u8 {
        1 << (self as u8 - 1)
    }

    /// Decode the kind byte.
    fn from_byte(byte: u8) -> Result<Self, DecodeError> {
        match byte {
            1 => Ok(Self::Host),
            2 => Ok(Self::Device),
            _ => Err(DecodeError::InvalidValue("host kind")),
        }
    }
}

/// How the infraternal agent is installed on a host (D370 install mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InstallMode {
    /// System service, root install.
    System = 1,
    /// Per-user install running under one account.
    User = 2,
}

impl InstallMode {
    /// Bit of this mode in a setup policy's allowed-modes mask.
    #[must_use]
    pub fn mask_bit(self) -> u8 {
        1 << (self as u8 - 1)
    }

    /// Decode the mode byte.
    fn from_byte(byte: u8) -> Result<Self, DecodeError> {
        match byte {
            1 => Ok(Self::System),
            2 => Ok(Self::User),
            _ => Err(DecodeError::InvalidValue("install mode")),
        }
    }
}

/// One admitted machine: its identity, keys and signed attributes.
///
/// A peer trusts a machine exactly while a record with its keys is in the
/// pinned roster. The record never carries a name or an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineRecord {
    /// Stable installation ID, unique and never reused.
    pub installation_id: InstallationId,
    /// The account that owns this host. That person's own roster key may add,
    /// remove or replace the key of this host and of no other (R1-N (b),
    /// D496). An admin may remove any host, but adds or re-keys one only when
    /// the owner account holds no live person key or is the admin's own
    /// (D520, #951).
    pub owner: AccountId,
    /// Composite identity key the machine proves on every link.
    pub identity_key: CompositeKey,
    /// Exact `WireGuard` public key, when the machine is in the mesh.
    pub wireguard_key: Option<[u8; 32]>,
    /// Host or device.
    pub kind: MachineKind,
    /// System or user install.
    pub mode: InstallMode,
    /// Execution UID for a user install, where it applies.
    pub execution_uid: Option<u32>,
    /// Assigned mesh IPv4 address.
    pub mesh_v4: Option<[u8; 4]>,
    /// Assigned mesh IPv6 address.
    pub mesh_v6: Option<[u8; 16]>,
    /// Opaque tags, strictly ascending.
    pub tags: Vec<TagId>,
}

impl MachineRecord {
    /// Append the canonical encoding.
    pub fn write(&self, w: &mut Writer) {
        w.raw(&self.installation_id.0);
        w.raw(&self.owner.0);
        self.identity_key.write(w);
        w.option(self.wireguard_key.as_ref(), |w, k| w.raw(k));
        w.u8(self.kind as u8);
        w.u8(self.mode as u8);
        w.option(self.execution_uid.as_ref(), |w, uid| w.u32(*uid));
        w.option(self.mesh_v4.as_ref(), |w, a| w.raw(a));
        w.option(self.mesh_v6.as_ref(), |w, a| w.raw(a));
        write_tags(w, &self.tags);
    }

    /// The canonical bytes alone, for possession statements.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(limits::MACHINE_RECORD_MIN_BYTES + 64);
        self.write(&mut w);
        w.into_bytes()
    }

    /// Read one record and check its field rules.
    ///
    /// # Errors
    ///
    /// Any [`DecodeError`] for non-canonical input.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let installation_id = InstallationId(r.array()?);
        let owner = AccountId(r.array()?);
        let identity_key = CompositeKey::read(r)?;
        let wireguard_key = r.option(Reader::array::<32>)?;
        let kind = MachineKind::from_byte(r.u8()?)?;
        let mode = InstallMode::from_byte(r.u8()?)?;
        let execution_uid = r.option(Reader::u32)?;
        let mesh_v4 = r.option(Reader::array::<4>)?;
        let mesh_v6 = r.option(Reader::array::<16>)?;
        let tags = read_tags(r)?;
        Ok(Self {
            installation_id,
            owner,
            identity_key,
            wireguard_key,
            kind,
            mode,
            execution_uid,
            mesh_v4,
            mesh_v6,
            tags,
        })
    }

    /// Check rules that the encoding alone cannot express.
    ///
    /// The install mode and execution UID must agree (join-link r2 §5,
    /// #801): a system host runs as root and names no UID; a user host runs
    /// as one non-root account and names its UID; a device names none. The
    /// server's join path refuses the same records before they are signed;
    /// this makes every verifier refuse them too.
    ///
    /// # Errors
    ///
    /// [`RosterError::Refused`] for a UID that does not fit the kind and
    /// mode, or an all-zero `WireGuard` key.
    pub fn check_fields(&self) -> Result<(), RosterError> {
        if self.wireguard_key == Some([0; 32]) {
            return Err(RosterError::Refused("all-zero WireGuard key"));
        }
        match (self.kind, self.mode, self.execution_uid) {
            (MachineKind::Device, _, Some(_)) => {
                return Err(RosterError::Refused("a device record has no execution UID"));
            }
            (MachineKind::Host, InstallMode::System, Some(_)) => {
                return Err(RosterError::Refused(
                    "a system host record has no execution UID",
                ));
            }
            (MachineKind::Host, InstallMode::User, None | Some(0)) => {
                return Err(RosterError::Refused(
                    "a user host record needs a non-root execution UID",
                ));
            }
            _ => {}
        }
        check_tags(&self.tags)
    }
}

/// One administrator device key, owned by an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRecord {
    /// ID of this device key.
    pub admin_id: AdminId,
    /// The person's account. Removing the account removes all its keys.
    pub account_id: AccountId,
    /// Composite signing key on the admin's device, unlocked by a passkey.
    pub key: CompositeKey,
}

impl AdminRecord {
    /// Append the canonical encoding.
    pub fn write(&self, w: &mut Writer) {
        w.raw(&self.admin_id.0);
        w.raw(&self.account_id.0);
        self.key.write(w);
    }

    /// The canonical bytes alone, for possession statements.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(limits::ADMIN_RECORD_BYTES);
        self.write(&mut w);
        w.into_bytes()
    }

    /// Read one record.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] for short input.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            admin_id: AdminId(r.array()?),
            account_id: AccountId(r.array()?),
            key: CompositeKey::read(r)?,
        })
    }
}

/// One person's roster signing key (R1-N (b), D496).
///
/// With it, the person signs changes for the hosts their account owns:
/// adding one, removing one, or replacing its key after a reinstall. They
/// sign nothing else, and never for another account's host. Only an admin
/// adds or removes this record, and each account has at most one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonRecord {
    /// The account this key signs for.
    pub account_id: AccountId,
    /// Composite signing key on the person's device.
    pub key: CompositeKey,
}

impl PersonRecord {
    /// Append the canonical encoding.
    pub fn write(&self, w: &mut Writer) {
        w.raw(&self.account_id.0);
        self.key.write(w);
    }

    /// The canonical bytes alone, for possession statements.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(limits::PERSON_RECORD_BYTES);
        self.write(&mut w);
        w.into_bytes()
    }

    /// Read one record.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] for short input.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            account_id: AccountId(r.array()?),
            key: CompositeKey::read(r)?,
        })
    }
}

/// The service role a delegation grants. Roles never overlap and their keys
/// are never interchangeable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    /// Orders roster changes (one child per parent) and counts setup uses.
    /// Holds no admin power (owner Q1 a, 2026-12-05).
    Keeper = 1,
    /// Delegates short-lived grant subkeys for session permits (owner Q3 a).
    PermitPublisher = 2,
}

impl Role {
    /// Decode the role byte.
    fn from_byte(byte: u8) -> Result<Self, DecodeError> {
        match byte {
            1 => Ok(Self::Keeper),
            2 => Ok(Self::PermitPublisher),
            _ => Err(DecodeError::InvalidValue("delegation role")),
        }
    }
}

/// A typed service delegation: an admin-approved key for one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// What the key may do.
    pub role: Role,
    /// Stable ID of this delegation.
    pub delegation_id: DelegationId,
    /// Raised each time the key changes; peers discard older-epoch material.
    pub epoch: u64,
    /// The role's composite key.
    pub key: CompositeKey,
}

impl Delegation {
    /// Append the canonical encoding.
    pub fn write(&self, w: &mut Writer) {
        w.u8(self.role as u8);
        w.raw(&self.delegation_id.0);
        w.u64(self.epoch);
        self.key.write(w);
    }

    /// Read one delegation.
    ///
    /// # Errors
    ///
    /// Any [`DecodeError`] for non-canonical input.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            role: Role::from_byte(r.u8()?)?,
            delegation_id: DelegationId(r.array()?),
            epoch: r.u64()?,
            key: CompositeKey::read(r)?,
        })
    }
}

/// The roster half of a join key: an admin-signed policy for unattended
/// installs. The bearer secret itself never enters the roster; only its
/// SHA-512 commitment does (see [`crate::setup`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupPolicy {
    /// Stable policy ID, never reused.
    pub policy_id: PolicyId,
    /// The admin key that signed the policy. Removing that key cancels the
    /// policy's unspent uses.
    pub issuer: AdminId,
    /// First second (Unix time, inclusive) a claim is accepted.
    pub not_before: u64,
    /// Hard end (Unix time, exclusive). Renewal cannot extend beyond it.
    pub not_after: u64,
    /// Maximum time between new accepted uses, or no inactivity limit.
    pub inactivity_seconds: Option<std::num::NonZeroU32>,
    /// First exclusive deadline, fixed by the reviewed start and inactivity limit.
    pub initial_deadline: u64,
    /// Maximum claims; `0` means unlimited (D370 "unlimited").
    pub max_uses: u32,
    /// Allowed [`MachineKind`] bits.
    pub allowed_kinds: u8,
    /// Allowed [`InstallMode`] bits.
    pub allowed_modes: u8,
    /// Exact tags every machine admitted by this policy carries.
    pub tags: Vec<TagId>,
    /// SHA-256 settings digest returned by join-key review, including the public API key ID.
    pub settings_digest: [u8; 32],
    /// Signed minimum offline interval for machines admitted by this policy.
    pub offline_seconds: Option<std::num::NonZeroU32>,
    /// Domain-separated SHA-512 commitment to the bearer secret.
    pub secret_commitment: [u8; 64],
}

impl SetupPolicy {
    /// The exclusive deadline after a newly committed claim, capped by the hard end.
    #[must_use]
    pub fn deadline_after(&self, accepted_at: u64) -> u64 {
        Self::deadline_from(self.not_after, self.inactivity_seconds, accepted_at)
    }

    /// Calculate the first or renewed deadline from the approved policy fields.
    #[must_use]
    pub fn deadline_from(
        hard_end: u64,
        inactivity: Option<std::num::NonZeroU32>,
        accepted_at: u64,
    ) -> u64 {
        inactivity.map_or(hard_end, |window| {
            hard_end.min(accepted_at.saturating_add(u64::from(window.get())))
        })
    }

    /// The first deadline must grant exactly the signed window from the reviewed start.
    pub(crate) fn valid_window(&self) -> bool {
        self.initial_deadline > self.not_before
            && self.initial_deadline == self.deadline_after(self.not_before)
    }

    /// Append the canonical encoding.
    pub fn write(&self, w: &mut Writer) {
        w.raw(&self.policy_id.0);
        w.raw(&self.issuer.0);
        w.u64(self.not_before);
        w.u64(self.not_after);
        w.u32(self.inactivity_seconds.map_or(0, std::num::NonZeroU32::get));
        w.u64(self.initial_deadline);
        w.u32(self.max_uses);
        w.u8(self.allowed_kinds);
        w.u8(self.allowed_modes);
        write_tags(w, &self.tags);
        w.raw(&self.settings_digest);
        w.u32(self.offline_seconds.map_or(0, std::num::NonZeroU32::get));
        w.raw(&self.secret_commitment);
    }

    /// Read one policy and check its field rules.
    ///
    /// # Errors
    ///
    /// Any [`DecodeError`] for non-canonical input or empty masks.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let policy = Self {
            policy_id: PolicyId(r.array()?),
            issuer: AdminId(r.array()?),
            not_before: r.u64()?,
            not_after: r.u64()?,
            inactivity_seconds: std::num::NonZeroU32::new(r.u32()?),
            initial_deadline: r.u64()?,
            max_uses: r.u32()?,
            allowed_kinds: r.u8()?,
            allowed_modes: r.u8()?,
            tags: read_tags(r)?,
            settings_digest: r.array()?,
            offline_seconds: std::num::NonZeroU32::new(r.u32()?),
            secret_commitment: r.array()?,
        };
        if policy.allowed_kinds == 0 || policy.allowed_kinds & !0b11 != 0 {
            return Err(DecodeError::InvalidValue("allowed kinds"));
        }
        if policy.allowed_modes == 0 || policy.allowed_modes & !0b11 != 0 {
            return Err(DecodeError::InvalidValue("allowed modes"));
        }
        if !policy.valid_window() {
            return Err(DecodeError::InvalidValue("setup policy window"));
        }
        Ok(policy)
    }
}

/// A removed installation, kept so its ID and keys are never admitted again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retirement {
    /// The retired installation ID.
    pub installation_id: InstallationId,
    /// Ed25519 half of its identity key.
    pub identity_ed25519: [u8; 32],
    /// ML-DSA rho of its identity key ([`CompositeKey::mldsa_rho`]).
    pub identity_mldsa: [u8; 32],
    /// Its `WireGuard` key, or all zero when it had none.
    pub wireguard_key: [u8; 32],
}

impl Retirement {
    /// Encoded size in bytes.
    pub const BYTES: usize = 16 + 32 + 32 + 32;

    /// Append the canonical encoding.
    pub fn write(&self, w: &mut Writer) {
        w.raw(&self.installation_id.0);
        w.raw(&self.identity_ed25519);
        w.raw(&self.identity_mldsa);
        w.raw(&self.wireguard_key);
    }

    /// Read one retirement.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] for short input.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            installation_id: InstallationId(r.array()?),
            identity_ed25519: r.array()?,
            identity_mldsa: r.array()?,
            wireguard_key: r.array()?,
        })
    }
}

/// Check a locally built tag list before it is encoded: the encoder writes
/// whatever it is given, so every change validates its tags first.
///
/// # Errors
///
/// [`RosterError::OverLimit`] above the tag limit, [`RosterError::Refused`]
/// for unsorted or duplicate tags.
pub fn check_tags(tags: &[TagId]) -> Result<(), RosterError> {
    if tags.len() > limits::MAX_TAGS {
        return Err(RosterError::OverLimit("tags per record"));
    }
    check_ascending(tags.iter(), "tags")
        .map_err(|_| RosterError::Refused("tags must be sorted and unique"))
}

/// Append a tag list: a 16-bit count, then strictly ascending IDs.
pub(crate) fn write_tags(w: &mut Writer, tags: &[TagId]) {
    w.u16(u16::try_from(tags.len()).unwrap_or(u16::MAX));
    for tag in tags {
        w.raw(&tag.0);
    }
}

/// Read a tag list and refuse unsorted, duplicate or too many tags.
pub(crate) fn read_tags(r: &mut Reader<'_>) -> Result<Vec<TagId>, DecodeError> {
    let count = usize::from(r.u16()?);
    r.check_count(count, limits::MAX_TAGS, 16, "tags per record")?;
    let mut tags = Vec::with_capacity(count);
    for _ in 0..count {
        tags.push(TagId(r.array()?));
    }
    check_ascending(tags.iter(), "tags")?;
    Ok(tags)
}
