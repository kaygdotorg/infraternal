//! Statements a host signs with its roster identity key (U5, #801, D491).
//!
//! The server relays these but cannot forge them: each is signed with the
//! composite (ML-DSA-65 + Ed25519, D434) identity key pinned in the host's
//! roster record, so a reader that verified the roster checks them against
//! the key it already trusts.
//!
//! | Statement | Marker | Context | Says |
//! | --- | --- | --- | --- |
//! | [`Body::Capability`] | `IHC1` | [`contexts::CAPABILITY`] | which roles this host could hold right now, and why not for the rest |
//! | [`Body::RoleStatus`] | `IHS1` | [`contexts::ROLE_STATUS`] | the host applied, refused or released one role tag |
//! | [`Body::SaveReceipt`] | `ISR1` | [`contexts::SAVE_RECEIPT`] | the host stored exactly this write of a Secrets vault |
//!
//! Every statement starts with the same head: marker, deployment ID, the
//! host's installation ID, the roster generation the host had verified when
//! it signed, and the time. The signed form is the statement bytes followed
//! by the 3,373-byte composite signature over exactly those bytes. Marker
//! and context both differ per kind, so a signature never verifies as
//! another kind.
//!
//! A save receipt binds one write and nothing else: the vault, the
//! generation it replaced and the one it made, the SHA-256 of the exact
//! bytes the vault's write proof signs, the write key's short form
//! ([`crate::CompositeKey::sha256`]) and the ciphertext's SHA-256. Two
//! different writes never share a receipt, and a receipt for one vault
//! never counts for another.

use crate::codec::{Reader, Writer, check_ascending};
use crate::error::{DecodeError, RosterError};
use crate::ids::{DeploymentId, Digest, InstallationId, TagId};
use crate::object::RawSignature;
use crate::record::{CompositeKey, SIGNATURE_BYTES};

/// D434 contexts of host statements, one per kind.
pub mod contexts {
    /// A capability report.
    pub const CAPABILITY: &str = "infraternal/host/capability/v1";
    /// A role status.
    pub const ROLE_STATUS: &str = "infraternal/host/role-status/v1";
    /// A Secrets save receipt.
    pub const SAVE_RECEIPT: &str = "infraternal/secrets/save-receipt/v1";
}

/// Format marker of a capability report.
pub const CAPABILITY_MARKER: [u8; 4] = *b"IHC1";
/// Format marker of a role status.
pub const ROLE_STATUS_MARKER: [u8; 4] = *b"IHS1";
/// Format marker of a save receipt.
pub const SAVE_RECEIPT_MARKER: [u8; 4] = *b"ISR1";

/// Bytes of the shared head: marker, deployment, host, roster generation,
/// time.
pub const HEAD_BYTES: usize = 4 + 32 + 16 + 64 + 8;
/// Most entries in one capability report. The role list is closed and has
/// 7 roles; the room above it lets a newer host report roles an older
/// reader does not know, which the reader skips.
pub const MAX_CAPABILITY_ENTRIES: usize = 32;

/// Why a host cannot hold, or did not take, a role. `0` on the wire means
/// "no reason": the host can hold it, or applied it. The words are in
/// `contracts/u5-roles.md` and the TS mirror; the host never sends text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum Reason {
    /// This build does not know the role.
    UnknownRole = 1,
    /// This build was made without the part the role needs.
    NotBuiltIn = 2,
    /// The role does not run on this operating system.
    PlatformUnsupported = 3,
    /// The role needs a system install; this is a user install.
    UserInstall = 4,
    /// The role needs the mesh and this host has no mesh key.
    NotInMesh = 5,
    /// The host has no durable identity key to sign with.
    NoDurableIdentity = 6,
    /// The host has not verified the signed roster from its anchor.
    RosterNotVerified = 7,
    /// Too little free disk for the role.
    LowDisk = 8,
    /// The host's own settings forbid the role.
    LocalPolicy = 9,
}

impl Reason {
    /// Every reason, in code order.
    pub const ALL: [Self; 9] = [
        Self::UnknownRole,
        Self::NotBuiltIn,
        Self::PlatformUnsupported,
        Self::UserInstall,
        Self::NotInMesh,
        Self::NoDurableIdentity,
        Self::RosterNotVerified,
        Self::LowDisk,
        Self::LocalPolicy,
    ];

    /// The wire code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The reason for a wire code; `0` and unknown codes are `None`.
    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.code() == code)
    }
}

/// Write an optional reason as its code, `0` for none.
fn write_reason(w: &mut Writer, reason: Option<Reason>) {
    w.u16(reason.map_or(0, Reason::code));
}

/// Read a reason code; `0` is none, an unknown code is refused.
fn read_reason(r: &mut Reader<'_>) -> Result<Option<Reason>, DecodeError> {
    match r.u16()? {
        0 => Ok(None),
        code => Reason::from_code(code)
            .map(Some)
            .ok_or(DecodeError::InvalidValue("reason")),
    }
}

/// One line of a capability report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    /// The role's tag ([`crate::roles::HostRole::tag`]).
    pub role: TagId,
    /// `None` when the host can hold the role now.
    pub refusal: Option<Reason>,
}

/// What happened to one role tag on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleState {
    /// The host took the role and is serving it.
    Applied,
    /// The host refused the role; its tag stays in the roster but grants
    /// nothing until a later status says applied.
    Refused(Reason),
    /// The tag left the roster and the host has let the role go.
    Released,
}

/// A Secrets vault ID in its 16 raw bytes (`vault_` + 32 hex on the wire
/// of the Secrets plugin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultKey(pub [u8; 16]);

impl VaultKey {
    /// Parse the Secrets plugin's text form, `vault_<32 lowercase hex>`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let hex = text.strip_prefix("vault_")?;
        if hex.len() != 32 {
            return None;
        }
        let mut out = [0; 16];
        // 32 hex digits give exactly 16 pairs, so no remainder is left over.
        let (pairs, _) = hex.as_bytes().as_chunks::<2>();
        for (slot, &[high, low]) in out.iter_mut().zip(pairs) {
            *slot = (nibble(high)? << 4) | nibble(low)?;
        }
        Some(Self(out))
    }
}

/// One lowercase hex digit.
const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// The write a save receipt stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveReceipt {
    /// The vault.
    pub vault: VaultKey,
    /// The generation the write replaced (`0` for the first write).
    pub expected_generation: u64,
    /// The generation the write made; greater than `expected_generation`.
    pub generation: u64,
    /// SHA-256 of the exact bytes the vault's write proof signs.
    pub write_digest: [u8; 32],
    /// The vault write key's short form ([`CompositeKey::sha256`]).
    pub write_key: [u8; 32],
    /// SHA-256 of the stored ciphertext.
    pub ciphertext_sha256: [u8; 32],
}

/// The kind-specific part of a statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Roles the host could hold, strictly ascending by tag.
    Capability(Vec<Capability>),
    /// The host's answer to one role tag.
    RoleStatus {
        /// The role's tag.
        role: TagId,
        /// What the host did.
        state: RoleState,
    },
    /// One stored Secrets write.
    SaveReceipt(SaveReceipt),
}

impl Body {
    /// The marker this kind starts with.
    #[must_use]
    pub const fn marker(&self) -> [u8; 4] {
        match self {
            Self::Capability(_) => CAPABILITY_MARKER,
            Self::RoleStatus { .. } => ROLE_STATUS_MARKER,
            Self::SaveReceipt(_) => SAVE_RECEIPT_MARKER,
        }
    }

    /// The context this kind is signed under.
    #[must_use]
    pub const fn context(&self) -> &'static str {
        match self {
            Self::Capability(_) => contexts::CAPABILITY,
            Self::RoleStatus { .. } => contexts::ROLE_STATUS,
            Self::SaveReceipt(_) => contexts::SAVE_RECEIPT,
        }
    }
}

/// One host statement before it is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// The deployment the host belongs to.
    pub deployment: DeploymentId,
    /// The signing host.
    pub host: InstallationId,
    /// The roster generation the host had verified when it signed. A reader
    /// checks the host's key at this generation or a later one.
    pub roster_generation: Digest,
    /// Unix seconds, host clock.
    pub issued_at: u64,
    /// What the host says.
    pub body: Body,
}

impl Statement {
    /// The canonical bytes the signature covers.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(HEAD_BYTES + 128);
        w.raw(&self.body.marker());
        w.raw(&self.deployment.0);
        w.raw(&self.host.0);
        w.raw(&self.roster_generation.0);
        w.u64(self.issued_at);
        match &self.body {
            Body::Capability(lines) => {
                w.u16(u16::try_from(lines.len()).unwrap_or(u16::MAX));
                for line in lines {
                    w.raw(&line.role.0);
                    write_reason(&mut w, line.refusal);
                }
            }
            Body::RoleStatus { role, state } => {
                w.raw(&role.0);
                let (code, reason) = match state {
                    RoleState::Applied => (1, None),
                    RoleState::Refused(reason) => (2, Some(*reason)),
                    RoleState::Released => (3, None),
                };
                w.u8(code);
                write_reason(&mut w, reason);
            }
            Body::SaveReceipt(receipt) => {
                w.raw(&receipt.vault.0);
                w.u64(receipt.expected_generation);
                w.u64(receipt.generation);
                w.raw(&receipt.write_digest);
                w.raw(&receipt.write_key);
                w.raw(&receipt.ciphertext_sha256);
            }
        }
        w.into_bytes()
    }

    /// Read a statement from its canonical bytes.
    ///
    /// # Errors
    ///
    /// Any [`DecodeError`] for bytes that are not exactly one canonical
    /// statement: an unknown marker, an unsorted report, a refused status
    /// without a reason (or another status with one), a receipt whose
    /// generation does not move forward, or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let statement = Self::read(&mut r)?;
        r.finish()?;
        Ok(statement)
    }

    /// Read one statement and leave the reader after it.
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let marker: [u8; 4] = r.array()?;
        let deployment = DeploymentId(r.array()?);
        let host = InstallationId(r.array()?);
        let roster_generation = Digest(r.array()?);
        let issued_at = r.u64()?;
        let body = match marker {
            CAPABILITY_MARKER => {
                let count = usize::from(r.u16()?);
                r.check_count(count, MAX_CAPABILITY_ENTRIES, 18, "capability entries")?;
                let mut lines = Vec::with_capacity(count);
                for _ in 0..count {
                    lines.push(Capability {
                        role: TagId(r.array()?),
                        refusal: read_reason(r)?,
                    });
                }
                check_ascending(lines.iter().map(|line| line.role), "capability entries")?;
                Body::Capability(lines)
            }
            ROLE_STATUS_MARKER => {
                let role = TagId(r.array()?);
                let code = r.u8()?;
                let reason = read_reason(r)?;
                let state = match (code, reason) {
                    (1, None) => RoleState::Applied,
                    (2, Some(reason)) => RoleState::Refused(reason),
                    (3, None) => RoleState::Released,
                    _ => return Err(DecodeError::InvalidValue("role state")),
                };
                Body::RoleStatus { role, state }
            }
            SAVE_RECEIPT_MARKER => {
                let receipt = SaveReceipt {
                    vault: VaultKey(r.array()?),
                    expected_generation: r.u64()?,
                    generation: r.u64()?,
                    write_digest: r.array()?,
                    write_key: r.array()?,
                    ciphertext_sha256: r.array()?,
                };
                if receipt.generation <= receipt.expected_generation {
                    return Err(DecodeError::InvalidValue("receipt generation"));
                }
                Body::SaveReceipt(receipt)
            }
            _ => return Err(DecodeError::WrongFormat),
        };
        Ok(Self {
            deployment,
            host,
            roster_generation,
            issued_at,
            body,
        })
    }

    /// Sign with the host's identity key, giving the signed form.
    ///
    /// # Errors
    ///
    /// The signer's error when signing fails.
    pub fn sign(
        &self,
        key: &infraternal_sig::SecretKey,
    ) -> Result<Vec<u8>, infraternal_sig::Error> {
        let mut bytes = self.to_bytes();
        let signature = key.sign(self.body.context(), &bytes)?;
        bytes.extend_from_slice(signature.as_bytes());
        Ok(bytes)
    }

    /// Read a signed statement and check its signature against `key`, the
    /// identity key the caller found for the statement's host in a roster
    /// it verified. Returns the statement only when every byte verifies.
    ///
    /// The caller still checks that `deployment` is its own and that the
    /// host held `key` at `roster_generation` or later; this function only
    /// knows bytes and one key.
    ///
    /// # Errors
    ///
    /// [`RosterError::Decode`] for bytes that are not a canonical signed
    /// statement, [`RosterError::Signature`] when the signature does not
    /// verify under the statement kind's context.
    pub fn verify(signed: &[u8], key: &CompositeKey) -> Result<Self, RosterError> {
        let split = signed
            .len()
            .checked_sub(SIGNATURE_BYTES)
            .ok_or(DecodeError::Truncated)?;
        let (bytes, signature) = signed.split_at(split);
        let statement = Self::from_bytes(bytes)?;
        let mut raw = Box::new([0; SIGNATURE_BYTES]);
        raw.copy_from_slice(signature);
        crate::object::verify_with(
            key,
            statement.body.context(),
            bytes,
            &RawSignature(raw),
            "host statement",
        )?;
        Ok(statement)
    }
}

/// SHA-256 of a signed statement: how a [`crate::roles::SetHostTags`]
/// change names the capability report its approver saw.
#[must_use]
pub fn signed_digest(signed: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(signed).into()
}
