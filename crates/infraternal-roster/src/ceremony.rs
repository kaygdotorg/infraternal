//! The production genesis ceremony (#801 U5, D449, D491): the server offers,
//! the admin's device signs, the server's keeper countersigns.
//!
//! A deployment gets its roster once, in the owner's setup: the new account
//! signs it right after its passkey is made, and the setup finishes only
//! with it (D26 as amended by kayg on 2026-12-12; owner G6: no review
//! screen). A deliberate re-genesis (owner R1 (a)) runs the same steps.
//! The work is split so the server never signs for the admin:
//!
//! 1. **Offer, on the server.** [`GenesisOffer`] carries the new deployment
//!    ID, the delegation of the keeper key the server just made, the server's
//!    own host with the possession proof its infraternal agent signed
//!    ([`crate::cutover::prove_for_cutover`]), and the role tags genesis
//!    gives ([`GenesisRoles`]: the server host's assignments today, owner G6;
//!    never `secrets`, which genesis does not give, #1134).
//! 2. **Sign, on the admin's device.** [`sign_offer`] keeps only the entry
//!    of the named server host, and only if it is a host (join link §9,
//!    owner answer (b)): any other entry the server offers is left out with
//!    its roles, and those hosts re-join by link. It then runs
//!    [`plan_genesis_with_roles`] itself, so the device checks the
//!    possession proof; a server host whose proof is missing or wrong is
//!    refused (K1), and so is one whose own record already holds `secrets`
//!    (D537 Q3, #1134). The admitted tags are checked once more for `secrets`
//!    before anything is signed.
//!    It adds its own admin record and the keeper delegation and signs the
//!    genesis digest with its unlocked signer (Q5 (c): the seed its passkey
//!    PRF unwrapped). It sends [`AdminSignedGenesis::bytes`]: the signed part
//!    followed by the admin signatures.
//! 3. **Countersign, on the server.** [`countersign_genesis`] checks the
//!    bytes name exactly its own keeper key and that the result verifies like
//!    any genesis a peer receives, then appends the keeper signature. The
//!    server opens its keeper with the result (`Keeper::create`).
//!
//! What the server could still do here: offer a server host whose key it
//! holds itself (it carries the proof, and a proof only shows that whoever
//! made the record holds its key). The server's own host is the server's by
//! definition (D436), so that costs nothing new; no remote host is trusted
//! this way.
//!
//! # Offer wire format
//!
//! Big-endian, built on [`crate::codec`]:
//!
//! ```text
//! "IGO1" | deployment [32] | keeper delegation
//!        | u16 count, then per host: machine record | option(proof [3373])
//!                                    | option(legacy fingerprint [32])
//!        | option(server host installation [16])
//!        | u16 count, ascending installation [16]
//!                     | u16 count, ascending role tag [16]
//! ```
//!
//! Role tags in the carried list must be contract role tags
//! (`contracts/u5-roles.md` §2); anything else is refused at decode.

use crate::admin::AdminSigner;
use crate::build::RoleKey;
use crate::codec::{Reader, Writer, check_ascending};
use crate::cutover::{GenesisRoles, InventoryEntry, SetAside, plan_genesis_with_roles};
use crate::error::{DecodeError, RosterError};
use crate::ids::{DeploymentId, Digest, InstallationId, TagId};
use crate::object::{
    Genesis, GenesisPin, HEADER_BYTES, Header, ObjectType, RawSignature, contexts, domains,
};
use crate::record::{AdminRecord, CompositeKey, Delegation, MachineKind, MachineRecord, Role};
use crate::roles::HostRole;
use crate::state::RosterState;
use infraternal_sig::SIGNATURE_BYTES;

/// The label of a person's roster signer seed wrap (Q5 (c)): the HKDF-SHA-256 info and the
/// AES-256-GCM additional data that seal the 64-byte seed under one passkey's PRF output for
/// [`SIGNER_PRF_LABEL`]'s input, each followed by `|<user ID>|<credential ID>`. The wrap is made and
/// opened on the person's device (`apps/tracer/src/roster-signer.ts`); the server stores it and
/// cannot open it. v2: sealed under the signer's own PRF input, never the sign-in input that opens
/// the account key (#926 P2-1). In the U5 label registry (`roles::tests::every_label_is_unique`).
pub const SIGNER_WRAP_LABEL: &str = "infraternal/roster/signer-wrap/v2";

/// The domain label that starts a roster signer PRF input:
/// `SHA-256(label | 0x00 | salt [32] | account [16] | credential ID)`, the salt being the wrap's own,
/// drawn by the device when it first seals (#926 P2-1 and the orch's salt separation). Only a
/// ceremony asks a passkey for it, never a routine sign-in (`apps/tracer/src/roster-signer.ts`). In
/// the U5 label registry (`roles::tests::every_label_is_unique`).
pub const SIGNER_PRF_LABEL: &str = "infraternal/roster/signer-prf/v1";

/// The marker that starts an encoded [`GenesisOffer`].
const OFFER_MARKER: &[u8; 4] = b"IGO1";

/// What the server offers the admin's device: everything genesis needs
/// except the admin's own record and signature.
#[derive(Debug, Clone)]
pub struct GenesisOffer {
    /// The new deployment, drawn by the server for this ceremony.
    pub deployment: DeploymentId,
    /// The delegation of the keeper key the server holds for this ceremony.
    pub keeper: Delegation,
    /// Today's hosts, each with its own possession proof when it answered.
    pub inventory: Vec<InventoryEntry>,
    /// The role tags genesis gives on top of what each host asked for.
    pub roles: GenesisRoles,
}

impl GenesisOffer {
    /// The canonical encoding (module docs).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(
            64 + self.inventory.len() * (crate::limits::MACHINE_RECORD_MIN_BYTES + SIGNATURE_BYTES),
        );
        w.raw(OFFER_MARKER);
        w.raw(&self.deployment.0);
        self.keeper.write(&mut w);
        w.u16(count16(self.inventory.len()));
        for entry in &self.inventory {
            entry.record.write(&mut w);
            w.option(entry.proof.as_ref(), |w, proof| proof.write(w));
            w.option(entry.legacy_fingerprint.as_ref(), |w, print| w.raw(print));
        }
        w.option(self.roles.server_host.as_ref(), |w, host| w.raw(&host.0));
        w.u16(count16(self.roles.carried.len()));
        for (host, roles) in &self.roles.carried {
            w.raw(&host.0);
            let mut tags: Vec<TagId> = roles.iter().map(|role| role.tag()).collect();
            tags.sort_unstable();
            w.u16(count16(tags.len()));
            for tag in tags {
                w.raw(&tag.0);
            }
        }
        w.into_bytes()
    }

    /// Decode an offer, refusing anything but the canonical encoding.
    ///
    /// # Errors
    ///
    /// A [`DecodeError`] for a wrong marker, a count over its limit,
    /// unsorted or unknown role tags, truncation or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RosterError> {
        if bytes.len() > crate::limits::MAX_SNAPSHOT_BYTES {
            return Err(DecodeError::OverLimit("genesis offer bytes").into());
        }
        let mut r = Reader::new(bytes);
        if r.take(4)? != OFFER_MARKER {
            return Err(DecodeError::WrongFormat.into());
        }
        let deployment = DeploymentId(r.array()?);
        let keeper = Delegation::read(&mut r)?;
        let count = usize::from(r.u16()?);
        r.check_count(
            count,
            crate::limits::MAX_MACHINES,
            crate::limits::MACHINE_RECORD_MIN_BYTES + 2,
            "offered hosts",
        )?;
        let mut inventory = Vec::with_capacity(count);
        for _ in 0..count {
            let record = MachineRecord::read(&mut r)?;
            let proof = r.option(RawSignature::read)?;
            let legacy_fingerprint = r.option(Reader::array::<32>)?;
            inventory.push(InventoryEntry {
                record,
                proof,
                legacy_fingerprint,
            });
        }
        let server_host = r.option(|r| r.array().map(InstallationId))?;
        let mut roles = GenesisRoles {
            server_host,
            ..GenesisRoles::default()
        };
        let hosts = usize::from(r.u16()?);
        r.check_count(hosts, crate::limits::MAX_MACHINES, 16 + 2, "carried hosts")?;
        let mut previous: Option<InstallationId> = None;
        for _ in 0..hosts {
            let host = InstallationId(r.array()?);
            if previous.is_some_and(|before| before >= host) {
                return Err(DecodeError::Unsorted("carried hosts").into());
            }
            previous = Some(host);
            let count = usize::from(r.u16()?);
            r.check_count(count, HostRole::ALL.len(), 16, "carried roles")?;
            let mut tags = Vec::with_capacity(count);
            for _ in 0..count {
                tags.push(TagId(r.array()?));
            }
            check_ascending(tags.iter(), "carried roles")?;
            let set = roles.carried.entry(host).or_default();
            for tag in &tags {
                set.insert(
                    HostRole::from_tag(tag).ok_or(DecodeError::InvalidValue("carried role tag"))?,
                );
            }
        }
        r.finish()?;
        Ok(Self {
            deployment,
            keeper,
            inventory,
            roles,
        })
    }
}

/// A genesis the admin's device signed, for the server's keeper to
/// countersign.
#[derive(Debug, Clone)]
pub struct AdminSignedGenesis {
    /// The signed part of the genesis followed by every admin signature.
    pub bytes: Vec<u8>,
    /// The pin the finished genesis will have; the device keeps it as the
    /// account's roster anchor.
    pub pin: GenesisPin,
    /// Entries left out and why: first every entry that is not the server's own host (join
    /// link §9), then the server host if the plan set it aside, each in inventory order.
    pub set_aside: Vec<(InstallationId, SetAside)>,
    /// Roles that did not fit a host's tag limit.
    pub roles_left_out: Vec<(InstallationId, HostRole)>,
}

/// A complete, verified genesis, ready for `Keeper::create`.
#[derive(Debug, Clone)]
pub struct CountersignedGenesis {
    /// The genesis bytes every peer verifies.
    pub genesis: Vec<u8>,
    /// Its pin.
    pub pin: GenesisPin,
    /// The verified state.
    pub state: RosterState,
}

/// Sign `offer` on the admin's device (module docs, step 2).
///
/// `record` is the admin record the device puts into genesis for `signer`;
/// it must be the signer's own ID and key.
///
/// # Errors
///
/// [`RosterError::Signature`] when `record` is not `signer`'s or signing
/// fails; [`RosterError::Refused`] when the offered delegation is not a
/// keeper, the server host is not named or was set aside (owner K1), or a
/// record genesis would admit holds `secrets` (#1134); or the invariant the
/// assembled genesis breaks. Every refusal comes before the admin signs.
pub fn sign_offer(
    offer: GenesisOffer,
    signer: &dyn AdminSigner,
    record: AdminRecord,
) -> Result<AdminSignedGenesis, RosterError> {
    if signer.admin_id() != record.admin_id || signer.public_key() != record.key {
        return Err(RosterError::Signature(
            "the admin record is not this signer's",
        ));
    }
    if offer.keeper.role != Role::Keeper {
        return Err(RosterError::Refused(
            "the offered delegation is not a keeper",
        ));
    }
    // K1: genesis needs the server host's own infraternal agent, which answers for the
    // server's host record (and the relay role it carries); an offer without it is refused,
    // never skipped. That host never gets `secrets` here (D537 Q3, #1134).
    let Some(server_host) = offer.roles.server_host else {
        return Err(RosterError::Refused("the offer names no server host"));
    };
    // Join link §9 (owner answer (b)): genesis holds the server's own host only. Every other
    // entry is left out here, on the device, whatever the server offered, and so are its
    // carried roles; remote hosts re-join by link.
    let mut set_aside: Vec<(InstallationId, SetAside)> = Vec::new();
    let mut inventory = Vec::new();
    for entry in offer.inventory {
        let id = entry.record.installation_id;
        if entry.record.kind != MachineKind::Host {
            set_aside.push((id, SetAside::NotAHost));
        } else if id != server_host {
            set_aside.push((id, SetAside::RemoteHost));
        } else {
            inventory.push(entry);
        }
    }
    let mut roles = offer.roles;
    roles.carried.retain(|host, _| *host == server_host);
    let plan = plan_genesis_with_roles(offer.deployment, inventory, &roles);
    if plan.set_aside.iter().any(|(entry, why)| {
        *why == SetAside::HoldsSecrets && entry.record.installation_id == server_host
    }) {
        return Err(RosterError::Refused(
            "the server host's record holds the secrets role",
        ));
    }
    if !plan
        .admitted
        .iter()
        .any(|record| record.installation_id == server_host)
    {
        return Err(RosterError::Refused(
            "the server host did not prove its key",
        ));
    }
    // No admitted record may hold `secrets` (#1134). The plan already sets such a record
    // aside; this is the last check before the admin signs, and it refuses rather than edits.
    if plan.admitted.iter().any(crate::cutover::holds_secrets) {
        return Err(RosterError::Refused(
            "a genesis record holds the secrets role",
        ));
    }
    set_aside.extend(
        plan.set_aside
            .iter()
            .map(|(entry, why)| (entry.record.installation_id, *why)),
    );
    let (bytes, pin) = plan
        .builder
        .admin(record)
        .delegation(offer.keeper)
        .sign_admins(&[signer])?;
    Ok(AdminSignedGenesis {
        bytes,
        pin,
        set_aside,
        roles_left_out: plan.roles_left_out,
    })
}

/// Countersign an admin-signed genesis with the server's keeper key (module
/// docs, step 3).
///
/// Checked before the keeper signs: the bytes are a generation-zero genesis
/// whose state decodes and holds every roster invariant, and its one keeper
/// delegation is exactly `keeper`. The result is then verified the way every
/// peer verifies genesis, admin signatures included.
///
/// # Errors
///
/// [`RosterError::Signature`] when the genesis names another keeper or an
/// admin signature does not verify; any decode or invariant error.
pub fn countersign_genesis(
    bytes: &[u8],
    keeper: &RoleKey,
) -> Result<CountersignedGenesis, RosterError> {
    if bytes.len() > crate::limits::MAX_SNAPSHOT_BYTES - SIGNATURE_BYTES {
        return Err(DecodeError::OverLimit("genesis bytes").into());
    }
    let header = Header::peek(bytes)?;
    if header.object_type != ObjectType::Genesis {
        return Err(RosterError::WrongObjectType);
    }
    if header.generation != 0 || header.parent != Digest::ZERO {
        return Err(DecodeError::InvalidValue("genesis header").into());
    }
    // The admin count sits right after the header and the 8-byte
    // last-accepted time, as in `Genesis::verify`.
    let admin_count = bytes
        .get(HEADER_BYTES + 8..HEADER_BYTES + 10)
        .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        .ok_or(DecodeError::Truncated)?;
    let signed_len = bytes
        .len()
        .checked_sub(admin_count * SIGNATURE_BYTES)
        .filter(|&len| len >= HEADER_BYTES + 10)
        .ok_or(DecodeError::Truncated)?;
    let mut body = Reader::new(&bytes[HEADER_BYTES..signed_len]);
    let state = RosterState::read_body(&mut body, header.deployment, 0, Digest::ZERO)?;
    body.finish()?;
    state.check_invariants()?;
    let public = CompositeKey::from_public(keeper.secret.public_key());
    let named = state.keeper();
    if named.delegation_id != keeper.delegation_id || named.key != public {
        return Err(RosterError::Signature("genesis names another keeper"));
    }
    let digest = Digest::of(domains::GENESIS, &[&bytes[..signed_len]]);
    let pin = GenesisPin {
        deployment: header.deployment,
        digest,
    };
    let signature = keeper
        .sign(contexts::GENESIS, &digest.0)
        .map_err(|_| RosterError::Signature("keeper could not sign genesis"))?;
    let mut genesis = Vec::with_capacity(bytes.len() + SIGNATURE_BYTES);
    genesis.extend_from_slice(bytes);
    genesis.extend_from_slice(&signature.0[..]);
    // The same check every peer runs: admin signatures, keeper signature,
    // canonical form.
    let state = Genesis::verify(&genesis, &pin)?;
    Ok(CountersignedGenesis {
        genesis,
        pin,
        state,
    })
}

/// A count the limits above keep within `u16`.
fn count16(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX)
}
