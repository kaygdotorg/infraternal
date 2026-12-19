//! The machine roster: the authority for machine identity (D449, #763).
//!
//! A peer trusts a machine while that machine's key is in the latest roster
//! it has verified. There are no expiring machine certificates, no renewal
//! and no signing key on the coordinator. Administrators sign roster changes
//! on their own devices with a passkey-unlocked D434 composite key; the
//! roster keeper orders them; every peer verifies the chain from a genesis
//! digest it pinned out of band. Design: `docs/design/roster-authority.md`.
//!
//! # Pieces
//!
//! - [`record`], [`state`]: what the roster holds and the verified view peers
//!   look up on every connection ([`RosterState::authorizes`]: a hash-map
//!   lookup and a key comparison, no signature).
//! - [`object`]: genesis, change ([`Delta`]) and checkpoint, with one
//!   canonical encoding ([`codec`]) and fixed [`limits`].
//! - [`Verifier`]: applies changes in order from a pin, refuses gaps and
//!   unproven ancestry, and halts on a proven fork.
//! - [`PinStore`]: writes the verified roster durably before a new
//!   generation is used, and reloads it on start.
//! - [`gossip`]: the head tuple peers exchange on reconnect and what to do
//!   about a difference. No timers.
//! - [`build`], [`admin`]: building and signing genesis and proposals; admin
//!   key provisioning sits behind [`AdminKeyProvisioner`] (owner Q2 open).
//! - [`setup`]: join key secrets and their roster commitment.
//! - [`join_link`]: how a host joins by link with nothing to compare
//!   (D498): the offer, the three tags, the link and the proposal wire
//!   form the approver signs before the host proves its key.
//! - [`anchor_record`]: how a browser or the extension gets its first
//!   roster anchor without trusting the server (#897): the 240-byte
//!   record, the link and `tag_browser`, and the sealed pairing payload.
//! - [`permit`]: the permit publisher role's grant subkeys (owner Q3 a).
//! - [`cutover`]: the one-time genesis from a D168 inventory.
//! - `test_support` (feature `test-support`, tests only): an empty genesis followed by one
//!   signed `AddMachine` per machine, and a raw state encoder.
//! - `keeper` (feature `keeper`): the roster keeper (owner Q1 a), with its
//!   own SQLite database and key.
//!
//! # Example
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use infraternal_roster::{CompositeKey, GenesisPin, InstallationId, Verifier};
//! # let (genesis, pin): (Vec<u8>, GenesisPin) = unimplemented!();
//! # let (id, key): (InstallationId, CompositeKey) = unimplemented!();
//! let verifier = Verifier::from_genesis(&genesis, &pin)?;
//! let view = verifier.view();
//! if view.authorizes(&id, &key) {
//!     // The transport has already proven the peer holds `key`.
//! }
//! # Ok(()) }
//! ```

// `test-only-roster-genesis` builds a genesis signer with throwaway keys for proofs and
// harnesses (#801 U5). It exists only for debug test builds; a build without debug assertions is
// refused here, so no release or static image can carry it.
#[cfg(all(feature = "test-only-roster-genesis", not(debug_assertions)))]
compile_error!(
    "the test-only-roster-genesis feature is for debug test builds only and must never ship"
);

/// Admin signing keys and the provisioning trait (owner Q2 plugs in here).
pub mod admin;
/// The first anchor for browsers and the extension: the anchor record, the
/// browser link and its tag, and the sealed pairing payload (#897).
pub mod anchor_record;
/// Who may sign a change and what it may do; check, then commit.
mod apply;
/// Building and signing genesis and change proposals.
pub mod build;
/// The production genesis ceremony: offer, device signature, keeper countersignature (U5).
pub mod ceremony;
/// The one canonical byte encoding and its strict reader.
pub mod codec;
/// The one-time genesis from a D168 inventory.
pub mod cutover;
/// Decode and rule errors.
pub mod error;
/// Owner-only, crash-safe file helpers shared by the store and keeper.
mod fsutil;
/// Head tuple exchange and the next gossip step.
pub mod gossip;
/// A host's own verified roster: its pin on disk and the view it reads (U5 S3).
pub mod host_pin;
/// Capability reports, role statuses and save receipts a host signs (U5).
pub mod host_statement;
/// Opaque IDs and digests.
pub mod ids;
/// The join link: offer, tags, link and the proposal wire form (D498).
pub mod join_link;
/// The roster keeper: ordering and setup use counting (owner Q1 a).
#[cfg(feature = "keeper")]
pub mod keeper;
/// Fixed limits checked before allocation.
pub mod limits;
/// Genesis, change and checkpoint objects and their signature contexts.
pub mod object;
/// The permit publisher role and its grant subkeys (owner Q3 a).
pub mod permit;
/// Person signing keys for the hosts each person owns (R1-N (b)).
pub mod person;
/// Admin, person, machine, delegation, setup policy and retirement records.
pub mod record;
/// Host roles as signed tags, and the tag and rotation operations (U5).
pub mod roles;
/// Join key bearer secrets and their roster commitment.
pub mod setup;
/// The verified roster view and its lookup indexes.
pub mod state;
/// The durable pin store a peer reloads on start.
pub mod store;
/// TEST ONLY (feature `test-support`): fixtures that add machines by signed changes after an
/// empty genesis, and a raw state encoder for bad-input tests (#1134 S0-a).
#[cfg(feature = "test-support")]
pub mod test_support;
/// The peer-side verifier that applies changes from a pin.
pub mod verify;

pub use admin::{AdminKeyProvisioner, AdminSigner, LocalAdminKey, SignError};
pub use build::{
    GenesisBuilder, RoleKey, propose, propose_as_person, propose_host_tags,
    propose_host_tags_as_person, propose_rotation, prove_possession,
};
pub use error::{DecodeError, RosterError};
pub use gossip::{HeadTuple, Next, compare};
pub use host_pin::{HostPin, HostPinError, PinnedView};
pub use ids::{
    AccountId, AdminId, DelegationId, DeploymentId, Digest, InstallationId, PolicyId, RequestId,
    TagId,
};
pub use object::{
    Approver, Checkpoint, Delta, Genesis, GenesisPin, MachineKeyReplacement, Operation, Pin,
    SetupClaimOp,
};
pub use person::{LocalPersonKey, PersonSigner};
pub use record::{
    AdminRecord, CompositeKey, Delegation, InstallMode, MachineKind, MachineRecord, PersonRecord,
    Role, SetupPolicy,
};
pub use roles::{HostKeyRotation, HostRole, SetHostTags};
pub use state::RosterState;
pub use store::PinStore;
pub use verify::{Offer, Verifier};
