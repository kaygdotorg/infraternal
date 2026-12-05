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
//! - [`permit`]: the permit publisher role's grant subkeys (owner Q3 a).
//! - [`cutover`]: the one-time genesis from a D168 inventory.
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

pub mod admin;
mod apply;
pub mod build;
pub mod codec;
pub mod cutover;
pub mod error;
mod fsutil;
pub mod gossip;
pub mod ids;
#[cfg(feature = "keeper")]
pub mod keeper;
pub mod limits;
pub mod object;
pub mod permit;
pub mod record;
pub mod setup;
pub mod state;
pub mod store;
pub mod verify;

pub use admin::{AdminKeyProvisioner, AdminSigner, LocalAdminKey, SignError};
pub use build::{GenesisBuilder, RoleKey, propose, prove_possession};
pub use error::{DecodeError, RosterError};
pub use gossip::{HeadTuple, Next, compare};
pub use ids::{
    AccountId, AdminId, DelegationId, DeploymentId, Digest, InstallationId, PolicyId, RequestId,
    TagId,
};
pub use object::{Checkpoint, Delta, Genesis, GenesisPin, Operation, Pin, SetupClaimOp};
pub use record::{
    AdminRecord, CompositeKey, Delegation, InstallMode, MachineKind, MachineRecord, Role,
    SetupPolicy,
};
pub use state::RosterState;
pub use store::PinStore;
pub use verify::{Offer, Verifier};
