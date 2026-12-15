//! Owns stable-by-default release settings, explicit edge opt-in and verified metadata as a removable server feature [16,198,201,226].
/// The file next to `SHA256SUMS` holding its composite ML-DSA-65 + Ed25519 signature (#823,
/// D434). The server checks it with `infraternal_sig::release`, which defines the same name.
pub const SIGNATURE_FILE: &str = "SHA256SUMS.csig";
/// The exact size of [`SIGNATURE_FILE`]: one raw composite signature.
pub const SIGNATURE_BYTES: u64 = 3373;
/// Switching to a staged release and the D295 undo (#211 S4).
#[cfg(feature = "server")]
pub mod apply;
pub mod descriptor;
#[cfg(feature = "server")]
pub mod latest;
pub mod pointer;
/// Retention of downloaded release folders on a server (keep newest 3 plus protected; #580).
#[cfg(feature = "server")]
pub mod retention;
#[cfg(feature = "server")]
pub mod service;
#[cfg(feature = "server")]
mod socket;
/// Release preferences and commit-time authority on the server database.
#[cfg(feature = "server")]
pub mod storage;
/// A caller the check always admits, for this crate's own tests.
#[cfg(all(test, feature = "server"))]
mod test_caller;
/// The server's own update check, download and staging (#211 S3).
#[cfg(feature = "server")]
pub mod update;
#[cfg(feature = "server")]
pub use socket::ReleasePlugin;
/// Installing a signed release folder by hand, to move an existing server onto the boot pointer (#211 S6).
#[cfg(feature = "server")]
pub mod adopt;
/// The applier trait the owner controls call for apply and rollback; the server implements it with S4 (#211 S5).
#[cfg(feature = "server")]
pub mod applier;
/// World-executable CLI copy and `/usr/local/bin/infraternal` link that follow server updates (#211).
#[cfg(feature = "server")]
pub mod cli_link;
/// The locked, reversible publish of the CLI copy and its link that `server init` and server
/// updates share (#1062).
#[cfg(feature = "server")]
pub mod cli_swap;
/// The unprivileged server's requests to the root release helper, and its reads of root's
/// release folder (D436, #892).
#[cfg(feature = "server")]
pub mod helper;
/// The bounded update history shown in the Updates row (#211 S5).
#[cfg(feature = "server")]
pub mod history;
/// Root's `installed.json` record and the request and result files the server and the
/// root release helper trade (D436, #892).
#[cfg(feature = "server")]
pub mod installed;
/// The web app build a release carries, and the rule that a release image serves it (#211 S6).
#[cfg(feature = "server")]
pub mod web;
