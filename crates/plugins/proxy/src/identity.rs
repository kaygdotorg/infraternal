//! Resolves the dedicated system account the rootful Traefik child runs as [#281].
//!
//! The account is `infraternal-proxy` ([`PROXY_ACCOUNT`]). Choosing its ID, creating it and
//! checking it for collisions is shared with infraternal's other service accounts and lives in
//! [`infraternal_plugin_api::system_account`], whose module doc explains the ID range and every
//! refusal. This module decides when the child runs as that account at all (only when the agent
//! is root and can reach the range) and repeats the process check before every child start.
//!
//! A rootless child runs as the agent's own account. That is refused outright for the
//! unprivileged system server's embedded infraternal agent ([`refuse_own_account`], D436): its
//! account owns the server's database and CA, and its unit has no cgroup delegation to contain
//! what Traefik forks, so no child starts and the reason names the fix instead.

use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
};

use infraternal_plugin_api::system_account::{self, PROXY_ACCOUNT};

/// Whether the caller can switch to and hand files to a separate proxy account.
#[must_use]
pub(crate) fn rootful() -> bool {
    if !nix::unistd::Uid::effective().is_root() {
        return false;
    }

    #[cfg(target_os = "linux")]
    {
        // Root in a user namespace that maps only a few IDs can't switch to or chown files for
        // an account in the proxy range, so it runs rootless.
        maps_proxy_range("/proc/self/uid_map") && maps_proxy_range("/proc/self/gid_map")
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Set once at start when this infraternal agent runs as the unprivileged system server's own
/// account; see [`refuse_own_account`].
static REFUSES_OWN_ACCOUNT: AtomicBool = AtomicBool::new(false);

/// What a proxy start says when [`refuse_own_account`] is on. The second sentence is the one
/// the server's own device already shows for refused shells (D436, #892).
pub const OWN_ACCOUNT_REFUSAL: &str = "This server runs without root, so its own infraternal \
     agent can't run the proxy. Install the infraternal agent on this device, or add another \
     device.";

/// Refuse every Traefik child from now on, because one would run as this process's own account
/// (D422, D436, #892).
///
/// The unprivileged system server starts its embedded infraternal agent as `infraternal-server`.
/// A rootless child runs as the agent's account, so a Traefik child there could read the
/// server's data, and without `Delegate=` in the server's hardened unit nothing contains what it
/// forks. The infraternal agent calls this when the server passes `--refuse-own-account`, before
/// it serves; a root agent or a per-user agent never does. [`child_ids`] then fails closed with
/// [`OWN_ACCOUNT_REFUSAL`] on every start path.
pub fn refuse_own_account() {
    REFUSES_OWN_ACCOUNT.store(true, Ordering::Release);
}

/// Child identity: the dedicated account when rootful, the caller's identity otherwise.
///
/// # Errors
/// Returns an error when the account can't be created or collides with another identity, and
/// `PermissionDenied` with [`OWN_ACCOUNT_REFUSAL`] when [`refuse_own_account`] is on and the
/// child would run as this process's account.
pub(crate) fn child_ids() -> io::Result<(u32, u32)> {
    child_ids_for(rootful(), REFUSES_OWN_ACCOUNT.load(Ordering::Acquire))
}

/// Fail closed before anything else when a child would run as this process's own account and
/// [`refuse_own_account`] is on. The supervisor calls it first, so a refused start does no
/// containment probe and logs no containment line that would hide the real reason.
///
/// # Errors
/// `PermissionDenied` with [`OWN_ACCOUNT_REFUSAL`].
pub(crate) fn refuse_if_own_account() -> io::Result<()> {
    own_account_refused(rootful(), REFUSES_OWN_ACCOUNT.load(Ordering::Acquire))
}

/// The refusal rule: only a rootless child (`!rootful`) with the switch on (`refuses`).
///
/// # Errors
/// `PermissionDenied` with [`OWN_ACCOUNT_REFUSAL`].
fn own_account_refused(rootful: bool, refuses: bool) -> io::Result<()> {
    if !rootful && refuses {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            OWN_ACCOUNT_REFUSAL,
        ));
    }
    Ok(())
}

/// [`child_ids`] with the two facts passed in, so the refusal is tested without root or a
/// process-wide switch: `rootful` from [`rootful`], `refuses` from [`refuse_own_account`].
///
/// # Errors
/// The same as [`child_ids`].
fn child_ids_for(rootful: bool, refuses: bool) -> io::Result<(u32, u32)> {
    own_account_refused(rootful, refuses)?;
    if rootful {
        system_account::ensure_account(PROXY_ACCOUNT)
    } else {
        Ok((
            nix::unistd::Uid::effective().as_raw(),
            nix::unistd::Gid::effective().as_raw(),
        ))
    }
}

/// Group shared by the agent's child-readable files and the child.
///
/// # Errors
/// Returns the same errors as [`child_ids`].
pub(crate) fn child_group() -> io::Result<u32> {
    child_ids().map(|(_, group)| group)
}

/// Refuse to start a rootful child while anything else runs as the proxy account.
///
/// # Errors
/// Returns `PermissionDenied` naming the collision, or a `/proc` read error.
pub(crate) fn verify_unshared() -> io::Result<()> {
    if !rootful() {
        return Ok(());
    }
    let (user, group) = system_account::ensure_account(PROXY_ACCOUNT)?;
    system_account::verify_unshared(PROXY_ACCOUNT, user, group)
}

/// Whether the user namespace map at `path` reaches every ID the proxy account may take.
#[cfg(target_os = "linux")]
fn maps_proxy_range(path: &str) -> bool {
    // One mapping from 0 must reach the top of the proxy range, so root can both stay root and
    // switch to any ID the account may have.
    let needed = u64::from(*system_account::ID_RANGE.end()) + 1;
    std::fs::read_to_string(path).is_ok_and(|mapping| {
        mapping.lines().any(|line| {
            let mut fields = line.split_whitespace().map(str::parse::<u64>);
            matches!(
                (fields.next(), fields.next(), fields.next()),
                (Some(Ok(0)), Some(Ok(_)), Some(Ok(length))) if length >= needed
            )
        })
    })
}

/// Tests of when the proxy child runs as its own account. Both need Linux: one reads the user
/// namespace maps, the other makes a user namespace.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(
        clippy::expect_used,
        reason = "The user namespace subprocess is required to exercise this identity boundary."
    )]

    use super::*;

    /// With the own-account switch on, a rootless child is refused with the sentence that names
    /// the fix; without it, the rootless child runs as this process, as before.
    #[test]
    fn own_account_refusal_stops_a_rootless_child() {
        let refused = child_ids_for(false, true).expect_err("refused");
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(refused.to_string(), OWN_ACCOUNT_REFUSAL);
        assert!(OWN_ACCOUNT_REFUSAL.contains("Install the infraternal agent on this device"));
        assert!(own_account_refused(false, true).is_err());
        assert!(
            own_account_refused(true, true).is_ok(),
            "a root agent is never refused"
        );
        assert!(own_account_refused(false, false).is_ok());
        assert_eq!(
            child_ids_for(false, false).expect("rootless child"),
            (
                nix::unistd::Uid::effective().as_raw(),
                nix::unistd::Gid::effective().as_raw()
            )
        );
    }

    /// Run as real root, the child resolves to `infraternal-proxy` with one ID from the range.
    /// Anywhere else it returns at once.
    #[test]
    fn the_rootful_child_runs_as_the_dedicated_account() {
        if !rootful() {
            return;
        }
        let (user, group) = child_ids().expect("resolve the proxy account");
        let account = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(user))
            .expect("read account database")
            .expect("account exists");
        assert_eq!(account.name, PROXY_ACCOUNT);
        assert_eq!(account.gid.as_raw(), group);
        assert!(
            system_account::ID_RANGE.contains(&user) && user == group,
            "the account takes one ID from the reserved range, never the account tools' \
             system allocation (999 on a stock host, shared with container images): {user}:{group}"
        );
    }

    /// Root inside a user namespace that maps only itself cannot reach the range, so it runs
    /// rootless. The test re-runs itself under `unshare` to get such a namespace.
    #[test]
    fn user_namespace_root_without_a_system_id_range_is_rootless() {
        const PROBE: &str = "INFRATERNAL_PROXY_IDENTITY_USERNS_PROBE";
        if std::env::var_os(PROBE).is_some() {
            assert!(nix::unistd::Uid::effective().is_root());
            assert!(!super::rootful());
            return;
        }

        let status = std::process::Command::new("unshare")
            .args(["--user", "--map-root-user", "--fork"])
            .arg(std::env::current_exe().expect("current test executable"))
            .args([
                "--exact",
                "identity::tests::user_namespace_root_without_a_system_id_range_is_rootless",
                "--nocapture",
            ])
            .env(PROBE, "1")
            .status()
            .expect("start user namespace identity probe");
        assert!(
            status.success(),
            "user namespace identity probe failed: {status}"
        );
    }
}
