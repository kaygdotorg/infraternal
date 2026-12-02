//! Checks the holder's original binding before a new Mac connection fetches a password.

use super::{
    MacHostPin, MacLogin, MacSessionChoice, MacSessionOffer, MacSshTarget,
    mac_carrier::probe_mac_with_guard,
};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use zeroize::Zeroizing;

/// The exact saved entry used for the first connection.
#[derive(Clone, Eq, PartialEq)]
pub struct MacSavedCredential {
    /// Vault identity from the credential store.
    pub vault: String,
    /// Stable entry identity within the vault.
    pub entry: String,
    /// Changes when the saved credential changes, even for the same entry.
    pub version: u64,
}

/// Values held by the node for one already admitted session.
#[derive(Clone)]
pub struct MacSessionBinding {
    /// Opaque session identity issued by the holder.
    pub session: String,
    /// Authenticated viewer device.
    pub device: String,
    /// Authenticated Infraternal account.
    pub account: String,
    /// Account used on the Mac.
    pub target_account: String,
    /// Host key checked on the same connection as the account login.
    pub host_key: MacHostPin,
    /// Signed permit identity checked by the holder.
    pub permit: String,
    /// Saved entry and version used by the first login.
    pub credential: MacSavedCredential,
    /// Secrets lock epoch recorded at original admission.
    pub lock_epoch_at_open: u64,
}

/// Invalidates old work when the holder begins or cancels a reconnect attempt.
#[derive(Default)]
pub struct MacRedialFence(AtomicU64);

/// Borrowed identity of the reconnect attempt that the holder can still publish.
pub struct MacRedialAttempt<'a> {
    /// Advances when the holder supersedes or cancels an attempt.
    fence: &'a MacRedialFence,
    /// Generation granted to this attempt.
    generation: u64,
}

impl MacRedialFence {
    /// Starts an attempt and invalidates earlier work.
    /// # Errors
    /// Refuses to wrap the generation counter.
    pub fn begin(&self) -> io::Result<MacRedialAttempt<'_>> {
        let next = self.advance()?;
        if next == u64::MAX {
            return Err(denied("The Screen Sharing reconnect fence expired"));
        }
        Ok(MacRedialAttempt {
            fence: self,
            generation: next,
        })
    }

    /// Invalidates the current attempt without taking ownership of its I/O.
    pub fn cancel(&self) {
        let _ = self.advance();
    }

    /// Reserves the next generation without wrapping stale work back into authority.
    fn advance(&self) -> io::Result<u64> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            })
            .map(|previous| previous + 1)
            .map_err(|_| denied("The Screen Sharing reconnect fence expired"))
    }
}

impl MacRedialAttempt<'_> {
    /// Checks ownership before using the attempt or publishing its result.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.fence.0.load(Ordering::Acquire) == self.generation
    }
}

/// Fresh approval from the holder for one session and one Secrets lock epoch.
pub struct MacUnlockApproval {
    /// The session named in the approval.
    pub session: String,
    /// The lock epoch under which the approval was given.
    pub lock_epoch: u64,
}

/// Current state read from the holder after the new Mac carrier is verified.
pub struct MacRedialAuthority {
    /// Current binding from the authenticated viewer, permit and entry store.
    pub binding: MacSessionBinding,
    /// Expiry of the verified permit. A revoked or missing permit supplies no expiry.
    pub permit_until: Option<Instant>,
    /// The latest Secrets lock epoch. It advances on every lock.
    pub lock_epoch: u64,
    /// Whether Secrets can release the entry now.
    pub unlocked: bool,
    /// A fresh session-specific approval, if needed after a lock.
    pub approval: Option<MacUnlockApproval>,
}

/// Opens a new carrier and rechecks the holder's current state just before fetch.
///
/// The holder supplies the original binding and a callback that reads current
/// authority. The credential supplier gets the exact approved entry version.
/// An already open session never calls this redial entry point when Secrets locks.
///
/// # Errors
/// Refuses a different target, expired permit, changed binding, or locked Secrets
/// before asking the credential supplier.
pub fn probe_mac_redial(
    target: &MacSshTarget<'_>,
    deadline: Instant,
    original: &MacSessionBinding,
    attempt: &MacRedialAttempt<'_>,
    authority: impl FnOnce() -> io::Result<MacRedialAuthority>,
    credentials: impl FnOnce(&MacSavedCredential) -> io::Result<(Zeroizing<String>, Zeroizing<String>)>,
    choose: impl FnOnce(MacSessionOffer) -> Option<MacSessionChoice>,
) -> io::Result<MacLogin> {
    if target.pin != &original.host_key {
        return Err(denied("The Mac identity changed"));
    }
    probe_mac_with_guard(
        target,
        deadline,
        &|| attempt.is_current(),
        || {
            let current = authority()?;
            check_authority(original, &current, Instant::now())?;
            let credentials = credentials(&original.credential)?;
            if credentials.0.as_str() != original.target_account {
                return Err(denied("The saved Mac account changed"));
            }
            Ok(credentials)
        },
        choose,
    )
}

/// Checks all binding fields and invalidates approvals from other lock epochs.
fn check_authority(
    original: &MacSessionBinding,
    current: &MacRedialAuthority,
    now: Instant,
) -> io::Result<()> {
    let binding = &current.binding;
    if binding.host_key != original.host_key {
        return Err(denied("The Mac identity changed"));
    }
    if binding.credential != original.credential
        || binding.target_account != original.target_account
    {
        return Err(denied("The saved Mac credential changed"));
    }
    if binding.session != original.session
        || binding.device != original.device
        || binding.account != original.account
        || binding.permit != original.permit
        || current.permit_until.is_none_or(|until| until <= now)
    {
        return Err(denied(
            "The Screen Sharing permit is no longer valid for this session",
        ));
    }
    if !current.unlocked
        || current.lock_epoch < original.lock_epoch_at_open
        || (current.lock_epoch != original.lock_epoch_at_open
            && !current.approval.as_ref().is_some_and(|approval| {
                approval.session == original.session && approval.lock_epoch == current.lock_epoch
            }))
    {
        return Err(denied("Unlock Secrets to reconnect"));
    }
    Ok(())
}

/// Reports a fixed denial without exposing credential or permit identifiers.
fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
mod tests {
    //! Redial must fail before fetching a changed entry or using stale approval.

    use super::*;
    use std::time::Duration;

    /// Replacing or cancelling an attempt prevents it from publishing a late grant.
    #[test]
    fn replacing_and_cancelling_redial_fences_old_work() {
        let fence = MacRedialFence::default();
        let first = fence.begin().unwrap();
        assert!(first.is_current());
        let second = fence.begin().unwrap();
        assert!(!first.is_current());
        assert!(second.is_current());
        fence.cancel();
        assert!(!second.is_current());
        let original = fixture();
        let target = MacSshTarget {
            executable: std::path::Path::new("/must-not-start"),
            endpoint: ([127, 0, 0, 1], 22).into(),
            user: "fixture",
            identity_file: std::path::Path::new("/dev/null"),
            pin: &original.host_key,
        };
        assert_eq!(
            probe_mac_redial(
                &target,
                Instant::now(),
                &original,
                &second,
                || panic!("cancelled attempt must not read authority"),
                |_| panic!("cancelled attempt must not fetch credentials"),
                |_| panic!("cancelled attempt must not receive a session offer"),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied,
        );
    }

    /// Builds a local test binding with synthetic identifiers.
    fn fixture() -> MacSessionBinding {
        MacSessionBinding {
            session: "session".into(),
            device: "device".into(),
            account: "account".into(),
            target_account: "mac".into(),
            host_key: MacHostPin::parse(&format!("ssh-ed25519 {}", "A".repeat(68))).unwrap(),
            permit: "permit".into(),
            lock_epoch_at_open: 3,
            credential: MacSavedCredential {
                vault: "vault".into(),
                entry: "entry".into(),
                version: 1,
            },
        }
    }

    /// A valid carrier still needs the original device, account, permit and credential.
    #[test]
    fn redial_requires_the_original_binding() {
        let now = Instant::now();
        let original = fixture();
        let mut current = MacRedialAuthority {
            binding: original.clone(),
            permit_until: Some(now + Duration::from_secs(1)),
            lock_epoch: 3,
            unlocked: true,
            approval: None,
        };
        assert!(check_authority(&original, &current, now).is_ok());
        for change in [
            |binding: &mut MacSessionBinding| binding.device.push('x'),
            |binding: &mut MacSessionBinding| binding.account.push('x'),
            |binding: &mut MacSessionBinding| binding.permit.push('x'),
            |binding: &mut MacSessionBinding| binding.credential.version += 1,
            |binding: &mut MacSessionBinding| binding.credential.entry.push('x'),
            |binding: &mut MacSessionBinding| binding.credential.vault.push('x'),
            |binding: &mut MacSessionBinding| binding.session.push('x'),
            |binding: &mut MacSessionBinding| binding.target_account.push('x'),
            |binding: &mut MacSessionBinding| {
                binding.host_key =
                    MacHostPin::parse(&format!("ssh-ed25519 {}", "B".repeat(68))).unwrap();
            },
        ] as [fn(&mut MacSessionBinding); 9]
        {
            current.binding = original.clone();
            change(&mut current.binding);
            assert!(check_authority(&original, &current, now).is_err());
        }
        current.binding = original.clone();
        current.permit_until = Some(now);
        assert!(check_authority(&original, &current, now).is_err());
        current.permit_until = None;
        assert!(check_authority(&original, &current, now).is_err());
    }

    /// Unlocking by itself cannot restore redial after a lock.
    #[test]
    fn redial_requires_approval_for_this_session_and_lock_epoch() {
        let now = Instant::now();
        let original = fixture();
        let mut current = MacRedialAuthority {
            binding: original.clone(),
            permit_until: Some(now + Duration::from_secs(1)),
            lock_epoch: 4,
            unlocked: true,
            approval: None,
        };
        assert!(check_authority(&original, &current, now).is_err());
        current.approval = Some(MacUnlockApproval {
            session: "other".into(),
            lock_epoch: 4,
        });
        assert!(check_authority(&original, &current, now).is_err());
        current.approval = Some(MacUnlockApproval {
            session: original.session.clone(),
            lock_epoch: 4,
        });
        assert!(check_authority(&original, &current, now).is_ok());
        current.lock_epoch = 5;
        assert!(check_authority(&original, &current, now).is_err());
        current.lock_epoch = 4;
        current.unlocked = false;
        assert!(check_authority(&original, &current, now).is_err());
    }
}
