//! Checks the holder's original binding before a new Mac connection fetches a password.

use super::{
    MacHostPin, MacLogin, MacSessionChoice, MacSessionOffer, MacSshTarget,
    mac_carrier::{MacProbeGuard, probe_mac_with_guard},
};
use std::cell::OnceCell;
use std::io::{self, Write};
use std::sync::{Arc, RwLock};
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
pub struct MacRedialFence(Arc<RwLock<u64>>);

/// Identity of one reconnect attempt and handle for the holder to revoke it.
#[derive(Clone)]
pub struct MacRedialAttempt {
    /// Shared generation for this holder session.
    fence: Arc<RwLock<u64>>,
    /// Generation granted to this attempt.
    generation: u64,
}

impl MacRedialFence {
    /// Starts an attempt and invalidates earlier work.
    /// # Errors
    /// Refuses to wrap the generation counter or recover a poisoned fence.
    pub fn begin(&self) -> io::Result<MacRedialAttempt> {
        let mut generation = self.0.write().map_err(|_| ended())?;
        *generation = generation.checked_add(1).ok_or_else(ended)?;
        if *generation == u64::MAX {
            return Err(ended());
        }
        Ok(MacRedialAttempt {
            fence: Arc::clone(&self.0),
            generation: *generation,
        })
    }

    /// Invalidates any current attempt when the holder ends the session.
    pub fn cancel(&self) {
        if let Ok(mut generation) = self.0.write() {
            *generation = generation.saturating_add(1);
        }
    }
}

impl MacRedialAttempt {
    /// Revokes this attempt on permit, saved entry or Secrets authority changes.
    /// A stale handle cannot revoke a newer attempt.
    pub fn revoke(&self) {
        if let Ok(mut generation) = self.fence.write()
            && *generation == self.generation
        {
            *generation += 1;
        }
    }

    /// Whether the holder still recognizes this attempt.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.with_current(|| Ok(())).is_ok()
    }

    /// Compares attempts even when two holder sessions reuse generation numbers.
    fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.fence, &other.fence) && self.generation == other.generation
    }

    /// Holds authority through one short operation that must not reenter the fence.
    fn with_current<T>(&self, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let generation = self.fence.read().map_err(|_| ended())?;
        if *generation != self.generation {
            return Err(ended());
        }
        action()
    }
}

/// Authority for the one entry and attempt on this verified carrier.
pub struct MacRedialLease {
    /// Verified binding and permit expiry.
    authority: MacRedialAuthority,
}

impl MacRedialLease {
    /// Checks the attempt and permit while starting a short authorized operation.
    ///
    /// A credential store can use this around its compare-and-read step.
    /// The action must finish promptly and must not call revoke on this attempt.
    ///
    /// # Errors
    /// Refuses a revoked attempt or expired permit before running the action.
    pub fn with_current<T>(&self, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        self.authority.attempt.with_current(|| {
            if self
                .authority
                .permit_until
                .is_none_or(|until| until <= Instant::now())
            {
                return Err(denied("The Screen Sharing permit expired"));
            }
            action()
        })
    }
}

/// A completed reconnect whose result still belongs to its holder lease.
pub struct MacRedialResult {
    /// Kept private until the publication lease is acquired.
    login: MacLogin,
    /// The same lease that admitted credential fetch and carrier writes.
    lease: MacRedialLease,
}

impl MacRedialResult {
    /// Publishes a grant with the holder lease held for the brief publication.
    ///
    /// # Errors
    /// Refuses a late result from a cancelled attempt or expired permit.
    pub fn publish<T>(self, publish: impl FnOnce(MacLogin) -> io::Result<T>) -> io::Result<T> {
        let Self { login, lease } = self;
        lease.with_current(|| publish(login))
    }
}

/// Fresh approval from the holder for one session and one Secrets lock epoch.
pub struct MacUnlockApproval {
    /// The session named in the approval.
    pub session: String,
    /// The lock epoch under which the approval was given.
    pub lock_epoch: u64,
    /// The exact attempt named by the holder when it granted approval.
    pub attempt: MacRedialAttempt,
}

/// Current state read from the holder after the new Mac carrier is verified.
pub struct MacRedialAuthority {
    /// The holder registers this handle for revocation on permit, Secrets or entry changes
    /// before returning the authority.
    pub attempt: MacRedialAttempt,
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
/// authority. The supplier uses the lease around its compare-and-read of the
/// exact entry version. Blocking vault work must run outside that short guard.
/// An already open session never calls this redial entry point when Secrets locks.
///
/// # Errors
/// Refuses a different target, expired permit, changed binding, or locked Secrets
/// before asking the credential supplier.
pub fn probe_mac_redial(
    target: &MacSshTarget<'_>,
    deadline: Instant,
    original: &MacSessionBinding,
    attempt: &MacRedialAttempt,
    authority: impl FnOnce() -> io::Result<MacRedialAuthority>,
    credentials: impl FnOnce(
        &MacSavedCredential,
        &MacRedialLease,
    ) -> io::Result<(Zeroizing<String>, Zeroizing<String>)>,
    choose: impl FnOnce(MacSessionOffer) -> Option<MacSessionChoice>,
) -> io::Result<MacRedialResult> {
    if target.pin != &original.host_key {
        return Err(denied("The Mac identity changed"));
    }
    let lease = OnceCell::new();
    let guard = RedialGuard {
        attempt,
        lease: &lease,
    };
    let login = probe_mac_with_guard(
        target,
        deadline,
        &guard,
        || {
            let current = authority()?;
            check_authority(original, &current, attempt, Instant::now())?;
            let lease = lease.get_or_init(|| MacRedialLease { authority: current });
            lease.with_current(|| Ok(()))?;
            let credentials = credentials(&original.credential, lease)?;
            if credentials.0.as_str() != original.target_account {
                return Err(denied("The saved Mac account changed"));
            }
            Ok(credentials)
        },
        choose,
    )?;
    let lease = lease.into_inner().ok_or_else(ended)?;
    Ok(MacRedialResult { login, lease })
}

/// Uses the attempt before carrier admission and its holder lease after admission.
struct RedialGuard<'a> {
    /// Guards the credential-free part of the handshake.
    attempt: &'a MacRedialAttempt,
    /// The authorization granted on the verified carrier.
    lease: &'a OnceCell<MacRedialLease>,
}

impl MacProbeGuard for RedialGuard<'_> {
    /// Checks liveness and expiry without retaining a lock across blocking I/O.
    fn check(&self) -> io::Result<()> {
        match self.lease.get() {
            Some(lease) => lease.with_current(|| Ok(())),
            None => self.attempt.with_current(|| Ok(())),
        }
    }

    /// Holds the active attempt or lease for one nonblocking write.
    fn write(&self, writer: &mut dyn Write, bytes: &[u8]) -> io::Result<usize> {
        match self.lease.get() {
            Some(lease) => lease.with_current(|| writer.write(bytes)),
            None => self.attempt.with_current(|| writer.write(bytes)),
        }
    }
}

/// Describes a revoked or exhausted attempt without exposing its identity.
fn ended() -> io::Error {
    denied("The Screen Sharing reconnect attempt ended")
}

/// Checks all binding fields and invalidates approvals from other lock epochs.
fn check_authority(
    original: &MacSessionBinding,
    current: &MacRedialAuthority,
    attempt: &MacRedialAttempt,
    now: Instant,
) -> io::Result<()> {
    if !current.attempt.matches(attempt) || !attempt.is_current() {
        return Err(ended());
    }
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
                approval.session == original.session
                    && approval.lock_epoch == current.lock_epoch
                    && approval.attempt.matches(attempt)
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
        first.revoke();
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
        let Err(error) = probe_mac_redial(
            &target,
            Instant::now(),
            &original,
            &second,
            || panic!("cancelled attempt must not read authority"),
            |_, _| panic!("cancelled attempt must not fetch credentials"),
            |_| panic!("cancelled attempt must not receive a session offer"),
        ) else {
            panic!("cancelled attempt was admitted");
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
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

    /// Cancellation while reading authority must stop before the credential callback.
    #[test]
    fn cancellation_during_authority_stops_before_fetch() {
        use std::os::unix::fs::PermissionsExt;
        let template = std::env::temp_dir().join("vnc-redial-XXXXXX");
        let (fd, path) = nix::unistd::mkstemp(&template).unwrap();
        let mut fake = std::fs::File::from(fd);
        std::io::Write::write_all(
            &mut fake,
            b"#!/bin/sh\nprintf 'RFB 003.889\\n\\001\\036'\nexec cat >/dev/null\n",
        )
        .unwrap();
        fake.set_permissions(std::fs::Permissions::from_mode(0o700))
            .unwrap();
        drop(fake);
        for during_fetch in [false, true] {
            let original = fixture();
            let fence = MacRedialFence::default();
            let attempt = fence.begin().unwrap();
            let target = MacSshTarget {
                executable: &path,
                endpoint: ([127, 0, 0, 1], 22).into(),
                user: "fixture",
                identity_file: std::path::Path::new("/dev/null"),
                pin: &original.host_key,
            };
            let mut fetched = false;
            let now = Instant::now();
            let result = probe_mac_redial(
                &target,
                now + Duration::from_secs(2),
                &original,
                &attempt,
                || {
                    if !during_fetch {
                        fence.cancel();
                    }
                    Ok(MacRedialAuthority {
                        attempt: attempt.clone(),
                        binding: original.clone(),
                        permit_until: Some(now + Duration::from_secs(2)),
                        lock_epoch: 3,
                        unlocked: true,
                        approval: None,
                    })
                },
                |_, lease| {
                    fetched = true;
                    lease.with_current(|| Ok(()))?;
                    attempt.revoke();
                    Ok((
                        Zeroizing::new("mac".into()),
                        Zeroizing::new("test-only".into()),
                    ))
                },
                |_| None,
            );
            assert_eq!(fetched, during_fetch);
            let Err(error) = result else {
                panic!("cancelled attempt was admitted");
            };
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
        std::fs::remove_file(path).unwrap();
    }

    /// An invalid lease cannot start another wire write or publish a completed login.
    #[test]
    fn expired_or_revoked_lease_cannot_write_or_publish() {
        for revoked in [false, true] {
            let fence = MacRedialFence::default();
            let attempt = fence.begin().unwrap();
            let now = Instant::now();
            let expiry = if revoked {
                now + Duration::from_secs(5)
            } else {
                now
            };
            let lease = OnceCell::from(MacRedialLease {
                authority: MacRedialAuthority {
                    attempt: attempt.clone(),
                    binding: fixture(),
                    permit_until: Some(expiry),
                    lock_epoch: 3,
                    unlocked: true,
                    approval: None,
                },
            });
            let guard = RedialGuard {
                attempt: &attempt,
                lease: &lease,
            };
            if revoked {
                attempt.revoke();
            }
            let mut bytes = Vec::new();
            assert_eq!(
                guard.write(&mut bytes, b"fixture").unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(bytes, [] as [u8; 0]);
            let result = MacRedialResult {
                login: MacLogin {
                    width: 2,
                    height: 1,
                },
                lease: lease.into_inner().unwrap(),
            };
            let published: io::Result<()> =
                result.publish(|_| panic!("invalid lease must not publish"));
            assert_eq!(
                published.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    /// A valid carrier still needs the original device, account, permit and credential.
    #[test]
    fn redial_requires_the_original_binding() {
        let now = Instant::now();
        let original = fixture();
        let fence = MacRedialFence::default();
        let attempt = fence.begin().unwrap();
        let mut current = MacRedialAuthority {
            attempt: attempt.clone(),
            binding: original.clone(),
            permit_until: Some(now + Duration::from_secs(1)),
            lock_epoch: 3,
            unlocked: true,
            approval: None,
        };
        assert!(check_authority(&original, &current, &attempt, now).is_ok());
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
            assert!(check_authority(&original, &current, &attempt, now).is_err());
        }
        current.binding = original.clone();
        current.permit_until = Some(now);
        assert!(check_authority(&original, &current, &attempt, now).is_err());
        current.permit_until = None;
        assert!(check_authority(&original, &current, &attempt, now).is_err());
    }

    /// Unlocking by itself cannot restore redial after a lock.
    #[test]
    fn redial_requires_approval_for_this_session_and_lock_epoch() {
        let now = Instant::now();
        let original = fixture();
        let fence = MacRedialFence::default();
        let attempt = fence.begin().unwrap();
        let mut current = MacRedialAuthority {
            attempt: attempt.clone(),
            binding: original.clone(),
            permit_until: Some(now + Duration::from_secs(1)),
            lock_epoch: 4,
            unlocked: true,
            approval: None,
        };
        assert!(check_authority(&original, &current, &attempt, now).is_err());
        current.approval = Some(MacUnlockApproval {
            session: "other".into(),
            lock_epoch: 4,
            attempt: attempt.clone(),
        });
        assert!(check_authority(&original, &current, &attempt, now).is_err());
        current.approval = Some(MacUnlockApproval {
            session: original.session.clone(),
            lock_epoch: 4,
            attempt: attempt.clone(),
        });
        assert!(check_authority(&original, &current, &attempt, now).is_ok());
        let replacement = fence.begin().unwrap();
        current.attempt = replacement.clone();
        assert!(check_authority(&original, &current, &replacement, now).is_err());
        current.approval.as_mut().unwrap().attempt = replacement.clone();
        assert!(check_authority(&original, &current, &replacement, now).is_ok());
        let attempt = replacement;
        current.lock_epoch = 5;
        assert!(check_authority(&original, &current, &attempt, now).is_err());
        current.lock_epoch = 4;
        current.unlocked = false;
        assert!(check_authority(&original, &current, &attempt, now).is_err());
    }
}
