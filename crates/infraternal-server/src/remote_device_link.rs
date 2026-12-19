//! The server's end of a device's leg-B link (#580, slice 1): admit an
//! iPhone's certificate with the device guard, exchange Hellos, and hold a
//! link that serves nothing.
//!
//! A `device` is a phone that joins the mesh. It has no uid and runs no
//! infraternal agent, so nothing here may ever give it a terminal, a session,
//! a login, host facts, SSH or a mesh action. That is enforced by
//! construction rather than by checks spread over the host code:
//! - the device is admitted only by [`EnrollmentStore::admit_device`], which
//!   returns a [`DeviceAuthority`] (no uid, no mode). The host guard
//!   ([`crate::remote_guard::AuthorityGuard`]) never sees it;
//! - the link is never published into [`crate::remote_runtime::RemoteHosts`],
//!   so no server code that opens terminals, lists sessions or calls host
//!   actions can find it;
//! - after the two Hellos the only frame the device may send is `Ping`, which
//!   gets its `Pong`. Any other frame, any further stream and any datagram
//!   closes the link with [`close::REFUSED`]. Nothing is answered first.
//!
//! What ends a held link, and how promptly:
//! - the device's removal (or any cut of its host in the shared revocation
//!   scope): at once, through the cut signal registered for the link;
//! - the certificate's `notAfter`: at that instant (a timer);
//! - a revocation of the certificate alone (the old certificate after an
//!   identity rotation): at once when the revoking write cuts the link's
//!   certificate slot after it commits (#1097); otherwise, for a revocation
//!   that cuts nothing, within [`RECHECK`], when the next `admit_device`
//!   read fails;
//! - the same device opening a newer link: at once, with [`close::REPLACED`];
//! - a ledger read that fails, or does not answer within [`LEDGER_DEADLINE`]:
//!   the link closes with [`close::UNAVAILABLE`], so that a stuck store can
//!   never keep a revoked device's link and can never look like a revocation.
//!
//! [`close::REVOKED`] is sent only for a cut or for a ledger that answered
//! "no" ([`NotAdmitted`]). The codes and what a device does with them are
//! documented in [`infraternal_link::device::close`].
//!
//! The recheck runs beside the frame loop: while it reads the ledger, Pings
//! are still answered and a removal or the expiry still closes the link at
//! once.
//!
//! (Tests shorten [`RECHECK`]; its production value is 10 s.)
//!
//! Limits: one live link per device (the newest wins), and at most
//! [`MAX_DEVICE_LINKS`] in all. Before admission a device uses the same
//! handshake lanes and per-source slots as every host; they are released
//! once the Hellos are done.

use crate::{
    enrollment::{DeviceAuthority, EnrollmentError, EnrollmentStore},
    remote_device_mesh::DeviceMeshContext,
    remote_guard::{CertificateCut, Revocation},
};
use infraternal_agent::{
    remote_native::NativeChannel,
    transport::{Receive, Transmit},
};
use infraternal_link::device::{DEVICE_MESH_CAP, close};
use infraternal_plugin_api::channel::Channel;
use infraternal_protocol::Frame;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, atomic::AtomicU64},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;
use uuid::Uuid;

/// How often a held link re-reads the device's admission, to notice a
/// revoked certificate. Removal of the device does not wait for this. One
/// indexed read per device every 10 s is about 1,000 reads a second at the
/// 10,000-link cap. Tests use a short period so they can wait for it.
pub(crate) const RECHECK: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(10)
};

/// How long one ledger read may take (the host path's 5 s) before the server
/// gives up on checking the device.
const LEDGER_DEADLINE: Duration = Duration::from_secs(5);

/// How long a device has, after its handshake, to open the control stream
/// and send its Hello.
const HELLO_DEADLINE: Duration = Duration::from_secs(5);

/// Most device links held at once, across every device.
pub(crate) const MAX_DEVICE_LINKS: usize = 10_000;

/// The uid half of a device link's revocation epoch. A device has no uid;
/// `u32::MAX` is `(uid_t)-1`, which no account can have, so this epoch
/// can never be a host's. Cutting the host (its removal) cuts every epoch
/// with its id, this one included.
pub(crate) const DEVICE_EPOCH_UID: u32 = u32::MAX;

/// The device links currently held, one per device.
#[derive(Default)]
pub(crate) struct DeviceLinks {
    /// Each device's live link and the operation that closes its carrier.
    live: Mutex<HashMap<Uuid, HeldDeviceLink>>,
    /// The next generation; tells a link apart from its replacement.
    next: AtomicU64,
}

/// The live link's identity and one-shot replacement notification.
struct HeldDeviceLink {
    /// Only this generation may remove its entry.
    generation: u64,
    /// Tell the carrier it has been replaced after releasing the registry lock.
    replace: Box<dyn FnOnce(u32) + Send>,
}

/// Removes the registration even if a carrier task is cancelled.
struct DeviceLease<'a> {
    /// Registry that granted the lease.
    links: &'a DeviceLinks,
    /// Admitted device whose link this lease holds.
    device: Uuid,
    /// Separates the lease from later links for the same device.
    generation: u64,
}

impl Drop for DeviceLease<'_> {
    /// Remove this connection's registration if it is still current.
    fn drop(&mut self) {
        self.links.remove(self.device, self.generation);
    }
}

impl DeviceLinks {
    /// Hold an admitted device link and notify the previous carrier on replacement.
    /// Returns a lease for the new link, or `None` at the global cap.
    fn register(
        &self,
        device: Uuid,
        replace: impl FnOnce(u32) + Send + 'static,
    ) -> Option<DeviceLease<'_>> {
        let generation = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut live = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if live.len() >= MAX_DEVICE_LINKS && !live.contains_key(&device) {
            return None;
        }
        let older = live.insert(
            device,
            HeldDeviceLink {
                generation,
                replace: Box::new(replace),
            },
        );
        drop(live);
        if let Some(older) = older {
            (older.replace)(close::REPLACED);
        }
        Some(DeviceLease {
            links: self,
            device,
            generation,
        })
    }

    /// Forget `device`'s link if it is still generation `generation`.
    fn remove(&self, device: Uuid, generation: u64) {
        let mut live = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if live
            .get(&device)
            .is_some_and(|held| held.generation == generation)
        {
            live.remove(&device);
        }
    }

    /// Whether `device` has a held link now.
    #[cfg(test)]
    pub(crate) fn holds(&self, device: Uuid) -> bool {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&device)
    }

    /// Test stand-in for another carrier's live link of `device`, as a
    /// superseding certificate's link would hold it. The returned receiver
    /// gets the close code if a later link replaces it. The stand-in's lease
    /// is kept for the registry's life, as a live link's would be.
    #[cfg(test)]
    pub(crate) fn stand_in(&self, device: Uuid) -> tokio::sync::oneshot::Receiver<u32> {
        let (replaced, closed) = tokio::sync::oneshot::channel();
        let lease = self.register(device, move |code| {
            let _ = replaced.send(code);
        });
        std::mem::forget(lease);
        closed
    }

    /// How many device links are held now.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

/// Exercises transport replacement independently of the carrier's framing.
#[cfg(test)]
mod lease_tests {
    use super::*;

    /// Replacing a carrier closes that carrier, and its teardown leaves the replacement live.
    #[test]
    fn replacing_a_carrier_preserves_the_new_device_lease() {
        let links = DeviceLinks::default();
        let device = Uuid::new_v4();
        let (close_first, mut first_closed) = tokio::sync::oneshot::channel();
        let first = links.register(device, move |code| {
            let _ = close_first.send(code);
        });
        assert!(first.is_some());
        let (close_second, mut second_closed) = tokio::sync::oneshot::channel();
        let second = links.register(device, move |code| {
            let _ = close_second.send(code);
        });
        assert!(second.is_some());
        assert_eq!(first_closed.try_recv(), Ok(close::REPLACED));
        drop(first);
        assert!(links.holds(device));
        assert_eq!(
            second_closed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        );
        drop(second);
        assert!(!links.holds(device));
    }

    /// The device limit is its own (#1140 preserved behaviour): with
    /// [`MAX_DEVICE_LINKS`] devices held, each with its device epoch registered as
    /// `watch_admitted` does, the next device is refused a link and an epoch, exactly
    /// one past the limit. A host still registers its epoch then, uncut, and takes no
    /// device place; a held device may still replace its own link. Freeing one place
    /// admits the refused device: the limit, not that device, refused it.
    #[test]
    fn device_limit_is_separate() {
        let links = DeviceLinks::default();
        let revocations = crate::remote_guard::Revocations::default();
        let cap = u128::try_from(MAX_DEVICE_LINKS).unwrap();
        let mut held: Vec<_> = (1..=cap)
            .map(|n| {
                let device = Uuid::from_u128(n);
                let epoch = revocations.register(device, DEVICE_EPOCH_UID).unwrap();
                let lease = links
                    .register(device, |_| {})
                    .expect("a device below the limit holds a link");
                (lease, epoch)
            })
            .collect();
        assert_eq!(links.len(), MAX_DEVICE_LINKS);
        let next = Uuid::from_u128(cap + 1);
        assert!(
            links.register(next, |_| {}).is_none(),
            "a device past the limit was given a link"
        );
        assert_eq!(
            revocations
                .register(next, DEVICE_EPOCH_UID)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        let host = Uuid::from_u128(cap + 2);
        let epoch = revocations
            .register(host, 1000)
            .expect("a host registers while the device limit is reached");
        assert!(!*epoch.cut_receiver().borrow());
        assert!(!links.holds(host));
        let replacement = links
            .register(Uuid::from_u128(1), |_| {})
            .expect("a held device replaces its own link at the limit");
        assert_eq!(links.len(), MAX_DEVICE_LINKS);
        drop(held.pop());
        assert!(links.register(next, |_| {}).is_some());
        assert!(revocations.register(next, DEVICE_EPOCH_UID).is_ok());
        drop(replacement);
    }
}

/// Unix seconds now.
fn unix_now() -> io::Result<i64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    i64::try_from(elapsed.as_secs()).map_err(io::Error::other)
}

/// Why a device was not admitted. The device is told which of the two it was,
/// because only one of them says anything about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    /// The ledger answered, or a removal cut the device: it may not link.
    Refused,
    /// The server could not check: the ledger read failed or missed
    /// [`LEDGER_DEADLINE`], or there was no room to watch the link.
    Unavailable,
}

impl NotAdmitted {
    /// The close code that tells the device why its link ends.
    pub(crate) fn close_code(self) -> u32 {
        match self {
            Self::Refused => close::REVOKED,
            Self::Unavailable => close::UNAVAILABLE,
        }
    }

    /// Report native QUIC admission failure after sending its application close.
    fn io_error(self) -> io::Error {
        match self {
            Self::Refused => io::ErrorKind::PermissionDenied,
            Self::Unavailable => io::ErrorKind::WouldBlock,
        }
        .into()
    }
}

/// Admit `fingerprint` as a device now, or say why not.
/// # Errors
/// [`NotAdmitted::Refused`] when the certificate is not a live device's;
/// [`NotAdmitted::Unavailable`] when the ledger could not be read.
pub(crate) async fn admit(
    store: &EnrollmentStore,
    fingerprint: &[u8; 32],
) -> Result<DeviceAuthority, NotAdmitted> {
    let now = unix_now().map_err(|_| NotAdmitted::Unavailable)?;
    store
        .admit_device(fingerprint, now)
        .await
        .map_err(|error| match error {
            EnrollmentError::Denied => NotAdmitted::Refused,
            EnrollmentError::Storage(_) => NotAdmitted::Unavailable,
        })
}

/// [`admit`] under [`LEDGER_DEADLINE`]: a stalled read counts as
/// [`NotAdmitted::Unavailable`], so a stuck store never holds a link open.
/// # Errors
/// As [`admit`].
pub(crate) async fn admit_within(
    store: &EnrollmentStore,
    fingerprint: &[u8; 32],
) -> Result<DeviceAuthority, NotAdmitted> {
    tokio::time::timeout(LEDGER_DEADLINE, admit(store, fingerprint))
        .await
        .unwrap_or(Err(NotAdmitted::Unavailable))
}

/// Register the cut signal for an admitted device, then read the ledger once
/// more (as the host guard does): a removal between `admit` and the
/// registration either shows in this read or finds the signal and cuts it.
/// Without the second read the link would stay up until the next recheck.
/// The read fails closed on [`LEDGER_DEADLINE`].
/// # Errors
/// [`NotAdmitted::Refused`] when the device is cut, no longer admitted, or
/// admitted as something else; [`NotAdmitted::Unavailable`] at the signal cap
/// or when the ledger could not be read.
pub(crate) async fn watch_admitted(
    store: &EnrollmentStore,
    authority: &DeviceAuthority,
    fingerprint: &[u8; 32],
) -> Result<Watched, NotAdmitted> {
    let signal = store
        .1
        .register(authority.host, DEVICE_EPOCH_UID)
        .map_err(|_| NotAdmitted::Unavailable)?;
    let mut cut = signal.cut_receiver();
    // The certificate's own slot, registered before the read for the same
    // reason as the signal (#1097).
    let certificate = signal.hold_certificate(*fingerprint);
    let mut revoked = certificate.cut_receiver();
    let live = admit_within(store, fingerprint).await;
    // A cut is a removal in progress, whatever the read managed to say.
    if *cut.borrow_and_update() || *revoked.borrow_and_update() || live? != *authority {
        return Err(NotAdmitted::Refused);
    }
    // Test hook: a cut landing here, after this check and before the Hello,
    // is seen only by `serve`'s check before it registers (#1097).
    #[cfg(test)]
    crate::remote_guard::Revocations::hold_at(&store.1.admission_pause).await;
    Ok(Watched {
        _signal: signal,
        _certificate: certificate,
        cut,
        revoked,
    })
}

/// What a held device link watches to learn it must end, from
/// [`watch_admitted`]. Holding it keeps both registrations alive.
pub(crate) struct Watched {
    /// The device's epoch signal; keeps its registration alive.
    _signal: Arc<Revocation>,
    /// This link's certificate slot; keeps its registration alive.
    _certificate: Arc<CertificateCut>,
    /// Turns `true` when the device itself is removed.
    cut: tokio::sync::watch::Receiver<bool>,
    /// Turns `true` when this link's certificate is revoked, for example by
    /// the device's identity rotation, which keeps the device (#1097).
    revoked: tokio::sync::watch::Receiver<bool>,
}

impl Watched {
    /// Whether the device was removed or this link's certificate was revoked
    /// since admission. Checked right before the link takes the device's
    /// registry slot: a link whose certificate was revoked while it was still
    /// in its Hello must never replace (and so close) the live link of the
    /// certificate that superseded it (#1097).
    fn ended(&self) -> bool {
        *self.cut.borrow() || *self.revoked.borrow()
    }
}

/// Serve one admitted device's link until something ends it (see the module
/// docs). `handshake` holds the connection's handshake lane and source slots;
/// they are released once the Hellos are done. The connection is always
/// closed when this returns.
/// # Errors
/// The reason the link ended early: a missing or malformed Hello, the cap,
/// or an admission that no longer stands (`PermissionDenied`) or could not be
/// checked (`WouldBlock`).
pub(crate) async fn serve<H: Send>(
    connection: quinn::Connection,
    authority: DeviceAuthority,
    fingerprint: [u8; 32],
    store: EnrollmentStore,
    links: Arc<DeviceLinks>,
    handshake: H,
) -> io::Result<()> {
    let mut watched = match watch_admitted(&store, &authority, &fingerprint).await {
        Ok(watched) => watched,
        Err(reason) => {
            connection.close(reason.close_code().into(), b"");
            return Err(reason.io_error());
        }
    };
    let (control, mut receive) = match hello(&connection).await {
        Ok(opened) => opened,
        Err(error) => {
            connection.close(close::REFUSED.into(), b"");
            return Err(error);
        }
    };
    if watched.ended() {
        connection.close(close::REVOKED.into(), b"");
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let old_carrier = connection.clone();
    let Some(lease) = links.register(authority.host, move |code| {
        old_carrier.close(code.into(), b"");
    }) else {
        connection.close(close::REFUSED.into(), b"");
        return Err(io::ErrorKind::WouldBlock.into());
    };
    drop(handshake);
    let code = hold(
        &connection,
        &control,
        &mut receive,
        &mut watched,
        &authority,
        &fingerprint,
        &store,
    )
    .await;
    if let Some(code) = code {
        connection.close(code.into(), b"");
    }
    drop(lease);
    drop(watched);
    Ok(())
}

/// Serve a device over authenticated TLS inside an ordered WebSocket carrier.
/// The caller supplies the already verified certificate fingerprint and device
/// authority. This uses the same cut signal and lease as the native link.
/// # Errors
/// Reports a refused admission, failed Hello, or full device registry.
pub(crate) async fn serve_stream<H: Send>(
    control: &impl Channel,
    authority: DeviceAuthority,
    fingerprint: [u8; 32],
    store: EnrollmentStore,
    links: Arc<DeviceLinks>,
    handshake: H,
    mesh: Option<DeviceMeshContext>,
) -> io::Result<()> {
    let mut watched = match watch_admitted(&store, &authority, &fingerprint).await {
        Ok(admission) => admission,
        Err(reason) => {
            send_stream_close(control, reason.close_code()).await;
            return Ok(());
        }
    };
    let available = if mesh.is_some() { DEVICE_MESH_CAP } else { 0 };
    let (mut receive, capabilities) =
        tokio::time::timeout(HELLO_DEADLINE, hello_frames(control, available))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let mesh = mesh.filter(|_| capabilities & DEVICE_MESH_CAP != 0);
    if watched.ended() {
        send_stream_close(control, close::REVOKED).await;
        return Ok(());
    }
    let (replaced, wait_replaced) = tokio::sync::oneshot::channel();
    let lease = links
        .register(authority.host, move |code| {
            let _ = replaced.send(code);
        })
        .ok_or(io::ErrorKind::WouldBlock)?;
    drop(handshake);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let work = async {
        match mesh {
            Some(mesh) => {
                mesh.run(authority.host, control, &mut receive, stopped)
                    .await
            }
            None => answer_stream_pings(control, &mut receive, stopped).await,
        }
    };
    let ends = async {
        tokio::select! {
            biased;
            code = authority_ends(&mut watched, &authority, &fingerprint, &store) => code,
            code = wait_replaced => code.unwrap_or(close::UNAVAILABLE),
        }
    };
    let code = close_between_frames(work, ends, stop).await;
    drop(lease);
    send_stream_close(control, code).await;
    Ok(())
}

/// Run a link's frame loop until it ends by itself or `ends` names why it must stop,
/// and return the close code.
///
/// Abandoning a TLS write halfway retires the whole channel, and the close code
/// could never follow. So the loop is asked to stop and given the time to finish
/// the frame it is writing. It starts no further frame.
pub(crate) async fn close_between_frames(
    work: impl Future<Output = u32>,
    ends: impl Future<Output = u32>,
    stop: tokio::sync::watch::Sender<bool>,
) -> u32 {
    tokio::pin!(work);
    let code = tokio::select! {
        biased;
        code = ends => code,
        code = &mut work => return code,
    };
    stop.send_replace(true);
    // A write that outlasts this has already lost the channel to its own deadline.
    let _ = tokio::time::timeout(HELLO_DEADLINE, work).await;
    code
}

/// Resolve once a frame loop has been told to stop. A loop nobody can stop never is.
pub(crate) async fn asked_to_stop(stop: &mut tokio::sync::watch::Receiver<bool>) {
    if stop.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Deliver a terminal status inside the already authenticated stream, even before Hello.
pub(crate) async fn send_stream_close(control: &impl Channel, code: u32) {
    let _ = tokio::time::timeout(
        HELLO_DEADLINE,
        Transmit::default().send(
            control,
            0,
            &Frame::Close {
                code: u16::try_from(code).unwrap_or_default(),
                reason: "",
            },
        ),
    )
    .await;
}

/// Accept control stream 0 and read the device's version-1 Hello, then send
/// the server's: version 1, no capabilities.
async fn hello(connection: &quinn::Connection) -> io::Result<(NativeChannel, Receive)> {
    tokio::time::timeout(HELLO_DEADLINE, async {
        let (send, receive) = connection.accept_bi().await.map_err(io::Error::other)?;
        let control = NativeChannel::control(send, receive)?;
        let (receive, _) = hello_frames(&control, 0).await?;
        Ok((control, receive))
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// Exchange only protocol-version-1 Hellos on the one device control stream.
async fn hello_frames(control: &impl Channel, available: u64) -> io::Result<(Receive, u64)> {
    let mut receive = Receive::default();
    let first = receive.next(control).await?;
    let Frame::Hello {
        version: 1, caps, ..
    } = first.frame
    else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    if first.stream_id != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let agreed = caps & available;
    Transmit::default()
        .send(
            control,
            0,
            &Frame::Hello {
                version: 1,
                caps: agreed,
                client_info: "infraternal-server",
            },
        )
        .await?;
    if caps & DEVICE_MESH_CAP != 0 && agreed & DEVICE_MESH_CAP == 0 {
        // An unsupported probe has no right to replace the working carrier.
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok((receive, agreed))
}

/// Hold the link until it ends. Returns the close code, or `None` when the
/// connection ended by itself.
///
/// The two halves run beside each other, so neither can delay the other: a
/// ledger read in progress holds back no Pong, removal or expiry, and a Pong
/// the device is slow to take holds back no removal or expiry.
async fn hold(
    connection: &quinn::Connection,
    control: &NativeChannel,
    receive: &mut Receive,
    watched: &mut Watched,
    authority: &DeviceAuthority,
    fingerprint: &[u8; 32],
    store: &EnrollmentStore,
) -> Option<u32> {
    tokio::select! {
        biased;
        code = authority_ends(watched, authority, fingerprint, store) => Some(code),
        code = answer_pings(connection, control, receive) => code,
    }
}

/// Wait until the device may no longer hold its link, and return the close
/// code: its cut, its certificate's revocation (#1097), its certificate's
/// expiry, or a recheck that did not admit it. The cuts and the expiry are
/// watched while a recheck reads the ledger.
async fn authority_ends(
    watched: &mut Watched,
    authority: &DeviceAuthority,
    fingerprint: &[u8; 32],
    store: &EnrollmentStore,
) -> u32 {
    // The expiry instant, to the sub-second: the timer must not fire before
    // the wall clock reaches `notAfter`, nor a second after it. A clock that
    // cannot be read ends the link, since expiry could not be kept.
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return close::EXPIRED;
    };
    let not_after = Duration::from_secs(u64::try_from(authority.not_after).unwrap_or(0));
    let expires = Instant::now() + not_after.saturating_sub(now);
    tokio::select! {
        biased;
        _ = watched.cut.changed() => close::REVOKED,
        _ = watched.revoked.changed() => close::REVOKED,
        () = tokio::time::sleep_until(expires) => close::EXPIRED,
        code = failed_recheck(authority, fingerprint, store) => code,
    }
}

/// Re-read the device's admission every [`RECHECK`] until a read does not
/// admit it, and return the close code that says why.
async fn failed_recheck(
    authority: &DeviceAuthority,
    fingerprint: &[u8; 32],
    store: &EnrollmentStore,
) -> u32 {
    let mut ticks = tokio::time::interval_at(Instant::now() + RECHECK, RECHECK);
    loop {
        ticks.tick().await;
        if let Err(reason) = admit_within(store, fingerprint).await {
            // Admission also ends at `notAfter`; name that as expiry.
            let past_end = unix_now().is_ok_and(|now| now >= authority.not_after);
            return if past_end {
                close::EXPIRED
            } else {
                reason.close_code()
            };
        }
    }
}

/// Answer the device's Pings and refuse everything else it sends. Returns the
/// close code, or `None` when the connection ended by itself.
async fn answer_pings(
    connection: &quinn::Connection,
    control: &NativeChannel,
    receive: &mut Receive,
) -> Option<u32> {
    // The native link closes through QUIC itself, so its loop is never asked to stop.
    let (_never, stop) = tokio::sync::watch::channel(false);
    tokio::select! {
        biased;
        _ = connection.closed() => None,
        _ = connection.accept_bi() => Some(close::REFUSED),
        _ = connection.accept_uni() => Some(close::REFUSED),
        _ = connection.read_datagram() => Some(close::REFUSED),
        code = answer_stream_pings(control, receive, stop) => Some(code),
    }
}

/// Refuse every frame except liveness on stream zero, including muxed host lanes.
/// `stop` ends the loop between frames.
async fn answer_stream_pings(
    control: &impl Channel,
    receive: &mut Receive,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> u32 {
    let mut transmit = Transmit::default();
    loop {
        let frame = tokio::select! {
            biased;
            () = asked_to_stop(&mut stop) => return close::UNAVAILABLE,
            frame = receive.next(control) => frame,
        };
        let Ok(frame) = frame else {
            return close::REFUSED;
        };
        if frame.stream_id != 0 {
            return close::REFUSED;
        }
        let Frame::Ping { nonce, sent_us } = frame.frame else {
            return close::REFUSED;
        };
        if transmit
            .send(control, 0, &Frame::Pong { nonce, sent_us })
            .await
            .is_err()
        {
            return close::REFUSED;
        }
    }
}
