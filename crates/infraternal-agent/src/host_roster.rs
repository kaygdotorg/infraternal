//! This host's own verified roster, kept beside its identity key (U5 slice S3, #801, D449, D491).
//!
//! A host trusts peer keys, devices and (with S4) roles only from a roster it verified itself,
//! starting from the anchor it took at admission. This module keeps that state for the whole
//! infraternal agent process:
//!
//! - `<data>/node-identity/roster-anchor`: the anchor (deployment, genesis digest, floor) in the
//!   same `IRP1` form the browser keeps (`infraternal_browser_peer::roster::Anchor`). File 0600,
//!   owner-only, opened without following links. It is written only by [`admit`] (admission or
//!   an explicit re-pair), never replaced by anything a server sends later.
//! - `<data>/node-identity/roster/`: the [`HostPin`] store (checkpoint, change log, pin).
//!
//! Other code reads [`verified`] or follows [`watch`]; both change only after a newer generation
//! is verified and stored. A host with no anchor yet has no verified roster (`None`). Exception
//! dated 2026-12-12, extended 2026-12-13 (#994): such a host admits every mesh peer
//! ([`Published::admits`]) until hosts can take an anchor through the join link (#801 L1). The
//! L1 land removes this exception. The server's own host no longer relies on it: since L1
//! slice d it anchors on the setup genesis (`remote_runtime.rs`,
//! `SERVER_HOST_ANCHORS_AT_GENESIS`) and admits each host the roster lists, which a host joined
//! by link is as soon as its approval commits and the server offers the new head.
//!
//! Linux and macOS hosts run the same module and the same admission rule, the exception above
//! included (#876, D531): the mesh peer gate that asks it (`plugins.rs`, `roster_peer_gate`) is
//! wired into the Linux node and the Mac node alike. Only identity rotation under the roster
//! (`host_rotation`) is Linux-only; its hooks below are compiled out on macOS.
//!
//! # Sync on reconnect (`roster.sync`)
//!
//! When the server links to this host, and after every change its keeper commits while the host
//! is linked (#801 L1 slice d), it calls `roster.sync` with its head tuple and at most one
//! change (the control channel carries at most 32 KiB of JSON, and one change with its
//! composite signatures is about 14 KB raw). [`sync`] compares heads first: with equal heads it
//! answers at once, with no signature check and no disk access. Only when the host is behind
//! does it verify the change it was given and ask for the next one (`after`). The call runs
//! beside the link's start, never in front of a terminal's first byte, and nothing here runs on
//! a timer.
//!
//! # The production genesis (`roster.genesis_proof`)
//!
//! When a person creates the roster, their device collects every host's own record and
//! possession proof. [`genesis_proof`] answers for this host: it fills in what only the host
//! knows for itself (installation ID, identity key, `WireGuard` key, install mode) around the
//! deployment and owner the server passes, and signs the record with the identity key. Role
//! tags are left empty here; the genesis adds them and the admin signs them (#801 U5 §6).
//!
//! A host signs for one deployment only (join-link r2, M1): the first request records its
//! deployment in `<data>/node-identity/genesis-deployment` (0600) before the proof leaves, a
//! retry for that deployment is answered again, and every other deployment is refused, so a
//! server cannot collect this host's proof for a deployment of its own making as well.
//! The one exception is the server's own host (D436): the server's deliberate re-genesis
//! clears its lock with [`genesis_reset`], accepted only on the socketpair the server started
//! this infraternal agent on. After the keeper installs the new genesis, the same socket
//! offers the generation-zero head and signed genesis to [`genesis_admit`] (off on the server
//! side from #994 until #801 L1 slice d). The host verifies its own record before pinning the
//! roster and uses `roster.sync` for later changes. Every other host comes back by link
//! re-pair.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use infraternal_browser_peer::roster::Anchor;
use infraternal_roster::{
    CompositeKey, GenesisPin, HeadTuple, HostPin, HostPinError, InstallationId, Next, PinnedView,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch as channel;

use crate::node_identity::{IDENTITY_DIRECTORY, IdentityHome, MESH_DIRECTORY, private_directory};

/// File inside [`IDENTITY_DIRECTORY`] holding the anchor.
pub(crate) const ANCHOR_FILE: &str = "roster-anchor";
/// Folder inside [`IDENTITY_DIRECTORY`] holding the pin store.
pub(crate) const STORE_DIRECTORY: &str = "roster";
/// File inside [`IDENTITY_DIRECTORY`] naming the one deployment this host signs a genesis
/// record for.
pub(crate) const GENESIS_DEPLOYMENT_FILE: &str = "genesis-deployment";

/// The process-wide roster: the pin (if admitted) and the published view.
struct Held {
    /// The verified chain and its store; `None` before admission.
    pin: Mutex<Option<HostPin>>,
    /// One publication controls the peer gate, rotation, and role watchers.
    view: channel::Sender<Published>,
}

/// The verified roster and the admission policy in effect at the same instant.
#[derive(Clone)]
pub enum Published {
    /// No anchor has been installed yet. Exception dated 2026-12-12, extended 2026-12-13 (#994):
    /// it admits every mesh peer until a host can take an anchor through the join link (#801
    /// L1); the L1 land removes it, on Linux and macOS at once (#876, D532).
    Unanchored,
    /// The holder verified and stored this roster.
    Verified(Arc<PinnedView>),
    /// The local re-join marker is set.
    Rejoining,
    /// The roster on disk could not be verified.
    Closed,
}

impl Published {
    /// The roster readers may use for privileges and identity.
    pub(crate) fn verified(&self) -> Option<&Arc<PinnedView>> {
        if let Self::Verified(view) = self {
            Some(view)
        } else {
            None
        }
    }

    /// Read admission at this published position. [`Self::Unanchored`] admits every key until
    /// hosts can take an anchor through the join link (exception dated 2026-12-12, extended
    /// 2026-12-13, #994; removed by the #801 L1 land).
    pub(crate) fn admits(&self, key: &[u8; 32]) -> bool {
        match self {
            Self::Unanchored => true,
            Self::Verified(view) => view.peer_by_wireguard(key).is_some(),
            Self::Rejoining | Self::Closed => false,
        }
    }
}

/// Create an initial holder and its matching publication from a stored pin.
fn publication(pin: Option<&HostPin>) -> Published {
    pin.map_or(Published::Unanchored, |pin| Published::Verified(pin.view()))
}

/// The host's checks on an approval by join link (§7 steps 4 and 6).
#[path = "host_roster_link.rs"]
pub mod link;
/// `up --rejoin` on the host's side.
#[path = "host_roster_rejoin.rs"]
mod rejoin;
pub(crate) use rejoin::{CURRENT_LINK, REJOINING_FILE, SETS_DIRECTORY};

/// The one roster of this process, loaded from the identity home on first use.
fn held() -> &'static Held {
    static HELD: OnceLock<Held> = OnceLock::new();
    HELD.get_or_init(|| held_from_disk(crate::node_identity::identity_home()))
}

/// A holder as a starting process finds it on disk: re-joining (no pin), the pin of the set in
/// force, or nothing.
fn held_from_disk(home: Option<&IdentityHome>) -> Held {
    let from_disk = |home| {
        if rejoin::on_disk(home)? {
            return Ok((None, Published::Rejoining));
        }
        let pin = load(home)?;
        #[cfg(all(feature = "mesh", target_os = "linux"))]
        if let Some(pin) = &pin
            && let Err(error) = crate::host_rotation::reconcile(home, &pin.view())
        {
            eprintln!("Infraternal host rotation could not restore its identity: {error}");
        }
        let view = publication(pin.as_ref());
        Ok::<_, io::Error>((pin, view))
    };
    let (pin, view) = match home.map_or(Ok((None, Published::Unanchored)), from_disk) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("Infraternal host roster refused: {error}");
            (None, Published::Closed)
        }
    };
    let (view, _) = channel::channel(view);
    Held {
        pin: Mutex::new(pin),
        view,
    }
}

/// Whether this host's mesh node may keep a peer with `WireGuard` key `key`: never while it
/// re-joins (#801 L1), else only a peer its verified roster lists, and every peer before it
/// holds an anchor (U5 S3).
#[must_use]
pub fn admits_peer(key: &[u8; 32]) -> bool {
    admits_peer_in(held(), key)
}

/// [`admits_peer`] for an explicit holder.
fn admits_peer_in(held: &Held, key: &[u8; 32]) -> bool {
    held.view.borrow().admits(key)
}

/// Whether this host is re-joining (`up --rejoin` has not finished or been aborted).
#[must_use]
pub fn rejoining() -> bool {
    is_rejoining(held())
}

/// Read the re-joining marker from the same publication as the roster view.
fn is_rejoining(held: &Held) -> bool {
    matches!(&*held.view.borrow(), Published::Rejoining)
}

/// Enter the re-joining state, as `up --rejoin` asks before it starts a request: written to
/// disk first, then the pin is dropped. See the `rejoin` module docs.
///
/// # Errors
/// No identity home, or the state could not be written.
pub fn enter_rejoin() -> io::Result<()> {
    let home = crate::node_identity::identity_home()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no identity home"))?;
    rejoin::enter_in(held(), home)
}

/// Leave the re-joining state without a new roster (`up --rejoin --abort`).
///
/// # Errors
/// No identity home, or the state could not be removed.
pub fn abort_rejoin() -> io::Result<Option<Arc<PinnedView>>> {
    let home = crate::node_identity::identity_home()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no identity home"))?;
    rejoin::abort_in(held(), home)
}

/// Answer a local `roster.rejoin.<step>` call from `up` on this host (#801 L1, §7
/// "Re-joining"): `enter` puts the running infraternal agent into the re-joining state (after
/// `up` wrote it to disk), `abort` leaves it for the set in force, and `reload` reads the state
/// and roster again after `up` pinned a roster on disk. The input is exactly `{}`.
/// Only the local control socket, which admits callers of this agent's own user, reaches this;
/// `up` checks the terminal and the relayed-session marker before it calls.
///
/// # Errors
/// An unknown step, a malformed input, no identity home, or the state change failed.
pub fn local_rejoin(step: &str, input: &[u8]) -> io::Result<Vec<u8>> {
    let home = crate::node_identity::identity_home()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no identity home"))?;
    local_rejoin_in(held(), home, step, input)
}

/// [`local_rejoin`] for an explicit holder and identity home.
fn local_rejoin_in(
    held: &Held,
    home: &IdentityHome,
    step: &str,
    input: &[u8],
) -> io::Result<Vec<u8>> {
    let _: GenesisResetRequest = serde_json::from_slice(input)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "malformed re-join call"))?;
    match step {
        "enter" => rejoin::enter_in(held, home)?,
        "abort" => {
            rejoin::abort_in(held, home)?;
        }
        "reload" => reload_in(held, home)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown re-join step",
            ));
        }
    }
    Ok(b"{}".to_vec())
}

/// Refuse every remote link: genesis calls answer only on the socketpair the server started
/// its own host's infraternal agent on, the one channel with no execution UID (D436, kayg's
/// §9 answer (b)).
fn only_the_server(execution_uid: Option<u32>) -> io::Result<()> {
    match execution_uid {
        None => Ok(()),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "only the server's own host answers genesis calls",
        )),
    }
}

/// Read this host's roster state again from disk, after `up` pinned a roster there (a link
/// join or a finished re-join): the re-joining state if it is still set, else the set in
/// force. On an error the holder keeps what it had.
///
/// The caller is trusted for nothing: the stored chain is verified again from the anchor
/// ([`load`]), and the roster must list this host with the identity key this agent holds.
/// That check lives here, not in [`load`]: a host a later change removed must still load its
/// roster at start and act as a host outside it, never fall back to having no roster.
///
/// # Errors
/// The state or the roster in force cannot be read, or is refused.
fn reload_in(held: &Held, home: &IdentityHome) -> io::Result<()> {
    let mut held_pin = held.pin.lock().unwrap_or_else(PoisonError::into_inner);
    let rejoining = rejoin::on_disk(home)?;
    let pin = if rejoining { None } else { load(home)? };
    if let Some(pin) = &pin {
        let identity = crate::node_identity::identity(Some(home))?;
        let identity = CompositeKey::from_public(identity.public_key());
        let view = pin.view();
        if !view
            .own_record()
            .is_some_and(|record| record.identity_key == identity)
        {
            return Err(refused(HostPinError::NotAMember));
        }
    }
    let view = if rejoining {
        Published::Rejoining
    } else {
        publication(pin.as_ref())
    };
    *held_pin = pin;
    held.view.send_replace(view);
    Ok(())
}

/// The refusal for genesis calls while re-joining.
fn refuse_while_rejoining(held: &Held) -> io::Result<()> {
    if is_rejoining(held) {
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "this device is re-joining",
        ))
    } else {
        Ok(())
    }
}

/// The roster this host verified, at its pin, or `None` while it holds no anchor (not admitted
/// under U5 yet, or its store was refused). Cheap: one `Arc` clone.
#[must_use]
pub fn verified() -> Option<Arc<PinnedView>> {
    held().view.borrow().verified().cloned()
}

/// Read the rotation authority without treating a refused anchor as an unanchored host.
#[cfg(all(feature = "mesh", target_os = "linux"))]
pub(crate) fn rotation_view() -> io::Result<Option<(&'static IdentityHome, Arc<PinnedView>)>> {
    let home = crate::node_identity::identity_home();
    rotation_view_in(held(), home)
}

/// Read one authoritative roster publication, including after a layout switch.
#[cfg(all(feature = "mesh", target_os = "linux"))]
fn rotation_view_in<'a>(
    held: &Held,
    home: Option<&'a IdentityHome>,
) -> io::Result<Option<(&'a IdentityHome, Arc<PinnedView>)>> {
    match &*held.view.borrow() {
        Published::Verified(view) => home
            .map(|home| Some((home, Arc::clone(view))))
            .ok_or_else(|| io::ErrorKind::NotFound.into()),
        Published::Unanchored => Ok(None),
        Published::Rejoining | Published::Closed => Err(io::ErrorKind::PermissionDenied.into()),
    }
}

/// Follow the current admission policy and verified roster as one publication.
#[must_use]
pub fn watch() -> channel::Receiver<Published> {
    held().view.subscribe()
}

/// The anchor file and store folder of the set in force for `home`, creating the private
/// identity folder: the set `roster-current` names, or the first layout directly in
/// `node-identity/` when there is no pointer.
fn paths(home: &IdentityHome) -> io::Result<(PathBuf, PathBuf)> {
    let identity = home.data.join(IDENTITY_DIRECTORY);
    private_directory(&identity)?;
    let base = rejoin::current_set(&identity)?.unwrap_or(identity);
    Ok((base.join(ANCHOR_FILE), base.join(STORE_DIRECTORY)))
}

/// Reopen the stored roster of `home`, or `None` when it holds no anchor.
///
/// # Errors
/// A damaged or non-private anchor file, or a stored roster that does not verify or belongs to
/// another deployment.
fn load(home: &IdentityHome) -> io::Result<Option<HostPin>> {
    let (anchor_path, store) = paths(home)?;
    let Some(anchor) = read_anchor(&anchor_path)? else {
        // A selected re-join set or an existing store must have an anchor.
        let identity = home.data.join(IDENTITY_DIRECTORY);
        if anchor_path.parent() != Some(identity.as_path()) || store.try_exists()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing roster anchor",
            ));
        }
        return Ok(None);
    };
    let pin = HostPin::load(
        store,
        InstallationId(home.installation.into_bytes()),
        &anchor.genesis,
    )
    .map_err(refused)?;
    let got = pin.head().generation;
    if got < anchor.floor {
        return Err(refused(HostPinError::Rollback {
            got,
            floor: anchor.floor,
        }));
    }
    Ok(Some(pin))
}

/// Admit the server's own host (D436) under `anchor` at genesis: verify `genesis` and
/// `changes` from it, require this host's own record with its own node identity key, then
/// store the anchor and the roster and publish the view.
///
/// Only the server's own host takes a roster this way, over the socketpair the server started
/// it on (`execution_uid` is `None` there). Every other host takes an anchor only from a valid
/// join-link tag or a setup-key pin (join-link §7, §8, kayg's §9 answer (b)); a genesis,
/// checkpoint or roster the server sends any other way is never admitted.
///
/// # Errors
/// A remote caller ([`io::ErrorKind::PermissionDenied`], nothing changed), no identity home,
/// an identity key that cannot be read, or a roster [`HostPin::admit`] refuses; nothing is
/// replaced then.
pub fn admit(
    anchor: &Anchor,
    genesis: &[u8],
    changes: &[&[u8]],
    execution_uid: Option<u32>,
) -> io::Result<Arc<PinnedView>> {
    only_the_server(execution_uid)?;
    let home = crate::node_identity::identity_home()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no identity home"))?;
    admit_in(held(), home, anchor, genesis, changes)
}

/// [`admit`] for an explicit identity home and holder (tests use scratch folders).
fn admit_in(
    held: &Held,
    home: &IdentityHome,
    anchor: &Anchor,
    genesis: &[u8],
    changes: &[&[u8]],
) -> io::Result<Arc<PinnedView>> {
    let mut held_pin = held.pin.lock().unwrap_or_else(PoisonError::into_inner);
    // While re-joining, the new set comes only through the atomic swap (`rejoin::finish_in`).
    refuse_while_rejoining(held)?;
    let (anchor_path, store) = paths(home)?;
    if let Some(saved) = read_anchor(&anchor_path)? {
        if let Some(pin) = held_pin.as_ref()
            && saved.genesis == anchor.genesis
            && pin.head().generation >= anchor.floor
        {
            return Ok(pin.view());
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "this device has already joined",
        ));
    }
    if held_pin.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "this device already has a device list",
        ));
    }
    let identity = crate::node_identity::identity(Some(home))?;
    let identity = CompositeKey::from_public(identity.public_key());
    let pin = HostPin::admit(
        store,
        InstallationId(home.installation.into_bytes()),
        &identity,
        &anchor.genesis,
        anchor.floor,
        genesis,
        changes,
    )
    .map_err(refused)?;
    write_anchor(&anchor_path, anchor)?;
    let view = pin.view();
    *held_pin = Some(pin);
    held.view
        .send_replace(Published::Verified(Arc::clone(&view)));
    Ok(view)
}

/// The local-only `roster.genesis_admit` request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisAdmission {
    /// The generation-zero head tuple in standard base64.
    head: String,
    /// The signed genesis in standard base64.
    genesis: String,
}

/// Admit the embedded host over the inherited server socket. A retry for the
/// already pinned genesis keeps the current roster position.
///
/// # Errors
/// Refuses remote execution, invalid payloads, or an admission that fails local verification.
pub fn genesis_admit(input: &[u8], execution_uid: Option<u32>) -> io::Result<Vec<u8>> {
    only_the_server(execution_uid)?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "malformed genesis admission");
    let input: GenesisAdmission = serde_json::from_slice(input).map_err(|_| invalid())?;
    let head = BASE64
        .decode(input.head)
        .ok()
        .and_then(|bytes| HeadTuple::from_bytes(&bytes).ok())
        .filter(|head| head.generation == 0)
        .ok_or_else(invalid)?;
    let genesis = BASE64.decode(input.genesis).map_err(|_| invalid())?;
    let anchor = Anchor {
        genesis: GenesisPin {
            deployment: head.deployment,
            digest: head.digest,
        },
        floor: 0,
    };
    admit(&anchor, &genesis, &[], execution_uid)?;
    Ok(b"{}".to_vec())
}

/// This host's join-link offer (§5) for `up` link mode: its installation ID, node identity key,
/// `WireGuard` key (if it is in the mesh), and install mode and uid. `name` is only shown on
/// the approval screen.
///
/// The key holder calls this: `up`'s root helper, which reads the agent's data folder (or the
/// pending join folder on a fresh device) and signs with `link::LinkHost`. The link secret stays
/// in the unprivileged `up` process and never reaches the key holder (#801 L1).
///
/// # Errors
/// The identity key or mesh folder cannot be read, or a field breaks a §5 rule: then the
/// `InvalidInput` error holds the [`infraternal_roster::join_link::OfferError`] itself, so a
/// caller can tell an offer no later run can make from a failure to read (#801 L1).
pub fn own_offer(
    home: &IdentityHome,
    name: String,
) -> io::Result<infraternal_roster::join_link::HostOffer> {
    let wireguard = own_wireguard_key(home)?;
    let secret = crate::node_identity::identity(Some(home))?;
    let (mode, execution_uid) = install_mode();
    infraternal_roster::join_link::HostOffer::new(
        InstallationId(home.installation.into_bytes()),
        CompositeKey::from_public(secret.public_key()),
        wireguard,
        mode,
        execution_uid,
        name,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

/// The possession-proof signer the key holder hands to [`link::LinkHost::sign`]: the node
/// identity key of `home`, used only after every step-4 check passed (§7 step 4.5).
///
/// # Errors
/// The identity key cannot be read.
pub fn link_signer(
    home: &IdentityHome,
) -> io::Result<
    impl Fn(
        &infraternal_roster::DeploymentId,
        &infraternal_roster::Operation,
    ) -> Result<infraternal_roster::object::RawSignature, infraternal_roster::RosterError>,
> {
    let secret = crate::node_identity::identity(Some(home))?;
    Ok(
        move |deployment: &infraternal_roster::DeploymentId, op: &infraternal_roster::Operation| {
            infraternal_roster::prove_possession(deployment, op, &secret)
        },
    )
}

/// Pin an accepted link join from `up`'s process, on disk, as [`pin_link_join_in`] does for a
/// holder read from disk; `up` then asks the running infraternal agent to `reload`.
///
/// # Errors
/// As [`pin_link_join_in`].
pub fn pin_link_join(
    home: &IdentityHome,
    accepted: &link::Accepted,
) -> io::Result<Arc<PinnedView>> {
    pin_link_join_in(&held_from_disk(Some(home)), home, accepted)
}

/// Whether `home` holds a roster anchor (or is re-joining, which counts: it held one), read
/// from disk. `up` link mode refuses a host that holds one unless `--rejoin` was given
/// (join-link §7 "Re-joining").
///
/// # Errors
/// The identity folder or the anchor cannot be read.
pub fn holds_anchor(home: &IdentityHome) -> io::Result<bool> {
    if rejoin::on_disk(home)? {
        return Ok(true);
    }
    let (anchor, _) = paths(home)?;
    Ok(read_anchor(&anchor)?.is_some())
}

/// Take back a link join this process pinned into `home` moments ago, when the install it was
/// part of failed before the infraternal agent first started: the stored roster goes first,
/// then the anchor. The identity key stays, so the next `up` offers the same installation ID
/// and keys and recovers anchor-only. A re-joining host is refused: its sets are switched only
/// by [`rejoin::finish_in`].
///
/// Both are reached only through folders that are the identity's own ([`pinned_set`]): a link
/// or another device anywhere on the way refuses the call before anything is removed.
///
/// # Errors
/// A re-joining host, a link or another device on the way to the pin, or a filesystem error.
pub fn unpin_link_join(home: &IdentityHome) -> io::Result<()> {
    if rejoin::on_disk(home)? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "this device is re-joining",
        ));
    }
    let Some((base, device)) = pinned_set(home)? else {
        return Ok(());
    };
    remove_store(&base.join(STORE_DIRECTORY), device)?;
    match std::fs::remove_file(base.join(ANCHOR_FILE)) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    rejoin::sync_folder(&home.data.join(IDENTITY_DIRECTORY))
}

/// The folder holding the anchor and the stored roster of `home` (the set `roster-current`
/// names, or the identity folder itself without a pointer), and the identity folder's device;
/// `None` when a folder on the way is not there, so there is nothing to take back.
///
/// Every folder from the identity folder down to that one is looked at without following a
/// link (#801 L1): each must be a folder, not a link, and on the identity folder's device. A
/// valid pointer can name a set inside a `roster-sets` that is a link to somewhere else, and
/// a path built through it would reach a roster and an anchor that are not this identity's,
/// so a link there refuses the call. Unlike [`paths`], nothing is made on the way.
///
/// # Errors
/// A link, something that is not a folder, or a folder on another device on the way, a
/// malformed pointer, or a filesystem error.
fn pinned_set(home: &IdentityHome) -> io::Result<Option<(PathBuf, u64)>> {
    let identity = home.data.join(IDENTITY_DIRECTORY);
    let Some(device) = own_folder(&identity, None)? else {
        return Ok(None);
    };
    let Some(chosen) = rejoin::current_set(&identity)? else {
        return Ok(Some((identity, device)));
    };
    let sets = identity.join(rejoin::SETS_DIRECTORY);
    for step in [&sets, &chosen] {
        if own_folder(step, Some(device))?.is_none() {
            return Ok(None);
        }
    }
    Ok(Some((chosen, device)))
}

/// The device of the folder at `path`, looked at without following a link, or `None` when
/// nothing is there. With `device`, the folder must be on it.
///
/// # Errors
/// A link or something else that is not a folder at `path`, a folder on another device than
/// `device`, or a filesystem error.
fn own_folder(path: &Path, device: Option<u64>) -> io::Result<Option<u64>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a folder of this device's identity (a link or a file is there), so up removed nothing of the stored roster; report this before you run infraternal up again",
                path.display()
            ),
        ));
    }
    let found = device_of(&metadata);
    if device.is_some_and(|device| device != found) {
        return Err(on_another_device(path));
    }
    Ok(Some(found))
}

/// Remove the stored roster folder `store` and everything in it (#801 L1), never leaving
/// `device`, the identity folder's: every folder in it is first looked at without following a
/// link ([`same_device_tree`]), and one on another device (something mounted there) refuses
/// the removal before anything is removed. Then [`std::fs::remove_dir_all`] removes it, which
/// never follows a link inside it either. Nothing at `store` is not an error; that is asked
/// once, before the walk. Anything inside that goes missing during the walk is an error, so
/// a walk that did not finish never counts as "nothing there" and the anchor stays.
///
/// A mount made between the look and the removal needs root, which the lock and the
/// root-only folders above the identity already trust.
///
/// # Errors
/// A folder on another device, something in the store gone during the walk, or a filesystem
/// error.
fn remove_store(store: &Path, device: u64) -> io::Result<()> {
    match std::fs::symlink_metadata(store) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    same_device_tree(store, device)?;
    match std::fs::remove_dir_all(store) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Refuse when `path`, or any folder inside it, is a folder on another device than `device`;
/// a link is never followed, and anything that is not a folder is not looked into.
///
/// # Errors
/// A folder on another device (named), or a filesystem error.
fn same_device_tree(path: &Path, device: u64) -> io::Result<()> {
    #[cfg(test)]
    vanish_if_marked(path);
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir() {
        return Ok(());
    }
    if device_of(&metadata) != device {
        return Err(on_another_device(path));
    }
    for entry in std::fs::read_dir(path)? {
        same_device_tree(&entry?.path(), device)?;
    }
    Ok(())
}

/// The refusal for the folder at `path` on another device than the identity folder's.
fn on_another_device(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is on another device (something is mounted there), so up removed nothing of the stored roster; report this before you run infraternal up again",
            path.display()
        ),
    )
}

/// The device `metadata`'s file is on. In tests a folder named by [`seem_mounted`] reads as
/// on another device, so a test can show the refusal without mounting anything (which needs
/// root).
fn device_of(metadata: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    #[cfg(test)]
    if SEEM_MOUNTED.with(|mounted| mounted.borrow().contains(&(metadata.dev(), metadata.ino()))) {
        return !metadata.dev();
    }
    metadata.dev()
}

#[cfg(test)]
thread_local! {
    /// The folders (device, inode) [`device_of`] reports on another device in this test
    /// thread.
    static SEEM_MOUNTED: std::cell::RefCell<Vec<(u64, u64)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Make the folder at `path` read as on another device in this test thread, as if something
/// were mounted there.
///
/// # Panics
/// Nothing is at `path`.
#[cfg(test)]
pub(crate) fn seem_mounted(path: &Path) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(path).expect("a folder to mark");
    SEEM_MOUNTED.with(|mounted| mounted.borrow_mut().push((metadata.dev(), metadata.ino())));
}

/// Undo every [`seem_mounted`] in this test thread.
#[cfg(test)]
pub(crate) fn seem_unmounted() {
    SEEM_MOUNTED.with(|mounted| mounted.borrow_mut().clear());
}

#[cfg(test)]
thread_local! {
    /// The path [`same_device_tree`] removes just before it looks at it, in this test thread.
    static VANISHING: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Make the folder at `path` go away just before [`same_device_tree`] looks at it, once, in
/// this test thread: as if something else removed it while the walk was under way.
#[cfg(test)]
pub(crate) fn vanish_during_walk(path: &Path) {
    VANISHING.with(|vanishing| *vanishing.borrow_mut() = Some(path.to_owned()));
}

/// Remove `path` when [`vanish_during_walk`] named it.
///
/// # Panics
/// The removal failed.
#[cfg(test)]
fn vanish_if_marked(path: &Path) {
    let marked = VANISHING.with(|vanishing| {
        let mut vanishing = vanishing.borrow_mut();
        if vanishing.as_deref() == Some(path) {
            vanishing.take()
        } else {
            None
        }
    });
    if let Some(path) = marked {
        std::fs::remove_dir_all(path).expect("the folder to vanish");
    }
}

/// Pin a roster this host accepted through a join link (§7 step 6, or anchor-only recovery):
/// the anchor is `(deployment, genesis digest)` from the tag whose pin the roster verifies
/// from, and its floor is the accepted head.
///
/// A host that is re-joining gets the new set through the atomic swap
/// ([`rejoin::finish_in`]); any other host must hold no anchor yet, and the roster and anchor
/// go into the first layout, the anchor last, so a crash before it leaves a host with no
/// roster rather than half of one. Either way the roster must list this host with its own
/// identity key, which [`link::accept_commits`] already checked against the offer `up` sent;
/// the agent checks it again against the key it holds.
///
/// # Errors
/// [`io::ErrorKind::AlreadyExists`] for a host that keeps a roster and is not re-joining, a
/// roster that does not list this host's own identity key, or a filesystem error; nothing is
/// in force then that was not before.
fn pin_link_join_in(
    held: &Held,
    home: &IdentityHome,
    accepted: &link::Accepted,
) -> io::Result<Arc<PinnedView>> {
    let installation = InstallationId(home.installation.into_bytes());
    let identity = crate::node_identity::identity(Some(home))?;
    let identity = CompositeKey::from_public(identity.public_key());
    if !accepted.roster.view().authorizes(&installation, &identity) {
        return Err(refused(HostPinError::NotAMember));
    }
    let anchor = Anchor {
        genesis: accepted.anchor,
        floor: accepted.floor,
    };
    // The accepted roster keeps its commits as history, so a competing keeper-signed sibling
    // met later halts it and the store keeps the fork evidence.
    let store_into = |store: PathBuf| -> Result<HostPin, HostPinError> {
        infraternal_roster::PinStore::open(&store)?.initialize(&accepted.roster)?;
        HostPin::load(store, installation, &accepted.anchor)
    };
    if is_rejoining(held) {
        return rejoin::finish_in(held, home, &anchor, store_into, rejoin::Stage::Done)?
            .ok_or_else(|| io::Error::other("the re-join stopped before it finished"));
    }
    let (anchor_path, store) = paths(home)?;
    let mut held_pin = held.pin.lock().unwrap_or_else(PoisonError::into_inner);
    if held_pin.is_some() || read_anchor(&anchor_path)?.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "this device has already joined: run `infraternal up --rejoin` to join again",
        ));
    }
    let pin = store_into(store).map_err(refused)?;
    write_anchor(&anchor_path, &anchor)?;
    let view = pin.view();
    *held_pin = Some(pin);
    held.view
        .send_replace(Published::Verified(Arc::clone(&view)));
    Ok(view)
}

/// The `roster.sync` request from the server.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncRequest {
    /// The server's head tuple, standard base64 of its 108 bytes.
    head: String,
    /// At most one change after this host's head, standard base64.
    #[serde(default)]
    change: Option<String>,
    /// Present only on a keeper-backed rotation preflight.
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    #[serde(default)]
    rotation: Option<crate::host_rotation::Window>,
}

/// The answer to `roster.sync`.
#[derive(Serialize, Debug, PartialEq, Eq)]
struct SyncReply {
    /// This host's head after the call, or `None` when it has no verified roster.
    head: Option<String>,
    /// Set when this host is behind: send the change after this generation next.
    after: Option<u64>,
    /// Standard base64 of a host-only op 16 proposal, without the keeper signature.
    #[cfg(all(feature = "mesh", target_os = "linux"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    proposal: Option<String>,
}

/// Answer the server's `roster.sync` call; see the module docs.
///
/// # Errors
/// A malformed request, or a change that does not verify (the host keeps what it had).
pub fn sync(input: &[u8]) -> io::Result<Vec<u8>> {
    sync_in(held(), input)
}

/// [`sync`] for an explicit holder.
fn sync_in(held: &Held, input: &[u8]) -> io::Result<Vec<u8>> {
    let invalid = |reason: &'static str| io::Error::new(io::ErrorKind::InvalidInput, reason);
    let request: SyncRequest =
        serde_json::from_slice(input).map_err(|_| invalid("malformed roster sync"))?;
    let remote = BASE64
        .decode(&request.head)
        .ok()
        .and_then(|bytes| HeadTuple::from_bytes(&bytes).ok())
        .ok_or(invalid("roster head"))?;
    let mut held_pin = held.pin.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(pin) = held_pin.as_mut() else {
        return reply(&SyncReply {
            head: None,
            after: None,
            #[cfg(all(feature = "mesh", target_os = "linux"))]
            proposal: None,
        });
    };
    let moved = match (pin.next(&remote), request.change) {
        // Equal heads: no signature check, no disk access, nothing more to send.
        (Next::InSync | Next::SendSuffix { .. } | Next::ForeignDeployment, _)
        | (Next::RequestSuffix { .. } | Next::Conflict, None) => false,
        (Next::RequestSuffix { .. } | Next::Conflict, Some(change)) => {
            let change = BASE64
                .decode(change)
                .map_err(|_| invalid("roster change"))?;
            pin.apply(&[&change]).map_err(refused)?
        }
    };
    let local = pin.head();
    if moved
        || held
            .view
            .borrow()
            .verified()
            .is_none_or(|view| view.head != local)
    {
        let view = pin.view();
        #[cfg(all(feature = "mesh", target_os = "linux"))]
        if let Some(home) = crate::node_identity::identity_home()
            && let Err(error) = crate::host_rotation::reconcile(home, &view)
        {
            // A local key error can stall this host's switch. It must not
            // keep a verified removal or any other roster change unpublished.
            eprintln!("Infraternal host rotation could not install its identity: {error}");
        }
        held.view.send_replace(Published::Verified(view));
    }
    let after = matches!(pin.next(&remote), Next::RequestSuffix { .. }).then_some(local.generation);
    reply(&SyncReply {
        head: Some(BASE64.encode(local.to_bytes())),
        after,
        #[cfg(all(feature = "mesh", target_os = "linux"))]
        proposal: match (
            request.rotation.as_ref(),
            crate::node_identity::identity_home(),
        ) {
            (Some(window), Some(home)) if local == remote => crate::host_rotation::propose(
                home,
                &pin.view(),
                window,
                crate::node_service::now(),
                std::time::Instant::now(),
            )?
            .map(|proposal| BASE64.encode(proposal.to_bytes())),
            _ => None,
        },
    })
}

/// The `roster.genesis_proof` request from the server; see the module docs.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisProofRequest {
    /// The new deployment, standard base64 of 32 bytes.
    deployment: String,
    /// The account that owns this host, standard base64 of 16 bytes.
    owner: String,
    /// The mesh IPv4 address the server assigned, if any.
    #[serde(default)]
    mesh_v4: Option<std::net::Ipv4Addr>,
    /// The mesh IPv6 address the server assigned, if any.
    #[serde(default)]
    mesh_v6: Option<std::net::Ipv6Addr>,
}

/// The answer to `roster.genesis_proof`.
#[derive(Serialize)]
struct GenesisProofReply {
    /// Canonical `MachineRecord` bytes, standard base64.
    record: String,
    /// The possession proof over the record for the deployment, standard base64.
    proof: String,
}

/// Answer the server's `roster.genesis_proof` call: this host's own record for the new
/// deployment and its possession proof. See the module docs.
///
/// Only the server's own host answers, on the socketpair the server started it on
/// (`execution_uid` is `None`). Remote hosts never enter a genesis: they join by link or setup
/// key (kayg's §9 answer (b)), so every remote link is refused.
///
/// # Errors
/// A remote caller ([`io::ErrorKind::PermissionDenied`]), a malformed request, no identity
/// home, a host that already holds an anchor (re-pair is a separate, explicit step), or a key
/// that cannot be read.
pub fn genesis_proof(input: &[u8], execution_uid: Option<u32>) -> io::Result<Vec<u8>> {
    only_the_server(execution_uid)?;
    let home = crate::node_identity::identity_home()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no identity home"))?;
    let wireguard = own_wireguard_key(home)?;
    genesis_proof_in(held(), home, wireguard, input)
}

/// The mesh folder of this process's node, when it is not `<data>/node-identity/mesh`.
static MESH_FOLDER: OnceLock<PathBuf> = OnceLock::new();

/// Name this process's mesh folder. The server host's infraternal agent keeps its mesh state
/// in the server's data folder (`--mesh-state`), so its genesis record must name the
/// `WireGuard` key from there (U5, #801, D436). Set once at start, before any roster call; a
/// second, different folder is ignored and reported as `false`.
#[must_use]
pub fn set_mesh_folder(folder: PathBuf) -> bool {
    match MESH_FOLDER.set(folder) {
        Ok(()) => true,
        Err(folder) => MESH_FOLDER.get() == Some(&folder),
    }
}

/// This host's `WireGuard` public key, from its mesh folder, or `None` without one.
fn own_wireguard_key(home: &IdentityHome) -> io::Result<Option<[u8; 32]>> {
    let folder = MESH_FOLDER
        .get()
        .cloned()
        .unwrap_or_else(|| home.data.join(IDENTITY_DIRECTORY).join(MESH_DIRECTORY));
    wireguard_key_in(&folder)
}

/// Make sure a fresh device's pending join holds its `WireGuard` key before [`own_offer`] names
/// it (#801 L1), and return it: the key in `<data>/node-identity/mesh` when there is one (a
/// re-run after a rolled-back install offers the same key), else a new one made by the mesh
/// node's own writer (`infraternal_plugin_mesh::node::ensure_local_key`). The install binds
/// it to its enrolment (`Node::bind_fresh_key`), so the infraternal agent's first start keeps
/// it and the roster record names the key the device really uses.
///
/// Only for the pending join: an installed device's key is its mesh node's business, and its
/// offer just reads it. A pending join whose failed first start made a link is refused, not
/// cleaned: its key cannot be kept, and only `up --start-over` retires it.
///
/// # Errors
/// `infraternal_plugin_mesh::node::StartOverNeeded` when the join must start over; a folder
/// is not private, or the key cannot be read, made or saved.
#[cfg(all(feature = "mesh", target_os = "linux"))]
pub fn ensure_join_wireguard_key(home: &IdentityHome) -> io::Result<[u8; 32]> {
    let identity = home.data.join(IDENTITY_DIRECTORY);
    private_directory(&identity)?;
    let folder = identity.join(MESH_DIRECTORY);
    infraternal_plugin_mesh::node::Node::check_join_folder(&folder)?;
    private_directory(&folder)?;
    let (store, _) = infraternal_plugin_mesh::node_state::Store::open(&folder)?;
    let (_, public) = infraternal_plugin_mesh::node::ensure_local_key(&store)?;
    Ok(public.0)
}

/// [`ensure_join_wireguard_key`] on a Mac: the same folder, and the Mac node's own key writer
/// (`infraternal_plugin_mesh::macos_key::ensure_join_key`). The install moves the key into the
/// node's state folder before the first start (`macos_key::adopt_join_key`), since a Mac's
/// node keeps its key there rather than in the identity folder.
///
/// # Errors
/// A folder is not private, or the key cannot be read, made or saved.
#[cfg(all(feature = "mesh", target_os = "macos"))]
pub fn ensure_join_wireguard_key(home: &IdentityHome) -> io::Result<[u8; 32]> {
    let identity = home.data.join(IDENTITY_DIRECTORY);
    private_directory(&identity)?;
    let folder = identity.join(MESH_DIRECTORY);
    private_directory(&folder)?;
    Ok(infraternal_plugin_mesh::macos_key::ensure_join_key(&folder)?.0)
}

/// The `WireGuard` public key of the mesh store in `folder`, or `None` when there is no folder
/// or no key yet.
#[cfg(all(feature = "mesh", target_os = "linux"))]
fn wireguard_key_in(folder: &Path) -> io::Result<Option<[u8; 32]>> {
    if !folder.try_exists()? {
        return Ok(None);
    }
    let (store, _) = infraternal_plugin_mesh::node_state::Store::open(folder)?;
    Ok(store.public_key()?.map(|key| key.0))
}

/// The Mac node's `WireGuard` public key from its state folder `folder`, read-only, or `None`
/// before it made one (#876).
#[cfg(all(feature = "mesh", target_os = "macos"))]
fn wireguard_key_in(folder: &Path) -> io::Result<Option<[u8; 32]>> {
    Ok(infraternal_plugin_mesh::macos_key::public_key(folder)?.map(|key| key.0))
}

/// Without the mesh feature a host has no `WireGuard` key.
#[cfg(not(feature = "mesh"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "keeps the signature of the mesh build, which does return io errors"
)]
fn wireguard_key_in(_folder: &Path) -> io::Result<Option<[u8; 32]>> {
    Ok(None)
}

/// [`genesis_proof`] for an explicit holder, identity home and `WireGuard` key.
fn genesis_proof_in(
    held: &Held,
    home: &IdentityHome,
    wireguard: Option<[u8; 32]>,
    input: &[u8],
) -> io::Result<Vec<u8>> {
    use infraternal_roster::{AccountId, DeploymentId, MachineKind, MachineRecord, cutover};
    let invalid = |reason: &'static str| io::Error::new(io::ErrorKind::InvalidInput, reason);
    let request: GenesisProofRequest =
        serde_json::from_slice(input).map_err(|_| invalid("malformed genesis request"))?;
    let deployment: [u8; 32] = BASE64
        .decode(&request.deployment)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(invalid("deployment"))?;
    let owner: [u8; 16] = BASE64
        .decode(&request.owner)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(invalid("owner"))?;
    // Held for the whole call, so two requests cannot both find no deployment recorded.
    refuse_while_rejoining(held)?;
    let held_pin = held.pin.lock().unwrap_or_else(PoisonError::into_inner);
    if held_pin.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "this host already keeps a roster",
        ));
    }
    let secret = crate::node_identity::identity(Some(home))?;
    commit_to_deployment(
        &home
            .data
            .join(IDENTITY_DIRECTORY)
            .join(GENESIS_DEPLOYMENT_FILE),
        &deployment,
    )?;
    let (mode, execution_uid) = install_mode();
    let record = MachineRecord {
        installation_id: InstallationId(home.installation.into_bytes()),
        owner: AccountId(owner),
        identity_key: CompositeKey::from_public(secret.public_key()),
        wireguard_key: wireguard,
        kind: MachineKind::Host,
        mode,
        execution_uid,
        mesh_v4: request.mesh_v4.map(|address| address.octets()),
        mesh_v6: request.mesh_v6.map(|address| address.octets()),
        tags: Vec::new(),
    };
    record
        .check_fields()
        .map_err(|_| invalid("record fields"))?;
    let proof = cutover::prove_for_cutover(&DeploymentId(deployment), &record, &secret)
        .map_err(|_| io::Error::other("could not sign the genesis record"))?;
    serde_json::to_vec(&GenesisProofReply {
        record: BASE64.encode(record.to_bytes()),
        proof: BASE64.encode(proof.0.as_slice()),
    })
    .map_err(io::Error::other)
}

/// How this infraternal agent is installed, as its roster record says it: root runs a system
/// install (mode 1, no uid); any other user runs a user install (mode 2) under its own uid,
/// never 0 (`contracts/u5-roles.md`).
fn install_mode() -> (infraternal_roster::InstallMode, Option<u32>) {
    let user = nix::unistd::geteuid();
    if user.is_root() {
        (infraternal_roster::InstallMode::System, None)
    } else {
        (infraternal_roster::InstallMode::User, Some(user.as_raw()))
    }
}

/// An empty request (`{}`, unknown fields refused): `roster.genesis_reset` and the local
/// `roster.rejoin.*` calls say nothing but the call itself.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisResetRequest {}

/// Answer `roster.genesis_reset`: the server's deliberate re-genesis (R1 (a), a new deployment)
/// lets its own host sign for that deployment. `execution_uid` is the channel's: `None` only on
/// the socketpair the server itself started this infraternal agent on (the server's own host,
/// D436), `Some` on every link from a remote client.
///
/// Clears this host's genesis deployment, its anchor and its stored roster, and publishes "no
/// verified roster", so the next `roster.genesis_proof` records the new deployment and the
/// genesis admits the host again. It gives the server nothing new: the server's own host is in
/// its hands already. Every other host keeps its lock; it comes back by link re-pair.
///
/// # Errors
/// A remote caller ([`io::ErrorKind::PermissionDenied`], nothing changed), a malformed request,
/// no identity home, or a filesystem error.
pub fn genesis_reset(input: &[u8], execution_uid: Option<u32>) -> io::Result<Vec<u8>> {
    only_the_server(execution_uid)?;
    let home = crate::node_identity::identity_home()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no identity home"))?;
    genesis_reset_in(held(), home, input)
}

/// Reset an explicit holder and identity home after [`genesis_reset`] authorizes the caller.
fn genesis_reset_in(held: &Held, home: &IdentityHome, input: &[u8]) -> io::Result<Vec<u8>> {
    let mut held_pin = held.pin.lock().unwrap_or_else(PoisonError::into_inner);
    refuse_while_rejoining(held)?;
    let _: GenesisResetRequest = serde_json::from_slice(input)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "malformed genesis reset"))?;
    let (anchor_path, store) = paths(home)?;
    let folder = home.data.join(IDENTITY_DIRECTORY);
    // Drop the pin (and its open store) before its files go.
    *held_pin = None;
    held.view.send_replace(Published::Closed);
    let gone = |result: io::Result<()>| match result {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    };
    // The anchor in force first: without it nothing below is read as a roster again. Then
    // the pointer and every set, and the first layout's files.
    gone(std::fs::remove_file(&anchor_path))?;
    gone(std::fs::remove_dir_all(&store))?;
    gone(std::fs::remove_file(folder.join(rejoin::CURRENT_LINK)))?;
    gone(std::fs::remove_dir_all(folder.join(rejoin::SETS_DIRECTORY)))?;
    gone(std::fs::remove_file(folder.join(ANCHOR_FILE)))?;
    gone(std::fs::remove_dir_all(folder.join(STORE_DIRECTORY)))?;
    gone(std::fs::remove_file(folder.join(GENESIS_DEPLOYMENT_FILE)))?;
    std::fs::File::open(&folder)?.sync_all()?;
    held.view.send_replace(Published::Unanchored);
    Ok(b"{}".to_vec())
}

/// Record `deployment` as the one this host signs a genesis record for, or check it against
/// the one already recorded (join-link r2, M1). Written once, durably, before any proof leaves
/// the host: a private temporary file is synced and hard-linked into place, so a crash leaves
/// either no file or the whole one, and a second writer finds the first one's.
///
/// # Errors
/// [`io::ErrorKind::PermissionDenied`] for another deployment, or a recorded file that is not
/// a private 32-byte file of this user; nothing is replaced then.
fn commit_to_deployment(path: &Path, deployment: &[u8; 32]) -> io::Result<()> {
    use std::{
        fs::{self, File, OpenOptions},
        io::{Read as _, Write as _},
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    };
    let refused = |reason: &'static str| io::Error::new(io::ErrorKind::PermissionDenied, reason);
    let recorded = |path: &Path| -> io::Result<Option<[u8; 32]>> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        // No group or other permission bits at all (the mask reads better than a bit count).
        #[allow(clippy::verbose_bit_mask)]
        let private = metadata.is_file()
            && metadata.uid() == nix::unistd::geteuid().as_raw()
            && metadata.mode() & 0o077 == 0
            && metadata.len() == 32;
        if !private {
            return Err(refused("the genesis deployment file is not private"));
        }
        let mut bytes = [0; 32];
        file.read_exact(&mut bytes)?;
        Ok(Some(bytes))
    };
    let first = if let Some(first) = recorded(path)? {
        first
    } else {
        let folder = path
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let temporary = crate::node_identity::uuid_temporary(path);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&temporary)?;
        let linked = file
            .write_all(deployment)
            .and_then(|()| file.sync_all())
            .and_then(|()| fs::hard_link(&temporary, path));
        let _ = fs::remove_file(&temporary);
        match linked {
            Ok(()) => {
                File::open(folder)?.sync_all()?;
                *deployment
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                recorded(path)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?
            }
            Err(error) => return Err(error),
        }
    };
    if first == *deployment {
        Ok(())
    } else {
        Err(refused(
            "this host signs a genesis record for another deployment",
        ))
    }
}

/// Encode a sync answer.
fn reply(reply: &SyncReply) -> io::Result<Vec<u8>> {
    serde_json::to_vec(reply).map_err(io::Error::other)
}

/// Turn a roster refusal into an I/O error that names the reason, never key material.
fn refused(error: HostPinError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// Read the anchor file: `None` when absent; refused when not a private regular file of this
/// user or not an anchor.
fn read_anchor(path: &Path) -> io::Result<Option<Anchor>> {
    use std::{
        fs::OpenOptions,
        io::Read as _,
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    };
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    // No group or other permission bits at all (the mask reads better than a bit count).
    #[allow(clippy::verbose_bit_mask)]
    let private = metadata.is_file()
        && metadata.uid() == nix::unistd::geteuid().as_raw()
        && metadata.mode() & 0o077 == 0
        && metadata.len() == Anchor::BYTES as u64;
    if !private {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "roster anchor is not a private anchor file",
        ));
    }
    let mut bytes = Vec::with_capacity(Anchor::BYTES);
    file.read_to_end(&mut bytes)?;
    Anchor::from_bytes(&bytes)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "roster anchor is malformed"))
}

/// Write the anchor file atomically: a private temporary file, synced, renamed, folder synced.
fn write_anchor(path: &Path, anchor: &Anchor) -> io::Result<()> {
    use std::{
        fs::{self, File, OpenOptions},
        io::Write as _,
        os::unix::fs::OpenOptionsExt as _,
    };
    let folder = path
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let temporary = crate::node_identity::uuid_temporary(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&temporary)?;
    let written = file
        .write_all(&anchor.to_bytes())
        .and_then(|()| file.sync_all());
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    fs::rename(&temporary, path)?;
    File::open(folder)?.sync_all()
}

/// The host roster's tests: admission, sync, genesis records and the re-genesis reset.
#[cfg(test)]
#[path = "host_roster_tests.rs"]
mod tests;
