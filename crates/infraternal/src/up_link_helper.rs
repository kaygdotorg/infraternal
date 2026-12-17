//! The root helper as the key holder of a join link (#801 L1, D498, join-link §7).
//!
//! On Linux `up` runs as an ordinary account, and the host's identity key belongs to root: the
//! system infraternal agent runs as root, and its socket refuses other users. So the root
//! helper `up` already starts through `sudo` holds the key for the whole join:
//!
//! - `up` keeps the link secret `s` and checks every answer's tag (`up_link_wait`); the helper
//!   never sees `s`.
//! - The helper builds the offer, checks each proposal against the checkpoint at its pin and
//!   signs the possession proof, accepts the committed change, and pins the roster
//!   ([`serve`]); `up` never sees the key.
//!
//! They talk over the helper's stdin and stdout in frames: a four-byte tag, a big-endian `u32`
//! length and the payload ([`write_frame`], [`read_frame`]). A payload of several fields
//! prefixes each with its own `u32` length. Every read is bounded by the roster crate's own
//! limits ([`MAX_FRAME_BYTES`]), never by a number typed here. After the link phase the
//! helper writes today's text markers (`UP_STAGE=`, `UP_RESULT=`) as before.
//!
//! The same helper holds the key on a Mac in system mode (#876): `up` reaches it through the
//! same `sudo`, and only the pending join's folder differs ([`JOIN_DATA`]).
//!
//! **Where the key lives before the install.** The installer refuses an existing agent folder
//! and removes it on rollback (`up_install.rs`), so a fresh host's key waits in its own
//! folder, [`JOIN_DATA`] (root, mode 0700, never a link). Its key file names the installation
//! ID, so a second `up` reuses both and the approver can answer anchor-only. Right after the
//! enrollment and before the service first starts, [`Settle::apply`] pins the accepted roster
//! there and renames its `node-identity` folder into the agent's folder; the first start of
//! the infraternal agent already sees its anchor. When activation fails, [`Settle::undo`]
//! moves the folder back and takes back the pin, before the installer's rollback runs.
//!
//! **A settle survives a crash.** Before it pins, [`Settle::apply`] writes a marker,
//! [`SETTLING`], into the pending join folder, which stays (holding only the marker) until the
//! installer commits ([`Settle::finish`]) or the undo has put everything back. Power lost in
//! between, or an undo that failed, leaves the marker, and the next `up` reconciles it before
//! it decides anything else (`recover`, `recover_mac` on a Mac; #901): it never mistakes a half-finished
//! install for a joined device, and never makes fresh keys while the approved record is live.
//!
//! **One `up` at a time owns the pending join.** Every run that reads or changes it (the link
//! helper from recovery through the offer, a start-over, the settle and its undo; `up`'s own
//! settle check) holds [`JoinLock`] throughout (#901). Without it a second
//! helper could pass recovery, pause, then remove a join another helper had just marked and
//! moved. The lock is always taken before the install journal's, never after, so the two
//! cannot deadlock.
//!
//! **An installed host** re-joins (§7 "Re-joining", §9): the helper enters the durable
//! re-joining state through the running agent's `roster.rejoin.enter` (written to disk first),
//! so no roster sync writes while it pins; after the pin it asks the agent to `reload`.

use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use infraternal_agent::host_roster::{
    self,
    link::{Accepted, LinkHost},
};
use infraternal_agent::node_identity::IdentityHome;
use infraternal_roster::join_link::{HostOffer, Proposal};
use infraternal_roster::limits::{MAX_DELTA_BYTES, MAX_SNAPSHOT_BYTES};
use infraternal_roster::object::RawSignature;
use infraternal_roster::record::{COMPOSITE_KEY_BYTES, SIGNATURE_BYTES};
use infraternal_roster::{Digest, Pin};
use zeroize::Zeroizing;

/// The pending join of a fresh host, before the installer makes the agent's folder.
#[cfg(target_os = "linux")]
pub(super) const JOIN_DATA: &str = "/var/lib/infraternal/join";
/// The mode of the shared data folder `/var/lib/infraternal` on Linux, the folder
/// [`JOIN_DATA`] is in: root's, and others may pass through to the folders inside but never
/// list it. The installer makes the folder with it (`Install::begin_accepted`), the preflight
/// accepts the folder only with it, and a first join that runs before any install makes the
/// folder with it too ([`open_join_folder`]), so the folder looks the same whichever made it
/// (#1061).
#[cfg(target_os = "linux")]
pub(super) const DATA_FOLDER_MODE: u32 = 0o711;
/// The pending join of a fresh Mac, before the installer makes the agent's folder (#876).
///
/// It sits beside the install's base folder, not inside it: on a Mac that base folder existing
/// is what "this Mac has a system install" means (`up`'s preflight and refresh, user mode's
/// refusal, the mesh helper), so a pending join inside it would turn the next `up` after a
/// failed join into a refresh of an install that does not exist. `Settle::finish` removes it
/// once the install committed; until then it also holds the install's journal (`mac_install`).
#[cfg(target_os = "macos")]
pub(super) const JOIN_DATA: &str = "/Library/Application Support/infraternal-join";

/// The folder a Mac's pending-join lock ([`JOIN_LOCK`]) lives in (#876): its system volume is
/// read-only, so the lock sits in the folder that holds the pending join. `up` and
/// `uninstall --agent --system` both lock here, so they never work on the pending join at once.
#[cfg(target_os = "macos")]
pub(crate) fn mac_join_lock_root() -> std::path::PathBuf {
    Path::new(JOIN_DATA)
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_owned()
}

/// The settle marker in the pending join folder: written before [`Settle::apply`] pins, and
/// removed only once the install committed or the undo put everything back. It holds the
/// settled offer's [`settle_digest`] (32 bytes), so recovery takes back only the identity this
/// settle bound, then that identity's installation ID (16 bytes), which key rotation never
/// changes: once the installed device rotated its keys, `uninstall --agent --system` still shows the
/// marker is this install's by the ID (`proven_settle_marker`). A marker an older build wrote
/// holds the digest alone.
pub(super) const SETTLING: &str = "settling";

/// The device name every [`settle_digest`] is taken with. Recovery rebuilds the offer from
/// the identity on disk and cannot know the name the person's run gave it.
const SETTLE_NAME: &str = "device";

/// The digest a settle marker records for `offer`: [`HostOffer::digest`] of the same offer
/// under [`SETTLE_NAME`]. The offer's name is part of its bytes, but no file on the device
/// keeps it, so the marker leaves it out and recovery can rebuild the same digest from the
/// identity alone (r7 on build-std: the marker held the named digest, and every recovery
/// that should have taken the identity back started over).
pub(super) fn settle_digest(offer: &HostOffer) -> [u8; 32] {
    HostOffer {
        name: SETTLE_NAME.to_owned(),
        ..offer.clone()
    }
    .digest()
}

/// The first frame `up` sends: link mode, with a flags byte and the host's name.
pub(super) const START: [u8; 4] = *b"UPL1";
/// `up` → helper: check this proposal and sign (pin, genesis, checkpoint, proposal).
const SIGN: [u8; 4] = *b"SIGN";
/// `up` → helper: anchor-only recovery (pin, genesis, checkpoint).
const ANCHOR: [u8; 4] = *b"ANCH";
/// `up` → helper: a committed change to accept.
const ACCEPT: [u8; 4] = *b"ACPT";
/// `up` → helper: the approved install handoff (`UPJ2`), for a fresh host.
pub(super) const INSTALL: [u8; 4] = *b"INST";
/// `up` → helper: pin on an installed host; no install follows.
pub(super) const PIN: [u8; 4] = *b"PINN";
/// Helper → `up`: the offer bytes and the raw identity key.
const OFFER: [u8; 4] = *b"OFFR";
/// Helper → `up`: the possession proof.
const SIGNED: [u8; 4] = *b"SIGD";
/// Helper → `up`: the roster was accepted (it pins at install or on [`PIN`]).
const DONE: [u8; 4] = *b"DONE";
/// Helper → `up`: this answer was refused, in plain words; the wait goes on.
const REFUSED: [u8; 4] = *b"NOPE";
/// Helper → `up`: link mode cannot start; the payload is one `up::Failure` exit code.
const FAILED: [u8; 4] = *b"FAIL";
/// Helper → `up`: this host is in a roster and `--rejoin` was not given.
const IN_ROSTER: [u8; 4] = *b"ROST";
/// Helper → `up`: `--rejoin --abort` left the re-joining state; nothing to offer.
const ABORTED: [u8; 4] = *b"ABRT";
/// Helper → `up`: the pending join's failed first start made a link; it must start over.
const START_OVER: [u8; 4] = *b"OVER";
/// Helper → `up`: link mode stopped at a refusal `up` names with its own next step; the
/// payload is one byte (`LinkRefusal::code`, [`PREFLIGHT_REFUSED`] or [`LOCAL_STATE`]). The set aside runs
/// in the helper, so its refusals reach `up` this way (#901).
const REFUSAL: [u8; 4] = *b"RFSL";
/// The [`REFUSAL`] byte for the install preflight's refusal (`up::Failure::InstallConflict`),
/// whose text the helper printed; apart from every `LinkRefusal::code`.
pub(super) const PREFLIGHT_REFUSED: u8 = 0x80;
/// The [`REFUSAL`] byte for `up::Failure::LocalState`: the helper found this device's files in
/// a state it won't change (a link where a folder should be, a folder it can't lock), named in
/// the text it printed. An exit code can't carry it: that one is shared with plain failures.
pub(super) const LOCAL_STATE: u8 = 0x81;

/// The start flag for `--rejoin`.
pub(super) const FLAG_REJOIN: u8 = 1;
/// The start flag for `--rejoin --abort`.
pub(super) const FLAG_ABORT: u8 = 2;
/// The start flag for `--start-over`.
pub(super) const FLAG_START_OVER: u8 = 4;

/// The largest frame either side reads: a whole checkpoint plus one change and the small
/// fields beside them. Both come from the roster crate's limits, so the pipe takes whatever a
/// verifier would.
pub(super) const MAX_FRAME_BYTES: usize = MAX_SNAPSHOT_BYTES + MAX_DELTA_BYTES + 4096;

/// The largest refusal text the helper sends.
const MAX_REASON_BYTES: usize = 512;

/// Write one frame and flush it.
///
/// # Errors
/// The payload is larger than [`MAX_FRAME_BYTES`], or the pipe failed.
pub(super) fn write_frame(output: &mut impl Write, tag: [u8; 4], payload: &[u8]) -> io::Result<()> {
    output.write_all(&frame_header(tag, payload)?)?;
    output.write_all(payload)?;
    output.flush()
}

/// The tag and the length prefix of a frame.
fn frame_header(tag: [u8; 4], payload: &[u8]) -> io::Result<[u8; 8]> {
    let length = u32::try_from(payload.len())
        .ok()
        .filter(|_| payload.len() <= MAX_FRAME_BYTES)
        .ok_or_else(|| invalid("frame too large"))?;
    let mut header = [0; 8];
    header[..4].copy_from_slice(&tag);
    header[4..].copy_from_slice(&length.to_be_bytes());
    Ok(header)
}

/// One frame as read: its tag and its payload, wiped on drop.
pub(super) type Frame = ([u8; 4], Zeroizing<Vec<u8>>);

/// Read one frame of at most `max` payload bytes, or `None` when the pipe closed cleanly
/// before a frame began. The payload is wiped on drop: an install handoff carries the
/// invitation and a private key.
///
/// # Errors
/// A frame larger than `max`, a frame cut short, or a pipe error.
pub(super) fn read_frame(input: &mut impl Read, max: usize) -> io::Result<Option<Frame>> {
    let mut header = [0; 8];
    let mut filled = 0;
    while filled < header.len() {
        match input.read(&mut header[filled..])? {
            0 if filled == 0 => return Ok(None),
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            read => filled += read,
        }
    }
    let (tag, length) = parse_header(header, max)?;
    let mut payload = Zeroizing::new(vec![0; length]);
    input.read_exact(&mut payload)?;
    Ok(Some((tag, payload)))
}

/// Split a frame header and check its length against `max` before anything is allocated.
fn parse_header(header: [u8; 8], max: usize) -> io::Result<([u8; 4], usize)> {
    let mut tag = [0; 4];
    tag.copy_from_slice(&header[..4]);
    let mut length = [0; 4];
    length.copy_from_slice(&header[4..]);
    let length = usize::try_from(u32::from_be_bytes(length)).map_err(|_| invalid("length"))?;
    if length > max.min(MAX_FRAME_BYTES) {
        return Err(invalid("frame too large"));
    }
    Ok((tag, length))
}

/// Join fields into one payload, each with its `u32` length first.
fn fields(parts: &[&[u8]]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        parts.iter().map(|part| part.len() + 4).sum(),
    ));
    for part in parts {
        let length = u32::try_from(part.len()).map_err(|_| invalid("field too large"))?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// Split a payload into exactly `N` fields, each within its own limit.
fn split<const N: usize>(payload: &[u8], limits: [usize; N]) -> io::Result<[&[u8]; N]> {
    let mut out = [&payload[..0]; N];
    let mut rest = payload;
    for (slot, limit) in out.iter_mut().zip(limits) {
        let (length, tail) = rest
            .split_first_chunk::<4>()
            .ok_or_else(|| invalid("field cut short"))?;
        let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| invalid("field"))?;
        if length > limit || length > tail.len() {
            return Err(invalid("field too large"));
        }
        let (field, tail) = tail.split_at(length);
        *slot = field;
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(invalid("trailing bytes"));
    }
    Ok(out)
}

/// An [`io::ErrorKind::InvalidData`] error with a fixed reason.
fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// The first frame's payload: the flags byte, then the host's name (§5 characters only).
pub(super) fn start_payload(rejoin: bool, abort: bool, start_over: bool, name: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + name.len());
    let mut flags = 0;
    if rejoin {
        flags |= FLAG_REJOIN;
    }
    if abort {
        flags |= FLAG_ABORT;
    }
    if start_over {
        flags |= FLAG_START_OVER;
    }
    payload.push(flags);
    payload.extend_from_slice(name.as_bytes());
    payload
}

/// The first frame's payload, read: what `up` asks the helper for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_field_names,
    reason = "`start_over` is the `--start-over` flag's own name"
)]
pub(super) struct Start {
    /// `--rejoin`.
    pub(super) rejoin: bool,
    /// `--rejoin --abort`.
    pub(super) abort: bool,
    /// `--start-over`: retire the pending join first (a fresh device only).
    pub(super) start_over: bool,
    /// The host's name, shown on the approval screen.
    pub(super) name: String,
}

/// Read the first frame's payload.
///
/// # Errors
/// An empty payload, unknown flags (the set-aside flag, 8, is gone since D545), `--abort`
/// without `--rejoin`, `--start-over` with either, or a name that is not UTF-8.
pub(super) fn parse_start(payload: &[u8]) -> io::Result<Start> {
    let (&flags, name) = payload.split_first().ok_or_else(|| invalid("start"))?;
    if flags & !(FLAG_REJOIN | FLAG_ABORT | FLAG_START_OVER) != 0
        || flags == FLAG_ABORT
        || (flags & FLAG_START_OVER != 0 && flags != FLAG_START_OVER)
    {
        return Err(invalid("start flags"));
    }
    let name = std::str::from_utf8(name).map_err(|_| invalid("name"))?;
    Ok(Start {
        rejoin: flags & FLAG_REJOIN != 0,
        abort: flags & FLAG_ABORT != 0,
        start_over: flags & FLAG_START_OVER != 0,
        name: name.to_owned(),
    })
}

/// What the helper's first answer told `up`.
#[derive(Debug)]
pub(super) enum Started {
    /// The offer, ready for the start request.
    Offer(HostOffer),
    /// This host is in a roster and `--rejoin` was not given.
    InRoster,
    /// `--rejoin --abort` finished.
    Aborted,
    /// The pending join must start over (`up --start-over`).
    StartOver,
    /// Link mode cannot start here; the `up::Failure` exit code.
    Failed(u8),
    /// A refusal `up` names with its own next step ([`REFUSAL`]'s byte).
    Refused(u8),
}

/// Write the helper's first answer.
///
/// # Errors
/// A pipe error.
pub(super) fn write_started(output: &mut impl Write, started: &Started) -> io::Result<()> {
    match started {
        Started::Offer(offer) => write_frame(
            output,
            OFFER,
            &fields(&[&offer.to_bytes(), &offer.identity_key.0[..]])?,
        ),
        Started::InRoster => write_frame(output, IN_ROSTER, &[]),
        Started::Aborted => write_frame(output, ABORTED, &[]),
        Started::StartOver => write_frame(output, START_OVER, &[]),
        Started::Failed(code) => write_frame(output, FAILED, &[*code]),
        Started::Refused(code) => write_frame(output, REFUSAL, &[*code]),
    }
}

/// Read the helper's first answer. The offer is opened strictly (§5) with its full key, whose
/// SHA-256 must be the one the offer names.
fn parse_started(tag: [u8; 4], payload: &[u8]) -> io::Result<Started> {
    match tag {
        OFFER => {
            let [offer, key] = split(
                payload,
                [
                    infraternal_roster::join_link::MAX_OFFER_BYTES,
                    COMPOSITE_KEY_BYTES,
                ],
            )?;
            let (mut parsed, digest) = HostOffer::parse(offer).map_err(|_| invalid("offer"))?;
            let key = infraternal_roster::CompositeKey(Box::new(
                <[u8; COMPOSITE_KEY_BYTES]>::try_from(key).map_err(|_| invalid("identity key"))?,
            ));
            if key.sha256() != digest {
                return Err(invalid("identity key"));
            }
            parsed.identity_key = key;
            Ok(Started::Offer(parsed))
        }
        IN_ROSTER if payload.is_empty() => Ok(Started::InRoster),
        ABORTED if payload.is_empty() => Ok(Started::Aborted),
        START_OVER if payload.is_empty() => Ok(Started::StartOver),
        FAILED if payload.len() == 1 => Ok(Started::Failed(payload[0])),
        REFUSAL if payload.len() == 1 => Ok(Started::Refused(payload[0])),
        _ => Err(invalid("start answer")),
    }
}

/// The helper's side of one join request: the identity home whose key signs, the request's
/// checked pins, and the roster accepted so far.
pub(super) struct Holder {
    /// The identity home: [`JOIN_DATA`] for a fresh host, the agent's folder for an installed
    /// one.
    home: IdentityHome,
    /// The checked pins and the offer.
    host: LinkHost,
    /// The accepted roster, once there is one; pinned at install or on [`PIN`].
    accepted: Option<Accepted>,
}

/// How [`serve`] ended.
pub(super) enum Served {
    /// `up` sent the install handoff: install, then settle the link before the first start.
    Install(Zeroizing<Vec<u8>>, Settle),
    /// `up` asked to pin on an installed host.
    Pin(Accepted),
    /// `up` closed the pipe before a join; nothing is pinned.
    Closed,
}

impl Holder {
    /// The holder for `home`, offering `offer`.
    pub(super) const fn new(home: IdentityHome, offer: HostOffer) -> Self {
        Self {
            home,
            host: LinkHost::new(offer),
            accepted: None,
        }
    }

    /// The offer this request carries, for the helper's first answer.
    pub(super) const fn offer(&self) -> &HostOffer {
        self.host.offer()
    }

    /// Answer one `SIGN` frame: decode, then [`LinkHost::sign`] with this home's key.
    fn sign(&mut self, payload: &[u8]) -> Result<RawSignature, String> {
        let [pin, genesis, checkpoint, proposal] = split(
            payload,
            [Pin::BYTES, 64, MAX_SNAPSHOT_BYTES, MAX_DELTA_BYTES],
        )
        .map_err(|_| "the request does not decode".to_owned())?;
        let (pin, genesis) = pin_and_genesis(pin, genesis)?;
        let proposal = Proposal::from_bytes(proposal)
            .map_err(|_| "the proposal does not decode".to_owned())?;
        let signer = host_roster::link_signer(&self.home)
            .map_err(|_| "the identity key cannot be read".to_owned())?;
        self.host
            .sign(&proposal, pin, genesis, checkpoint, &signer, Instant::now())
            .map_err(|refusal| refusal.to_string())
    }

    /// Answer one `ANCH` frame: [`LinkHost::anchor`].
    fn anchor(&mut self, payload: &[u8]) -> Result<(), String> {
        let [pin, genesis, checkpoint] = split(payload, [Pin::BYTES, 64, MAX_SNAPSHOT_BYTES])
            .map_err(|_| "the request does not decode".to_owned())?;
        let (pin, genesis) = pin_and_genesis(pin, genesis)?;
        let accepted = self
            .host
            .anchor(pin, genesis, checkpoint)
            .map_err(|refusal| refusal.to_string())?;
        self.accepted = Some(accepted);
        Ok(())
    }

    /// Answer one `ACPT` frame: [`LinkHost::accept`].
    fn accept(&mut self, change: &[u8]) -> Result<(), String> {
        let accepted = self
            .host
            .accept(&[change])
            .map_err(|refusal| refusal.to_string())?;
        self.accepted = Some(accepted);
        Ok(())
    }
}

/// Decode a pin and a genesis digest.
fn pin_and_genesis(pin: &[u8], genesis: &[u8]) -> Result<(Pin, Digest), String> {
    let pin = Pin::from_bytes(pin).map_err(|_| "the pin does not decode".to_owned())?;
    let genesis = <[u8; 64]>::try_from(genesis)
        .map(Digest)
        .map_err(|_| "the genesis digest does not decode".to_owned())?;
    Ok((pin, genesis))
}

/// The helper's link loop after its first answer: answer `SIGN`, `ANCH` and `ACPT` frames until
/// `up` sends the install handoff or asks to pin, or closes the pipe. A refused answer is told
/// to `up` in words and the loop goes on; a frame out of order ends it.
///
/// # Errors
/// A malformed or out-of-order frame, or a pipe error.
pub(super) fn serve(
    input: &mut impl Read,
    output: &mut impl Write,
    mut holder: Holder,
) -> io::Result<Served> {
    loop {
        let Some((tag, payload)) = read_frame(input, MAX_FRAME_BYTES)? else {
            return Ok(Served::Closed);
        };
        let reply = match tag {
            SIGN => holder
                .sign(&payload)
                .map(|signature| (SIGNED, signature.0.to_vec())),
            ANCHOR => holder.anchor(&payload).map(|()| (DONE, Vec::new())),
            ACCEPT if payload.len() <= MAX_DELTA_BYTES => {
                holder.accept(&payload).map(|()| (DONE, Vec::new()))
            }
            INSTALL | PIN => {
                let accepted = holder
                    .accepted
                    .take()
                    .ok_or_else(|| invalid("nothing accepted"))?;
                let offer = settle_digest(holder.offer());
                return Ok(if tag == PIN {
                    Served::Pin(accepted)
                } else {
                    Served::Install(payload, Settle::new(holder.home, accepted, offer))
                });
            }
            _ => return Err(invalid("unexpected frame")),
        };
        match reply {
            Ok((tag, payload)) => write_frame(output, tag, &payload)?,
            Err(reason) => {
                let mut reason = reason.into_bytes();
                reason.truncate(MAX_REASON_BYTES);
                write_frame(output, REFUSED, &reason)?;
            }
        }
    }
}

/// A fresh host's accepted join, waiting for its install: the pending join's home and the
/// roster to pin.
pub(super) struct Settle {
    /// The pending join's identity home ([`JOIN_DATA`] in production).
    join: IdentityHome,
    /// The accepted roster.
    accepted: Accepted,
    /// The digest of the offer the approver accepted: what the [`SETTLING`] marker records.
    offer: [u8; 32],
    /// Where the enrolment the fresh mesh key is bound to comes from, read from the agent's
    /// folder after the install enrolled ([`crate::remote::local_mesh_enrolment`]; tests put
    /// in their own).
    #[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
    enrolment: EnrolmentSource,
    /// Whether [`Settle::undo`] has moved the identity back into the pending join and synced
    /// that. Until then a failed undo may leave the keys in the agent's folder
    /// ([`Settle::may_leave_keys_for_rollback`]).
    identity_back: AtomicBool,
    /// Tests only: make [`Settle::undo`] fail at one step, as a full disk or a dying device
    /// would.
    #[cfg(test)]
    fail_undo: Option<UndoStep>,
    /// The Mac node's state folder, where its key must be before the first start (the system
    /// or the user install's; [`Self::with_mesh_state`]). `None` refuses a record that names a
    /// key, so a caller that forgets it cannot start a node with a key the roster doesn't name.
    #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
    mesh_state: Option<std::path::PathBuf>,
    /// Whether [`Self::apply`] moved the key into `mesh_state`, so [`Self::undo`] gives back
    /// only a key it moved, never one an earlier install left there. The mesh crate sets it
    /// just before the key leaves the pending join (`macos_key::adopt_join_key`), so an
    /// adoption that fails after that still counts as moved (#876). It stays set until the
    /// undo has brought the key back ([`Self::may_leave_keys_for_rollback`]).
    #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
    moved_key: std::sync::atomic::AtomicBool,
}

/// Where a test makes [`Settle::undo`] fail.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UndoStep {
    /// The first look, for where the identity is: it fails as an I/O error would.
    Lookup,
    /// Before anything moved: the identity stays in the agent's folder.
    Reset,
    /// The look for the mesh folder in the agent's folder, before its reset: it fails as an
    /// I/O error would. Only the Linux mesh build has a mesh folder there to look for: a Mac
    /// keeps its key in the node's state folder (#876).
    #[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
    MeshLookup,
    /// After the identity moved back, before the pin is taken back.
    Unpin,
}

/// Reads the mesh enrolment from the agent's folder (see [`Settle`]).
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
pub(super) type EnrolmentSource = fn(&Path) -> io::Result<infraternal_plugin_mesh::node::Enrolment>;

impl Settle {
    /// A settle for `accepted` in the pending join `join`, whose accepted offer has the
    /// digest `offer`, reading the agent's enrolment the production way.
    pub(super) const fn new(join: IdentityHome, accepted: Accepted, offer: [u8; 32]) -> Self {
        Self {
            join,
            accepted,
            offer,
            #[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
            enrolment: crate::remote::local_mesh_enrolment,
            identity_back: AtomicBool::new(false),
            #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
            mesh_state: None,
            #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
            moved_key: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_undo: None,
        }
    }

    /// Whether the installer's rollback could take this device's keys with the agent's folder
    /// after [`Self::undo`] failed (#801 L1): true until the undo has moved the identity back
    /// into the pending join and synced that. An undo that found the identity already out of
    /// the agent's folder still answers true: holding the installer then keeps more than it
    /// needs to, never less. On any undo failure while this is true,
    /// [`activate_settled`] holds the installer, so no failure the checks before the undo did
    /// not foresee (the mesh crate's own refusals of a key's mode, owner or links among them)
    /// can let the rollback remove the identity and its keys.
    ///
    /// A platform whose undo puts a key back from elsewhere in the agent's state as a step of
    /// its own answers true until that step is done too, here.
    ///
    /// On a Mac that step is the key's return from the node's state folder
    /// ([`Self::return_mesh_key`]): the rename can bring the identity back while the key stays
    /// in that folder (a name in the way, so `macos_key::return_join_key` replaces nothing),
    /// and an installer's rollback removes that folder whole, the key with it (#876).
    pub(super) fn may_leave_keys_for_rollback(&self) -> bool {
        let keys_out = !self.identity_back.load(Ordering::SeqCst);
        #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
        let keys_out = keys_out || self.moved_key.load(Ordering::SeqCst);
        keys_out
    }

    /// The same settle, whose [`Self::undo`] fails at `step`.
    #[cfg(all(test, feature = "plugin-mesh"))]
    pub(super) const fn failing_undo_at(mut self, step: UndoStep) -> Self {
        self.fail_undo = Some(step);
        self
    }

    /// Whether a test asked [`Self::undo`] to fail at `step`.
    #[cfg(test)]
    fn undo_fails_at(&self, step: UndoStep) -> io::Result<()> {
        if self.fail_undo == Some(step) {
            return Err(io::Error::other("the test stopped the undo here"));
        }
        Ok(())
    }

    /// The same settle for a Mac whose node keeps its state (and so its key) in `state`:
    /// `MACHINE_STATE` for a system install, the user install's state folder otherwise.
    #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
    pub(super) fn with_mesh_state(mut self, state: &Path) -> Self {
        self.mesh_state = Some(state.to_owned());
        self
    }

    /// The same settle with another enrolment source; tests have no enrolled identity.
    #[cfg(all(test, feature = "plugin-mesh", target_os = "linux"))]
    pub(super) fn with_enrolment(mut self, enrolment: EnrolmentSource) -> Self {
        self.enrolment = enrolment;
        self
    }

    /// The `WireGuard` key the accepted roster's record for this device names, if any.
    fn named_wireguard_key(&self) -> Option<[u8; 32]> {
        let id = infraternal_roster::InstallationId(self.join.installation.into_bytes());
        self.accepted
            .roster
            .view()
            .machine(&id)
            .and_then(|record| record.wireguard_key)
    }

    /// Bind the pending join's fresh mesh key to the install's enrolment, so the infraternal
    /// agent's first start keeps it, but only when the accepted record names a key; the mesh
    /// crate refuses any other key or folder shape (`Node::bind_fresh_key`).
    #[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
    fn bind_mesh_key(&self, agent: &Path) -> io::Result<()> {
        let Some(named) = self.named_wireguard_key() else {
            return Ok(());
        };
        let mesh = self.join.data.join(IDENTITY_FOLDER).join(MESH_FOLDER);
        infraternal_plugin_mesh::node::Node::bind_fresh_key(&mesh, (self.enrolment)(agent)?, named)
    }

    /// On a Mac the node keeps its key in its state folder, not in the identity folder, and a
    /// first start keeps a key it finds there with no saved state; so instead of a binding,
    /// the key the accepted record names moves from the pending join into that folder, and the
    /// mesh crate refuses any other key or folder shape (`macos_key::adopt_join_key`).
    #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
    fn bind_mesh_key(&self, _agent: &Path) -> io::Result<()> {
        let Some(named) = self.named_wireguard_key() else {
            return Ok(());
        };
        let Some(state) = &self.mesh_state else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no mesh state folder to keep the key the roster names",
            ));
        };
        let mesh = self.join.data.join(IDENTITY_FOLDER).join(MESH_FOLDER);
        // The mesh crate marks the key moved itself, the moment it leaves the join: a sync or
        // the removal of the emptied join can still fail after that (#876).
        infraternal_plugin_mesh::macos_key::adopt_join_key(&mesh, state, named, &self.moved_key)
    }

    /// Without the mesh, a record that names a key cannot be honoured: refuse it.
    #[cfg(not(feature = "plugin-mesh"))]
    fn bind_mesh_key(&self, _agent: &Path) -> io::Result<()> {
        match self.named_wireguard_key() {
            None => Ok(()),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this build has no mesh to keep the key the roster names",
            )),
        }
    }

    /// The pending join folder this settle marks, where a Mac's install keeps its journal
    /// (`mac_install`, #876).
    #[cfg(target_os = "macos")]
    pub(super) fn join_folder(&self) -> &Path {
        &self.join.data
    }

    /// The [`settle_digest`] of the offer the approver accepted, as the [`SETTLING`] marker
    /// holds it; a Mac's install journal starts with it, so recovery uses only the journal of
    /// this settle.
    #[cfg(target_os = "macos")]
    pub(super) const fn offer_digest(&self) -> [u8; 32] {
        self.offer
    }

    /// The installation ID the pending join's key belongs to. Only the tests read it.
    #[cfg(test)]
    pub(super) const fn installation(&self) -> uuid::Uuid {
        self.join.installation
    }

    /// Write the [`SETTLING`] marker, durably, before anything of the settle happens.
    fn mark(&self) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut marker = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(self.join.data.join(SETTLING))?;
        marker.write_all(&self.offer)?;
        marker.write_all(self.join.installation.as_bytes())?;
        marker.sync_all()?;
        std::fs::File::open(&self.join.data)?.sync_all()
    }

    /// Pin the accepted roster into the pending join, then move its `node-identity` folder into
    /// the agent's folder `agent` with one `rename(2)`. Between the two, the mesh key the
    /// accepted record names is made the one the first start keeps: bound to the install's
    /// enrolment on Linux, moved into the node's state folder on a Mac
    /// ([`Self::with_mesh_state`]). The pending folder stays, holding only the [`SETTLING`]
    /// marker written first, until [`Self::finish`] or [`Self::undo`]. Runs after the
    /// enrollment and before the service first starts, so the infraternal agent's first start
    /// already sees its anchor. A host whose agent folder already has a
    /// `node-identity` is refused: that folder is never replaced.
    ///
    /// The pending identity's folders are checked where they are before the marker is
    /// written (`join_dir::check_identity_at`, #801 L1): one on another device, a link where
    /// the identity, one of its folders or one of its files belongs, or a key or the anchor
    /// that is not a plain file, refuses the settle while nothing of
    /// it has happened. The refusal is [`Unchanged`], so [`activate_settled`] neither stops a
    /// service nor undoes anything for it; the failed bind below takes the pin back through
    /// the same checked folders.
    ///
    /// # Errors
    /// The pending identity's folders are refused ([`Unchanged`]), the pin is refused, the
    /// agent folder already has an identity, or a filesystem error.
    pub(super) fn apply(&self, agent: &Path) -> io::Result<()> {
        join_dir::check_identity_at(&self.join.data).map_err(unchanged)?;
        self.mark()?;
        host_roster::pin_link_join(&self.join, &self.accepted)?;
        if let Err(error) = self.bind_mesh_key(agent) {
            // Nothing moved yet: take the pin back so the pending join is as it was.
            let _ = host_roster::unpin_link_join(&self.join);
            return Err(error);
        }
        let from = self.join.data.join(IDENTITY_FOLDER);
        let to = agent.join(IDENTITY_FOLDER);
        // A failure to look is an error, never "nothing there" (#801 L1).
        if recover_settle::present(&to)? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the agent folder already has an identity",
            ));
        }
        std::fs::rename(&from, &to)?;
        std::fs::File::open(agent)?.sync_all()?;
        std::fs::File::open(&self.join.data)?.sync_all()
    }

    /// After the installer committed: remove the marker this settle wrote, so nothing is left
    /// to recover, then the pending join folder when nothing else is in it. The marker is
    /// this settle's when it holds exactly what [`Self::mark`] wrote, and it goes only while
    /// it is still that file ([`clear_pending_join`]). Anything this run didn't make stays
    /// where it is; the caller names it ([`left_lines`]).
    ///
    /// # Errors
    /// A filesystem error; the next `up` then finds the marker beside a committed install and
    /// removes it once it proves it is this install's ([`recover`], `recover_mac` on a Mac).
    pub(super) fn finish(&self) -> io::Result<(MarkerProof, Cleared)> {
        let written = [self.offer.as_slice(), self.join.installation.as_bytes()].concat();
        let marker = match recover_settle::marker_file(&self.join.data.join(SETTLING)) {
            Ok((contents, id)) if contents == written => MarkerProof::Proven(id),
            Err(error) if error.kind() == io::ErrorKind::NotFound => MarkerProof::Absent,
            Ok(_) | Err(_) => MarkerProof::Unproven,
        };
        // A Mac's install journal sits beside the marker until now; the install it records
        // committed, so it goes first, the marker last (#876).
        #[cfg(target_os = "macos")]
        remove_committed_journal(&self.join.data)?;
        clear_pending_join(&self.join.data, marker)
    }

    /// After a failed activation, before the installer's rollback removes the agent's folder:
    /// reset the mesh folder to its key (what the failed start wrote is retired and the
    /// binding goes; `Node::reset_to_fresh_key`), move `node-identity` back into the pending
    /// join and take back the pin, so the key, the `WireGuard` key and the installation ID
    /// survive and the next `up` recovers anchor-only with the record already committed.
    ///
    /// When the failed start made a link, its `WireGuard` key cannot be kept: the identity
    /// still moves back (nothing is lost to the rollback), and the result is
    /// `Ok(Undone::StartOver)`. Only `up --start-over` then retires the pending join.
    ///
    /// Before anything changes, the agent folders in the identity are checked where it is
    /// (`join_dir::check_identity_at`): one mounted from another device stops the undo, and
    /// so does a link or another kind of entry where a key or the anchor belongs, which the
    /// mesh reset would otherwise refuse as a plain failure, leaving the identity in `agent`
    /// to the installer's rollback.
    ///
    /// # Errors
    /// A folder in the identity on another device, a link on a key's or roster's path, a key
    /// or the anchor that is not a plain file, or a failed look for where the identity or its
    /// mesh folder is, all refused before anything changed ([`Unchanged`]), or any other
    /// error. Until the identity is shown out of `agent`,
    /// [`Self::may_leave_keys_for_rollback`] stays true, and [`activate_settled`] holds the
    /// installer on either, so the keys stay.
    pub(super) fn undo(&self, agent: &Path) -> io::Result<Undone> {
        let from = agent.join(IDENTITY_FOLDER);
        let to = self.join.data.join(IDENTITY_FOLDER);
        // Only "nothing there" sends the check to the pending join: any other failure to look
        // is a refusal before anything changed (#801 L1), never read as the identity being
        // back already.
        // In tests a settle made with [`UndoStep::Lookup`] fails the look, as a transient I/O
        // error would.
        #[cfg(test)]
        let looked = self
            .undo_fails_at(UndoStep::Lookup)
            .and_then(|()| recover_settle::present(&from));
        #[cfg(not(test))]
        let looked = recover_settle::present(&from);
        let present = looked.map_err(unchanged)?;
        // The agent folders the undo resets or removes are checked where the identity is now,
        // before anything changes (#801 L1); a refusal is a failed undo, so the marker stays.
        join_dir::check_identity_at(if present { agent } else { &self.join.data })
            .map_err(unchanged)?;
        #[cfg(test)]
        self.undo_fails_at(UndoStep::Reset)?;
        let undone = if present {
            self.reset_mesh_key(agent, &from)?
        } else {
            Undone::Kept
        };
        if present {
            open_join_folder(&self.join.data)?;
            std::fs::rename(&from, &to)?;
            std::fs::File::open(&self.join.data)?.sync_all()?;
            self.identity_back.store(true, Ordering::SeqCst);
        }
        // A Mac's key went to the node's state folder, not with the identity: bring it back
        // beside the identity, wherever that is now.
        #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
        self.return_mesh_key(&to)?;
        #[cfg(test)]
        self.undo_fails_at(UndoStep::Unpin)?;
        host_roster::unpin_link_join(&self.join)?;
        // Everything is back: the marker goes last, so a crash before here leaves it for
        // `recover`.
        unmark(&self.join.data)?;
        Ok(undone)
    }

    /// The mesh half of [`Self::undo`], in the agent's folder before the move back.
    #[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
    fn reset_mesh_key(&self, agent: &Path, identity: &Path) -> io::Result<Undone> {
        use infraternal_plugin_mesh::node::{Node, needs_start_over};

        let mesh = identity.join(MESH_FOLDER);
        // Only "nothing there" means there is no mesh folder to reset (#801 L1): any other
        // failure to look is a refusal before anything changed, never read as no folder,
        // which would move the identity back still bound to the failed install's enrolment.
        #[cfg(test)]
        let looked = self
            .undo_fails_at(UndoStep::MeshLookup)
            .and_then(|()| recover_settle::present(&mesh));
        #[cfg(not(test))]
        let looked = recover_settle::present(&mesh);
        if !looked.map_err(unchanged)? {
            return Ok(Undone::Kept);
        }
        let Some(named) = self.named_wireguard_key() else {
            return Node::unbind_fresh_key(&mesh).map(|()| Undone::Kept);
        };
        match Node::reset_to_fresh_key(&mesh, &(self.enrolment)(agent)?, named) {
            Ok(()) => Ok(Undone::Kept),
            Err(error) if needs_start_over(&error) => Ok(Undone::StartOver),
            Err(error) => Err(error),
        }
    }

    /// Without the mesh there is no mesh folder to reset. On a Mac the identity folder holds
    /// no mesh state either (the key went to the node's state folder; [`Self::return_mesh_key`]
    /// brings it back), and a failed start leaves no link behind: its utun closed with it. So
    /// a Mac never has to start over.
    #[cfg(any(not(feature = "plugin-mesh"), target_os = "macos"))]
    #[allow(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "keeps the signature of the Linux mesh build"
    )]
    fn reset_mesh_key(&self, _agent: &Path, _identity: &Path) -> io::Result<Undone> {
        Ok(Undone::Kept)
    }

    /// Bring a Mac's key back from the node's state folder into the identity folder `identity`
    /// of the pending join, if [`Self::apply`] moved it (`macos_key::return_join_key`).
    ///
    /// The moved flag is cleared only once the key is back: when the return fails, the key
    /// may still be in the state folder, and [`Self::may_leave_keys_for_rollback`] then tells
    /// [`activate_settled`] to hold the installer, whose rollback would remove that folder.
    /// "Back" means the key the accepted record names is in the identity's mesh folder
    /// (`return_join_key` checks it), not just some key file at its place.
    #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
    fn return_mesh_key(&self, identity: &Path) -> io::Result<()> {
        match &self.mesh_state {
            Some(state) if self.moved_key.load(Ordering::SeqCst) => {
                // Only a named key is ever moved ([`Self::bind_mesh_key`]).
                let Some(named) = self.named_wireguard_key() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a key moved that the roster does not name",
                    ));
                };
                open_join_folder(&self.join.data)?;
                infraternal_plugin_mesh::macos_key::return_join_key(
                    state,
                    &identity.join(MESH_FOLDER),
                    named,
                )?;
                self.moved_key.store(false, Ordering::SeqCst);
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// How [`Settle::undo`] left the pending join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Undone {
    /// Everything is back in the pending join; the next `up` recovers with the same keys.
    Kept,
    /// The failed start made a link, so its `WireGuard` key cannot be kept: the device runs
    /// `up --start-over` and joins again as a new device, with a new ID and keys.
    #[cfg_attr(
        not(all(feature = "plugin-mesh", target_os = "linux")),
        expect(
            dead_code,
            reason = "only the Linux mesh build resets a key and so starts over: a Mac keeps its key in the state folder (#876), and a build without the mesh has none"
        )
    )]
    StartOver,
}

/// What the helper says when a join must start over (D469: "device"). The helper does not
/// know the server's address, so it names the argument; `up` itself prints the real one.
pub(super) const START_OVER_TEXT: &str = "This device couldn't finish joining. To join it again as a new device, run `sudo infraternal up <address> --start-over`.";

/// The error a failed first start ends with when the join must start over: its words are
/// [`START_OVER_TEXT`], and [`must_start_over`] finds it, so `up` reports the typed refusal
/// with the server's address instead of a partial install (#901).
#[derive(Debug)]
pub(super) struct MustStartOver;

impl std::fmt::Display for MustStartOver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(START_OVER_TEXT)
    }
}

impl std::error::Error for MustStartOver {}

/// Whether `error` is [`activate_settled`]'s [`MustStartOver`].
pub(super) fn must_start_over(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<MustStartOver>().is_some())
}

/// A check that refused before anything changed: [`Settle::apply`]'s check of the pending
/// identity, before its marker, and [`Settle::undo`]'s check of the identity where it is,
/// before the reset and the move back. Its words are the check's own.
#[derive(Debug)]
pub(super) struct Unchanged(io::Error);

impl std::fmt::Display for Unchanged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::error::Error for Unchanged {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// `error` as [`Unchanged`], keeping its kind.
fn unchanged(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), Unchanged(error))
}

/// Whether `error` is an [`Unchanged`] refusal.
pub(super) fn left_unchanged(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<Unchanged>().is_some())
}

/// The error [`activate_settled`] gives when the undo after a failed start refused to
/// change anything ([`Unchanged`]) and the installer was held for it: the identity, its
/// keys, the pin and the settle marker stay in the agent's folder, and the installer's
/// rollback changes nothing and keeps its journal, so the next `up` checks them first. The
/// caller keeps whatever else depends on that install too (the server's record of this
/// device), as for a service that could not be shown stopped. Its words are the refusal's.
#[derive(Debug)]
pub(super) struct KeptForNextUp(io::Error);

impl std::fmt::Display for KeptForNextUp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::error::Error for KeptForNextUp {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Whether `error` is [`activate_settled`]'s [`KeptForNextUp`]: the installer was held, and
/// everything stays for the next `up`.
pub(super) fn kept_for_next_up(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<KeptForNextUp>().is_some())
}

/// Run `activate` (the first start of the infraternal agent's service) with a join link's
/// accepted roster settled into `agent` just before it ([`Settle::apply`]), and taken back
/// right after a failed start ([`Settle::undo`]), before the installer's rollback removes
/// `agent`. Without a link, only `activate`. So the agent's first start always sees its
/// anchor, and a failed start never takes the key with it.
///
/// `installer` is what `activate`, `quiesce` and `hold` act on (the installer in
/// production, on Linux and the Mac alike).
/// After a failed start and before the undo, `quiesce` stops the service and proves it
/// stopped (#901): a failure after the service started must not reset the
/// mesh or move the identity under a running infraternal agent. When `quiesce` fails,
/// nothing is undone: the identity stays in `agent`, the pin and the settle marker stay,
/// and the installer keeps its journal (`Install::quiesce`), so the next `up` recovers once
/// the service is stopped.
///
/// When the undo refuses before it changes anything ([`Unchanged`]), or fails in any way
/// while the identity may still be in `agent` ([`Settle::may_leave_keys_for_rollback`]),
/// the installer's rollback would remove the identity and its keys with that folder,
/// following a mount into whatever is there. So `hold` is called: the installer must then
/// change nothing on rollback and keep its journal, as after a failed `quiesce` (#801 L1),
/// and the settle marker stays for the next `up`. The error is then [`KeptForNextUp`]. Only
/// an undo that failed after the identity was shown back in the pending join lets the
/// rollback go on.
///
/// # Errors
/// Settling or activation failed; after a failed activation the identity is back in the
/// pending join, unless the service could not be shown stopped or the undo failed before
/// the identity was back ([`KeptForNextUp`]). When the join must start over, the error is
/// [`MustStartOver`].
pub(super) fn activate_settled<I>(
    settle: Option<&Settle>,
    agent: &Path,
    installer: &mut I,
    activate: impl FnOnce(&mut I) -> io::Result<()>,
    quiesce: impl FnOnce(&mut I) -> io::Result<()>,
    hold: impl FnOnce(&mut I),
) -> io::Result<()> {
    let Some(settle) = settle else {
        return activate(installer);
    };
    let started = settle.apply(agent).and_then(|()| activate(installer));
    let Err(failed) = started else {
        // The install committed. A marker left by a failure here is removed by the next
        // `up` (`recover`, the committed case), so the join still counts as done.
        match settle.finish() {
            Ok((marker, cleared)) => {
                for line in left_lines(&settle.join.data, marker, cleared) {
                    eprintln!("infraternal up: {line}");
                }
            }
            Err(error) => {
                eprintln!("infraternal up: the finished join left its pending folder: {error}");
            }
        }
        return Ok(());
    };
    if left_unchanged(&failed) {
        // The settle was refused before its marker: nothing was written, pinned or moved,
        // and the service never started, so there is nothing to stop or undo, and the
        // installer's rollback reaches nothing of the pending join.
        return Err(failed);
    }
    if let Err(error) = quiesce(installer) {
        eprintln!("{failed}");
        eprintln!(
            "infraternal up: {error}. This device's keys stay where they are; the next infraternal up checks them first."
        );
        return Err(error);
    }
    match settle.undo(agent) {
        Ok(Undone::Kept) => Err(failed),
        Ok(Undone::StartOver) => {
            eprintln!("{failed}");
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                MustStartOver,
            ))
        }
        // Nothing changed, or the identity and its keys may still be in `agent` (#801 L1):
        // the installer keeps it all.
        Err(error) if left_unchanged(&error) || settle.may_leave_keys_for_rollback() => {
            hold(installer);
            eprintln!("{failed}");
            eprintln!(
                "infraternal up: {error}. This device's keys stay where they are, and up kept its install records; the next infraternal up checks them first."
            );
            Err(io::Error::new(error.kind(), KeptForNextUp(error)))
        }
        // The identity is back in the pending join, out of the rollback's way, and the marker
        // stays: the next `up` checks what is left before anything else and either recovers
        // the join or asks to start over (`recover`), never making fresh keys while the
        // approved record is live.
        Err(error) => {
            eprintln!(
                "infraternal up could not put this device's join back: {error}. The next infraternal up checks it first."
            );
            Err(failed)
        }
    }
}

/// `up --start-over`: retire the pending join `join` and remove it, so the next offer has a
/// new installation ID and new keys. Everything goes through the folder held open
/// ([`join_dir::JoinDir`]), so each removal is of the entry that was checked:
///
/// - the join's identity folder is retired only when it is shown to be one infraternal made
///   (a key file the agent can read, or a mesh folder), and only when every agent folder in
///   it that goes whole is on this device all the way down, checked before anything is
///   removed (`JoinDir::check_agent_folders`). Its mesh folder goes through the mesh
///   crate's full retirement first (a link the failed start made, its key and journal
///   included; `Node::start_over`), then each name the agent writes there is removed;
///   anything else stays inside it, and so does the folder. An identity folder that isn't
///   shown to be one is left whole;
/// - the settle marker is removed as a file, never as a folder: a folder at its name stays;
/// - the folder that [`open_join_folder`] made goes when nothing else is in it.
///
/// Whatever stays is named ([`left_lines`]). Nothing is there to retire on a device that
/// never started a join.
///
/// The key read that proves the identity (`stored_installation`) and the mesh crate's
/// retirement take paths, not the held folder: they rely on the join lock the caller holds
/// and on the checked folders above the pending join (`join_dir`'s module docs).
///
/// # Errors
/// The pending join breaks a rule [`open_join_folder`] checks, so does the folder it is in,
/// it changed while it was checked, a link of unproven ownership, or a filesystem error.
pub(super) fn start_over(join: &Path) -> io::Result<()> {
    let Some(dir) = join_dir::JoinDir::open(join)? else {
        return Ok(());
    };
    let identity = dir.identity(|| {
        matches!(
            infraternal_agent::node_identity::stored_installation(join),
            Ok(Some(_))
        )
    })?;
    // Every folder that goes whole is checked before the first removal, the mesh crate's
    // included, so a refusal leaves the join as it was (#801 L1).
    if let Some(identity) = identity {
        dir.check_agent_folders(identity)?;
    }
    // A Mac's pending join holds only its key and that key's rotation files (it is never
    // bound, and a failed start's state stays in the node's state folder), so retiring the
    // agent's names below retires all of it.
    #[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
    if identity.is_some_and(|identity| identity.proven) {
        let mesh = join.join(IDENTITY_FOLDER).join(MESH_FOLDER);
        // A failure to look stops the start-over (#801 L1): read as no mesh folder, it would
        // skip the mesh crate's retirement and leave a link the failed start made.
        if recover_settle::present(&mesh)? {
            infraternal_plugin_mesh::node::Node::start_over(&mesh)?;
        }
    }
    let marker = dir.remove_marker(dir.marker_as_found()?)?;
    if let Some(identity) = identity {
        dir.retire_identity(identity)?;
    }
    let cleared = dir.close()?;
    for line in left_lines(join, marker, cleared) {
        eprintln!("infraternal up: {line}");
    }
    Ok(())
}

/// `uninstall --agent --system` of a committed install: clear what is proven to be this install's
/// from the pending join `join`, so the fresh `up` that follows starts a new join with no
/// settle to recover (#801 L1). A marker can be left there when an install committed and its
/// [`Settle::finish`] did not run; without this, the next `up` would read it as a join whose
/// keys are gone. [`Settle::finish`] and the committed case of [`recover`] clear the same way.
///
/// This is the one way the pending join is cleared after a settle: only the [`SETTLING`]
/// marker is removed, only when `marker` proved it ([`proven_settle_marker`], asked before
/// the uninstall removed anything), and only while it is still the file the proof read, as a
/// file, through the folder held open ([`join_dir::JoinDir`]). Everything else is left as it
/// is: retired agent folders ([`RETIRED_PREFIX`]), which are never deleted, and anything this
/// install can't be shown to have made (an identity of another join, a folder of someone
/// else's). The folder itself goes only when nothing is left in it. Nothing is done when
/// there is no pending join.
///
/// The result says what is at the marker's name afterwards ([`MarkerProof::Unproven`] when
/// something stays there, a marker replaced since the proof included) and what the folder
/// still holds, for [`left_lines`].
///
/// The caller holds the pending join's lock ([`lock_join`]).
///
/// # Errors
/// The folder is not a private folder of this account's, it changed while it was checked, or
/// a filesystem error.
pub(crate) fn clear_pending_join(
    join: &Path,
    marker: MarkerProof,
) -> io::Result<(MarkerProof, Cleared)> {
    let Some(dir) = join_dir::JoinDir::open(join)? else {
        return Ok((MarkerProof::Absent, Cleared::Nothing));
    };
    let marker = dir.remove_marker(marker)?;
    Ok((marker, dir.close()?))
}

/// The calm lines that name what a clear of the pending join `join` left behind: its settle
/// marker when `marker` is [`MarkerProof::Unproven`], and the folder when `cleared` kept it.
/// `uninstall --agent --system` lists them with what else it left; `up` prints them on standard
/// error. One set of words for every clear, so they read the same wherever a person meets
/// them.
pub(crate) fn left_lines(join: &Path, marker: MarkerProof, cleared: Cleared) -> Vec<String> {
    let mut lines = Vec::new();
    if marker == MarkerProof::Unproven {
        lines.push(format!(
            "Left {} because up can't tell it is this install's join marker.",
            join.join(SETTLING).display()
        ));
    }
    match cleared {
        Cleared::KeptRetired => lines.push(format!(
            "Left {} because it keeps folders an earlier up set aside.",
            join.display()
        )),
        Cleared::KeptUnknown => lines.push(format!(
            "Left {} because it holds files this install didn't make.",
            join.display()
        )),
        Cleared::Nothing | Cleared::Removed => {}
    }
    lines
}

/// [`clear_pending_join`] for a Mac's `uninstall --agent --system` (#876, as on Linux, #801 L1): a
/// Mac's install also keeps its journal ([`mac_install`]) in the pending join, and a
/// committed one records a finished install, which is what the uninstall removes, so it goes
/// first, whoever's install it was: the next `up` would remove it too
/// (`up::link_flow`'s recovery). An unfinished journal, or one that can't be read, is the only
/// record of what a crashed install left, so it stays, and the folder with it. Then the
/// marker goes when `marker` proved it and it is still that file, and the rest is as on
/// Linux; the result is what [`clear_pending_join`] says is left. The journal goes as the
/// file that was read ([`remove_committed_journal`]).
///
/// The caller holds the pending join's lock ([`lock_join`]).
///
/// # Errors
/// The folder is not a private folder of this account's, it changed while it was checked, or
/// a filesystem error.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
pub(crate) fn clear_mac_pending_join(
    join: &Path,
    marker: MarkerProof,
) -> io::Result<(MarkerProof, Cleared)> {
    remove_committed_journal(join)?;
    clear_pending_join(join, marker)
}

/// Remove a Mac's install journal ([`mac_install`]) from the pending join `join` when it
/// records a committed install, as the file that was read: it is opened through the folder
/// held open ([`join_dir::JoinDir::open_file`]), read and checked as [`mac_install::read`]
/// does, and removed only while that file is still at its name
/// ([`join_dir::JoinDir::unlink_file`]), never as a folder (#876, #801 L1). A journal of an
/// unfinished install, one that can't be read and anything else at its name stay, and the
/// clear that follows names the folder that keeps them. Nothing is done when there is no
/// pending join.
///
/// # Errors
/// The pending join folder breaks a rule [`join_dir::JoinDir::open`] checks, or the removal
/// fails.
#[cfg(target_os = "macos")]
fn remove_committed_journal(join: &Path) -> io::Result<()> {
    let Some(dir) = join_dir::JoinDir::open(join)? else {
        return Ok(());
    };
    let Ok(Some((file, id))) = dir.open_file(mac_install::JOURNAL) else {
        return Ok(());
    };
    let owner = nix::unistd::geteuid().as_raw();
    if mac_install::read_open(&join.join(mac_install::JOURNAL), file, owner)
        .is_ok_and(|journal| journal.committed())
    {
        dir.unlink_file(mac_install::JOURNAL, id)?;
    }
    Ok(())
}

/// What a clear of the pending join left ([`clear_pending_join`], [`start_over`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cleared {
    /// There was no pending join.
    Nothing,
    /// The pending join is gone.
    Removed,
    /// The pending join stays, holding only folders set aside earlier, which are never
    /// deleted.
    KeptRetired,
    /// The pending join stays, holding something this install can't be shown to have made.
    KeptUnknown,
}

/// The name a retired agent folder gets in the pending join, followed by its number
/// (`up::install::set_aside`, #901).
pub(super) const RETIRED_PREFIX: &str = "retired-";

/// The pending-join lock's file, beside the install journal under the namespace root: root's,
/// 0600, never removed, so every run locks the same inode.
pub(crate) const JOIN_LOCK: &str = ".infraternal-up.join-lock";

/// The pending join's exclusive lock (#901; see the module docs). Holding one is
/// what lets a run recover, offer, retire or settle the pending join; dropping it lets go.
#[derive(Debug)]
pub(crate) struct JoinLock {
    /// The locked file; nothing is written to it.
    file: std::fs::File,
}

impl Drop for JoinLock {
    /// Unlock explicitly, not only by closing: a child another thread forks at this moment
    /// holds a copy of the descriptor until its exec closes it (close-on-exec), and the lock
    /// belongs to the open file both copies share, so closing ours alone would leave it held
    /// for that while. The install journal's lock does the same.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Take the pending join's lock under the namespace root `root` (`/` in production), waiting
/// for nobody: a run that holds it is still working, and this one stops instead.
///
/// The file is opened without following a link and without blocking, and must be a regular
/// file of this user's, mode 0600, with one link, still at its name: a planted file is
/// refused, never fixed.
///
/// # Errors
/// Another run holds the lock (the error says so), the file breaks a rule, or a filesystem
/// error.
pub(crate) fn lock_join(root: &Path) -> io::Result<JoinLock> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let path = root.join(JOIN_LOCK);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(&path)?;
    let check = |file: &std::fs::File| -> io::Result<()> {
        let metadata = file.metadata()?;
        let named = std::fs::symlink_metadata(&path)?;
        if !metadata.is_file()
            || metadata.uid() != nix::unistd::geteuid().as_raw()
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 1
            || (metadata.dev(), metadata.ino()) != (named.dev(), named.ino())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is not the lock infraternal up keeps. Nothing was changed; report this before you run infraternal up again",
                    path.display()
                ),
            ));
        }
        Ok(())
    };
    check(&file)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another infraternal up is still joining this device. Wait for it to finish, then run infraternal up again",
            ));
        }
        Err(std::fs::TryLockError::Error(error)) => return Err(error),
    }
    // The name may have been replaced between the open and the lock.
    check(&file)?;
    Ok(JoinLock { file })
}

/// Tests only: leave `contents` as the [`SETTLING`] marker in the pending join `join`, as
/// [`Settle::mark`] writes it (mode 0600), so recovery reads it like a crash's.
#[cfg(test)]
pub(crate) fn write_marker(join: &Path, contents: &[u8]) {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(join.join(SETTLING))
        .and_then(|mut marker| marker.write_all(contents))
        .expect("test marker");
}

/// Remove the [`SETTLING`] marker from the pending join `join`, durably. Already gone counts
/// as done, so a repeated undo or recovery lands in the same place.
///
/// # Errors
/// A filesystem error.
fn unmark(join: &Path) -> io::Result<()> {
    match std::fs::remove_file(join.join(SETTLING)) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    std::fs::File::open(join)?.sync_all()
}

/// The identity folder inside a data folder; the infraternal agent keeps its key, anchor,
/// roster and mesh state there.
const IDENTITY_FOLDER: &str = "node-identity";
/// The mesh node's folder inside [`IDENTITY_FOLDER`]; it holds the `WireGuard` key.
#[cfg(feature = "plugin-mesh")]
const MESH_FOLDER: &str = "mesh";

/// Open (or make) the pending join folder `join`: a directory owned by this user with no
/// group or other permission bits, never a link. One that breaks a rule is refused, never
/// fixed.
///
/// On Linux the folder it is in, the shared data folder, is made first when it is missing
/// ([`make_data_folder`]): on a device that never had infraternal the join runs before any
/// install, and without it every first `up` failed with "No such file or directory" (#1061).
///
/// # Errors
/// The folder breaks a rule, or a filesystem error.
pub(super) fn open_join_folder(join: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    match std::fs::symlink_metadata(join) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir()
                || metadata.uid() != nix::unistd::geteuid().as_raw()
                || metadata.mode() & 0o077 != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the pending join folder is not a private folder",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            #[cfg(target_os = "linux")]
            if let Some(base) = join.parent() {
                make_data_folder(base)?;
            }
            std::fs::DirBuilder::new().mode(0o700).create(join)?;
            if let Some(parent) = join.parent() {
                std::fs::File::open(parent)?.sync_all()?;
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// The one name, beside the shared data folder in `/var/lib`, under which
/// [`make_data_folder`] stages it before publishing it. A fixed name, so a run cut off before
/// the publish leaves something the next run knows and can remove: an empty folder of this
/// account's, never anything else.
#[cfg(target_os = "linux")]
const DATA_FOLDER_STAGING: &str = ".infraternal-up-data.pending";

/// Make the shared data folder `base` when it is missing, as the installer makes its folders
/// (`Install::directory`): staged privately beside it under [`DATA_FOLDER_STAGING`], given
/// [`DATA_FOLDER_MODE`] and synced there, then published under its final name with the same
/// no-replace rename the installer uses (`infraternal_shim::publish_install_directory`), and
/// the folder and its parent synced. So the folder never exists under its name with any other
/// mode: a run cut off at any point leaves either no folder or the right one, never a 0700 one
/// the preflight's exact check would refuse on every retry (#1061). Owned by this account
/// (root in production). Only the one folder: its parent (`/var/lib`) is the system's and never
/// made here.
///
/// Where the filesystem has no no-replace rename, nothing is made: the staging folder is
/// removed and `up` stops with a plain refusal ([`publish_data_folder`]). Every filesystem
/// `/var/lib` is expected on (ext4, xfs, btrfs, tmpfs) has the rename, and a clear refusal is
/// better than a create-then-chmod that a cut could leave stuck. The installer's own fallback
/// (`Install::publish_directory`) is a different case: it is journaled, so a cut there is
/// rolled back.
///
/// A folder already there, or one that appears before the publish, is never replaced. Either
/// way it must pass [`check_data_folder`] before the join folder is made in it; the
/// preflight and the installer judge the rest. An empty staging folder of this account's that
/// an earlier, cut-off run left is removed first; anything else under that name is refused,
/// never removed.
///
/// The installer's journal is not shared: the join runs before any install opens one, so the
/// staging name, not a journal record, is what lets the next run clean up.
///
/// # Errors
/// A filesystem error, such as a missing parent; something under the staging name that this
/// run did not leave; a data folder another account could change; or a filesystem without the
/// no-replace rename.
#[cfg(target_os = "linux")]
fn make_data_folder(base: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    match std::fs::symlink_metadata(base) {
        Ok(_) => return check_data_folder(base),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = base
        .parent()
        .ok_or_else(|| io::Error::other("the data folder has no parent"))?;
    let staging = parent.join(DATA_FOLDER_STAGING);
    clear_data_folder_staging(&staging)?;
    std::fs::DirBuilder::new().mode(0o700).create(&staging)?;
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(DATA_FOLDER_MODE))?;
    std::fs::File::open(&staging)?.sync_all()?;
    #[cfg(test)]
    data_folder_seam_before_publish(base)?;
    if publish_data_folder(&staging, base)? {
        std::fs::File::open(base)?.sync_all()?;
        std::fs::File::open(parent)?.sync_all()
    } else {
        // Another run made it first: judged like a folder that was already there.
        check_data_folder(base)
    }
}

/// Publish the staged data folder `staging` as `base` without replacing anything there:
/// `true` when it was published, `false` when a `base` appeared meanwhile (the staging folder
/// is then removed and `base` left to the caller's check). Where the filesystem has no
/// no-replace rename, the staging folder is removed and `up` stops: nothing is made under
/// `base` (see [`make_data_folder`]).
///
/// # Errors
/// A filesystem error, or a filesystem without the no-replace rename.
#[cfg(target_os = "linux")]
fn publish_data_folder(staging: &Path, base: &Path) -> io::Result<bool> {
    match rename_no_replace(staging, base) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            std::fs::remove_dir(staging)?;
            Ok(false)
        }
        Err(error) if no_replace_unsupported(&error) => refuse_unsupported(staging, base),
        Err(error) => Err(error),
    }
}

/// Whether `error` is the kernel saying it has no no-replace rename here: the errors the
/// installer's publish reads the same way (`Install::publish_directory`).
#[cfg(target_os = "linux")]
fn no_replace_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(nix::libc::ENOSYS | nix::libc::EINVAL | nix::libc::EOPNOTSUPP)
    )
}

/// Remove the staging folder and refuse: this filesystem can't make `base` so that a cut
/// never leaves it with the wrong mode (#1061).
///
/// # Errors
/// Always: the refusal, or the error removing the staging folder.
#[cfg(target_os = "linux")]
fn refuse_unsupported(staging: &Path, base: &Path) -> io::Result<bool> {
    std::fs::remove_dir(staging)?;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "the filesystem that holds {} can't make that folder safely (it has no rename that never replaces), so up stops here and changes nothing",
            base.display()
        ),
    ))
}

/// The installer's no-replace rename (`infraternal_shim::publish_install_directory`), or in
/// tests the answer [`data_folder_seam`] asked for.
///
/// # Errors
/// The kernel's error, `AlreadyExists` when `base` is there.
#[cfg(target_os = "linux")]
fn rename_no_replace(staging: &Path, base: &Path) -> io::Result<()> {
    #[cfg(test)]
    if DATA_FOLDER_SEAM.with(std::cell::Cell::get) == DataFolderSeam::Unsupported {
        return Err(io::Error::from_raw_os_error(nix::libc::EOPNOTSUPP));
    }
    infraternal_shim::publish_install_directory(staging, base)
}

/// The rule for a data folder this run didn't make, the same as the one the join folder's
/// parent is held to (`join_dir::JoinDir::open`): a folder, never a link, of root's or this
/// account's, that neither group nor others can write.
///
/// # Errors
/// The folder breaks the rule, or a filesystem error.
#[cfg(target_os = "linux")]
fn check_data_folder(base: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(base)?;
    let owner = metadata.uid();
    if !metadata.file_type().is_dir()
        || (owner != 0 && owner != nix::unistd::geteuid().as_raw())
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a folder only root or this account can change, so up stops here and changes nothing",
                base.display()
            ),
        ));
    }
    Ok(())
}

/// Remove what a cut-off [`make_data_folder`] left at `staging`: an empty folder of this
/// account's, never a link, never a folder with anything in it (`remove_dir` refuses those).
/// Anything else there is refused.
///
/// # Errors
/// Something at `staging` this account didn't leave, or a filesystem error.
#[cfg(target_os = "linux")]
fn clear_data_folder_staging(staging: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::symlink_metadata(staging) {
        Ok(metadata)
            if metadata.file_type().is_dir()
                && metadata.uid() == nix::unistd::geteuid().as_raw() =>
        {
            std::fs::remove_dir(staging)
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a folder an earlier infraternal up left; move it aside, then run infraternal up again",
                staging.display()
            ),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Test seam: what [`make_data_folder`] meets on this thread, in place of a kill, a filesystem
/// without the no-replace rename, or another run that made the folder first.
#[cfg(all(test, target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DataFolderSeam {
    /// Nothing: the real path.
    Off,
    /// Stop after the staging folder is ready, just before the publish, as a kill there would.
    StopBeforePublish,
    /// The no-replace rename answers that it isn't supported.
    Unsupported,
    /// Just before the publish, another run makes the folder with this mode.
    AppearsWithMode(u32),
}

#[cfg(all(test, target_os = "linux"))]
std::thread_local! {
    /// This thread's [`DataFolderSeam`].
    static DATA_FOLDER_SEAM: std::cell::Cell<DataFolderSeam> =
        const { std::cell::Cell::new(DataFolderSeam::Off) };
}

/// Test seam: set what this thread's next [`make_data_folder`] calls meet.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn data_folder_seam(seam: DataFolderSeam) {
    DATA_FOLDER_SEAM.with(|cell| cell.set(seam));
}

/// Act out the seam that comes just before the publish: a stop, or another run's folder.
#[cfg(all(test, target_os = "linux"))]
fn data_folder_seam_before_publish(base: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    match DATA_FOLDER_SEAM.with(std::cell::Cell::get) {
        DataFolderSeam::StopBeforePublish => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "stopped before the data folder was published",
        )),
        DataFolderSeam::AppearsWithMode(mode) => {
            std::fs::DirBuilder::new().mode(0o700).create(base)?;
            std::fs::set_permissions(base, std::fs::Permissions::from_mode(mode))
        }
        DataFolderSeam::Off | DataFolderSeam::Unsupported => Ok(()),
    }
}

/// The pending join's identity home in `join`: its stored installation ID, or a fresh one.
///
/// The identity's folders are checked where they are right after the pending join is opened
/// (`join_dir::check_identity_at`, #801 L1), before anything reads or writes in them: the
/// offer that follows makes the identity key and the mesh key there when they are missing,
/// and through a link, or into a folder mounted from another device, those keys would land
/// outside this device's identity.
///
/// # Errors
/// The folder or its key file breaks a rule, or a folder of the identity is on another
/// device or reached through a link.
pub(super) fn join_home(join: &Path) -> io::Result<IdentityHome> {
    open_join_folder(join)?;
    join_dir::check_identity_at(join)?;
    let installation = infraternal_agent::node_identity::stored_installation(join)?
        .unwrap_or_else(uuid::Uuid::new_v4);
    Ok(IdentityHome {
        data: join.to_owned(),
        installation,
    })
}

/// A fresh device's key holder: the pending join in `join` (made when missing, its stored
/// installation ID reused), whose key and offer this run uses. With `start_over_first`
/// (`up --start-over`) the pending join is retired and removed first ([`start_over`]), so
/// the offer has a new installation ID and new keys; without it nothing is retired. A
/// pending join that holds an anchor is refused: every pin this helper writes there is moved
/// into the agent's folder or taken back in the same run, so one left behind means something
/// else wrote it.
///
/// # Errors
/// The folder or key breaks a rule, an anchor is there, the join must start over
/// (`StartOverNeeded`), or the offer cannot be built.
#[cfg(any(test, target_os = "macos"))]
pub(super) fn fresh_holder(
    join: &Path,
    name: String,
    start_over_first: bool,
) -> io::Result<Holder> {
    fresh_holder_checked(join, name, start_over_first, None)
}

/// The fresh key holder (as the test-only `fresh_holder` makes it) for the link helper,
/// under the pending join's lock (#901).
/// `recovered` is what [`recover`] found under the same lock. A start-over removes a marked
/// pending join only when that recovery said the join must start over; a marker it did not
/// see is checked again here and refused, never removed.
///
/// # Errors
/// The folder or key breaks a rule, an anchor is there, the join must start over
/// (`StartOverNeeded`), the offer cannot be built, or a marker the locked recovery did not
/// leave for a start-over.
pub(super) fn fresh_holder_locked(
    join: &Path,
    name: String,
    start_over_first: bool,
    _lock: &JoinLock,
    recovered: Recovered,
) -> io::Result<Holder> {
    fresh_holder_checked(join, name, start_over_first, Some(recovered))
}

/// The fresh key holder with the locked recovery's result, when there is one.
fn fresh_holder_checked(
    join: &Path,
    name: String,
    start_over_first: bool,
    recovered: Option<Recovered>,
) -> io::Result<Holder> {
    if start_over_first
        && recovered.is_some_and(|recovered| recovered != Recovered::StartOver)
        && recover_settle::present(&join.join(SETTLING))?
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the pending join has an unfinished settle that this run did not recover",
        ));
    }
    if start_over_first {
        start_over(join)?;
    }
    // A settle left unreconciled is [`recover`]'s, which runs first; never offer over it, nor
    // over a marker that could not be looked at (#801 L1).
    if recover_settle::present(&join.join(SETTLING))? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the pending join has an unfinished settle",
        ));
    }
    let home = join_home(join)?;
    if host_roster::holds_anchor(&home)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the pending join has already joined",
        ));
    }
    // The offer names the WireGuard key the device's mesh will use, so make it first; a re-run
    // finds the one an earlier run made.
    #[cfg(feature = "plugin-mesh")]
    host_roster::ensure_join_wireguard_key(&home)?;
    let offer = host_roster::own_offer(&home, name)?;
    Ok(Holder::new(home, offer))
}

/// The key holder as `up` reaches it: the helper's stdin and stdout.
pub(super) struct PipeHolder<R, W> {
    /// The helper's stdout.
    input: R,
    /// The helper's stdin.
    output: W,
}

impl<R, W> PipeHolder<R, W>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    /// Talk to the helper over `input` (its stdout) and `output` (its stdin).
    pub(super) const fn new(input: R, output: W) -> Self {
        Self { input, output }
    }

    /// Send the first frame and read the helper's first answer.
    ///
    /// # Errors
    /// A pipe error, or an answer that does not decode.
    pub(super) async fn start(
        &mut self,
        rejoin: bool,
        abort: bool,
        start_over: bool,
        name: &str,
    ) -> io::Result<Started> {
        self.send(START, &start_payload(rejoin, abort, start_over, name))
            .await?;
        let (tag, payload) = self.receive().await?;
        parse_started(tag, &payload)
    }

    /// Send the last frame (the install handoff, or [`PIN`]) and give back the pipes, so the
    /// caller reads the helper's markers as before.
    ///
    /// # Errors
    /// A pipe error.
    pub(super) async fn finish(mut self, tag: [u8; 4], payload: &[u8]) -> io::Result<(R, W)> {
        self.send(tag, payload).await?;
        Ok((self.input, self.output))
    }

    /// Write one frame.
    async fn send(&mut self, tag: [u8; 4], payload: &[u8]) -> io::Result<()> {
        use tokio::io::AsyncWriteExt as _;
        self.output.write_all(&frame_header(tag, payload)?).await?;
        self.output.write_all(payload).await?;
        self.output.flush().await
    }

    /// Read one answer frame; answers are small.
    async fn receive(&mut self) -> io::Result<Frame> {
        use tokio::io::AsyncReadExt as _;
        let mut header = [0; 8];
        self.input.read_exact(&mut header).await?;
        let (tag, length) = parse_header(header, COMPOSITE_KEY_BYTES + 4096)?;
        let mut payload = Zeroizing::new(vec![0; length]);
        self.input.read_exact(&mut payload).await?;
        Ok((tag, payload))
    }

    /// Send a request and read its answer: `Ok` with the answer's payload for `success`, the
    /// helper's words for a refusal.
    async fn ask(
        &mut self,
        tag: [u8; 4],
        payload: &[u8],
        success: [u8; 4],
    ) -> Result<Zeroizing<Vec<u8>>, crate::up_link_wait::HolderError> {
        use crate::up_link_wait::HolderError;
        self.send(tag, payload).await.map_err(HolderError::Broken)?;
        let (answer, payload) = self.receive().await.map_err(HolderError::Broken)?;
        if answer == success {
            Ok(payload)
        } else if answer == REFUSED {
            Err(HolderError::Refused(
                String::from_utf8_lossy(&payload).into_owned(),
            ))
        } else {
            Err(HolderError::Broken(invalid("unexpected answer")))
        }
    }
}

impl<R, W> crate::up_link_wait::KeyHolder for PipeHolder<R, W>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    type Joined = ();

    async fn sign(
        &mut self,
        proposal: &[u8],
        pin: Pin,
        genesis: Digest,
        checkpoint: &[u8],
    ) -> Result<RawSignature, crate::up_link_wait::HolderError> {
        use crate::up_link_wait::HolderError;
        let payload = fields(&[&pin.to_bytes(), &genesis.0, checkpoint, proposal])
            .map_err(HolderError::Broken)?;
        let signature = self.ask(SIGN, &payload, SIGNED).await?;
        <[u8; SIGNATURE_BYTES]>::try_from(signature.as_slice())
            .map(|signature| RawSignature(Box::new(signature)))
            .map_err(|_| HolderError::Broken(invalid("signature")))
    }

    async fn anchor(
        &mut self,
        pin: Pin,
        genesis: Digest,
        checkpoint: &[u8],
    ) -> Result<(), crate::up_link_wait::HolderError> {
        use crate::up_link_wait::HolderError;
        let payload =
            fields(&[&pin.to_bytes(), &genesis.0, checkpoint]).map_err(HolderError::Broken)?;
        self.ask(ANCHOR, &payload, DONE).await.map(drop)
    }

    async fn accept(&mut self, change: &[u8]) -> Result<(), crate::up_link_wait::HolderError> {
        self.ask(ACCEPT, change, DONE).await.map(drop)
    }
}

/// The pending join folder held open while it is cleared, so each removal is of what was
/// checked.
#[path = "up_link_join_dir.rs"]
mod join_dir;
pub(crate) use join_dir::FileId;
/// The journal a Mac's link-mode install keeps beside the settle marker, so a crash part-way
/// through leaves a record of exactly what to remove (#876, #801 L1). Plain POSIX: its tests
/// also run on Linux.
#[cfg(any(target_os = "macos", test))]
#[path = "up_macos_journal.rs"]
pub(crate) mod mac_install;
/// What the next `up` does with a settle a crash or a failed undo left behind.
#[path = "up_link_recover.rs"]
mod recover_settle;
pub(crate) use recover_settle::MarkerProof;
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
pub(crate) use recover_settle::proven_mac_settle_marker;
#[cfg(target_os = "linux")]
pub(crate) use recover_settle::proven_settle_marker;
#[cfg(target_os = "linux")]
pub(super) use recover_settle::recover;
pub(super) use recover_settle::{InstallState, Recovered, foreign_agent_folder};
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
pub(super) use recover_settle::{check_mac_identities, recover_mac};

/// The settle, the key holder and recovery, each on a private scratch root.
#[cfg(test)]
#[path = "up_link_helper_tests.rs"]
pub(crate) mod tests;
