//! The server's part of the join link: it stores, relays and orders, and vouches for nothing
//! (contracts/join-link.md §5 and §7, D491, D498, #801).
//!
//! A host that joins by link sends its offer, its raw identity key and `tag_machine` with its
//! start request. The approver (the infraternal app, the CLI or the browser extension on one of
//! the person's devices, or, for now, the web app signing with the admin key it holds from
//! setup, D533) checks those against the secret in the link, which the server never sees, and
//! answers with a signed proposal. The host checks that answer, signs its possession proof and
//! sends it back.
//! The server's jobs here are small and none of them is trusted:
//!
//! 1. **Store** the three start fields unchanged ([`LinkFields`]) and hand them back unchanged
//!    in the approver's inspection. It parses its own copy only to refuse a request whose offer
//!    disagrees with the machine facts it keeps for its own pages ([`offer_matches`]).
//! 2. **Relay** the approver's answer to the waiting host ([`Auth::link_propose`],
//!    [`Auth::link_wait`]) and serve the checkpoint at the answer's pin
//!    ([`Auth::link_checkpoint`]).
//! 3. **Order**: attach the host's `subject_sig` to the proposal and hand the change to the
//!    keeper ([`Auth::link_subject`]), once per answer however many times the host sends its
//!    proof. The keeper orders it only on the proposal's parent, and only when it carries this
//!    request's offer exactly (the server relays what the approver chose, so it checks that much
//!    itself).
//!    When the head has moved the proposal is stale: the approver verifies the newer head itself
//!    and signs again, at most [`MAX_RESIGNS`] times per request.
//! 4. **Approve** the request row once the keeper committed the change, so the host's existing
//!    redeem collects its certificate. A passkey tap alone no longer approves a host: the legacy
//!    path is closed for hosts (§7 "Downgrade is closed").
//!
//! **The infraternal agent on your server is all or nothing (#1106, #901).** When the server
//! owner approves a host as the infraternal agent on this server (`own_device`), the host is
//! added only together with that mark. The mark's rules are checked before the keeper is asked
//! ([`Auth::server_agent_markable`]), so an approval that could not record the mark is refused
//! with nothing ordered. After the commit the approval row and the mark are written in one
//! transaction ([`Auth::link_approve`]), which rolls back as a whole if the mark can't be
//! written: the row stays unapproved, so the host never collects a certificate, and the
//! approver reads the refusal ([`SERVER_AGENT_UNMARKED`]). The one gap two stores leave: a
//! write that fails after the keeper committed (a storage error, or a host row revoked in the
//! milliseconds between the check and the write) leaves the roster's record without an
//! enrollment, the same as a refused anchor. Holding the database's write lock across the
//! keeper's disk write would close the second case but not the first, and would stall every
//! other write on the server behind one keeper write, so it was rejected.
//!
//! **No anchor-only answer is relayed in L1.** An anchor (§7 "A record only a person can recover
//! from") approves a request with no change ordered and nothing the host signs, so nothing ties
//! it to the host that owns the live record: anyone who copied that record's offer could start a
//! request, have it anchored and redeem a certificate for that host with an enrollment key of
//! their own (#801). Until the host proves possession for the anchor too, the server ends such a
//! request as refused ([`ANCHOR_REFUSED`]): nothing is approved, relayed or served, and the
//! approver's place is freed. The device joins again as a new one through `up --start-over`
//! ([`anchor_refused_text`]). The refusal is final: it is kept on the request row too
//! (`link_refused`), written under the relay lock a tap admits a new relay under, so a tap after
//! the relay is gone reads it again ([`Auth::link_bind`]). Every later step reads the row as
//! well: no answer is relayed, no wait is served and no approval is made for a refused row,
//! whatever a relay says.
//!
//! Relay state lives in memory only ([`LinkRelays`]): one entry per request a person has tapped
//! to approve, at most [`MAX_LINK_RELAYS`] of them and at most [`MAX_RELAYS_PER_APPROVER`] for
//! one person. An entry lives as long as its request, plus [`COMMITTED_GRACE`] once a change
//! committed. When the host redeems, the entry keeps only its outcome, until the approver reads
//! it or the grace ends, whichever comes first, and gives up its place to any new tap. A request
//! that is over for its approver without a redeem (a refused anchor, or a change for a host the
//! server already has a row for, which can never redeem, §9) is released: it holds no place of
//! its approver's again, and gives up its place in a full table. An entry whose proof is with
//! the keeper outlives its request by at most [`FINALIZE_GRACE`], so the outcome is recorded.
//! An answer's bytes are let go once the request is decided. A restart forgets it all; the
//! approver then sees the request as not yet approved and the person taps again. Nothing
//! here adds lasting state: the start fields go with the approval row (at most 10 minutes), and
//! the cached checkpoints are a handful of entries keyed by pin ([`CHECKPOINT_CACHE`]).
//!
//! The module exists only in the `remote` build, the one with a roster keeper. Without it no
//! host can join at all, so a host's start with a link is refused and its tap is too.

use std::{collections::HashMap, sync::Arc};

use infraternal_roster::{
    CompositeKey, InstallMode, Operation, Pin,
    codec::Reader,
    join_link::{HostOffer, Proposal},
    object::{Header, ObjectType, RawSignature},
    record::{COMPOSITE_KEY_BYTES, SIGNATURE_BYTES},
};
use infraternal_sign_in::join_link::{
    GENESIS_DIGEST_BYTES, LinkSubjectReply, LinkWait, MAX_RESIGNS, PIN_BYTES, TAG_BYTES,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row as _;

use super::{
    Auth, B64, Engine as _, Error, Result,
    device_approval::{Approved, can_approve_devices, record_approval},
    devices::{JoinMachineRequest, LinkFields, decode_sized},
    hash,
    join_keys::{LinkOrder, PinCheck},
};

/// Most checkpoints kept for hosts to fetch, keyed by pin. Joins at one time share the head, so
/// a few entries serve them all; an older pin falls out and its proposal goes stale.
pub(super) const CHECKPOINT_CACHE: usize = 4;

/// How long a committed relay stays readable after the commit, so a host whose change commits
/// right at the deadline still collects it (§7 step 6.2 keeps the host listening for 10 minutes
/// after its last signature). Only a commit sets it, and only once: a stale or refused
/// signature leaves the relay to end with its request.
const COMMITTED_GRACE: i64 = 600;

/// Most relays held at once. Each is a person's passkey tap on a live request and holds at
/// most one answer or one committed change (each up to 64 KiB), so the cap bounds the relay's
/// memory at a few MiB. A real server has a handful at a time; a tap past the cap is refused
/// as too many requests until one ends.
const MAX_LINK_RELAYS: usize = 64;

/// How long past its request's end a relay whose proof is with the keeper is kept, so the
/// keeper's outcome is still recorded (and a commit gets its grace) when the request ends
/// during ordering. One keeper write takes well under a second; past this the relay goes.
const FINALIZE_GRACE: i64 = 60;

/// The reason an approver reads for an anchor-only answer, which the server refuses in L1
/// (module docs).
const ANCHOR_REFUSED: &str = "anchor_refused";

/// The reason an approver reads when the server owner asked for the host to be the
/// infraternal agent on this server and the server could not record that mark with it, so the
/// host was not added (#1106, module docs).
const SERVER_AGENT_UNMARKED: &str = "server_agent_unmarked";

/// What the approver shows for [`ANCHOR_REFUSED`], with the server's own address in the
/// command: the way out that needs no anchor. The approver can't tell a device whose join was
/// interrupted from one that is installed and enrolled, and no one command works on both, so
/// the sentence names the one that leads to a working path on each. On an interrupted device
/// `up <address> --start-over` retires the pending join and makes a new installation ID and new
/// keys, so the device joins as a new one. On an installed device `up` refuses `--start-over`
/// and prints, with the address, its own next step: uninstall, then `up` again, which makes
/// the new ID and keys. Either way the old record, whose key is gone, is harmless (its cleanup
/// is #1008). The web page shows this exact sentence.
///
/// The address stands in a command a person pastes into a root shell, so it goes in only as
/// [`command_address`] gives it: a name bare, a bracketed IPv6 address in single quotes. Any
/// other origin gets [`ANCHOR_REFUSED_NO_ADDRESS`], which names no command at all (#801).
/// The web page follows the same rule, so the two sentences stay byte for byte the
/// same.
fn anchor_refused_text(origin: &str) -> String {
    command_address(origin).map_or_else(
        || ANCHOR_REFUSED_NO_ADDRESS.to_owned(),
        |address| {
            format!(
                "This device is already in your roster, and it can't be trusted again from here. To join it again as a new device, run sudo infraternal up {address} --start-over on it."
            )
        },
    )
}

/// [`anchor_refused_text`] for an origin [`command_address`] won't put in a command: the same
/// way out, in words, with no address to copy.
const ANCHOR_REFUSED_NO_ADDRESS: &str = "This device is already in your roster, and it can't be trusted again from here. To join it again as a new device, run infraternal up with this server's address and --start-over on it.";

/// The server address `origin` as it may stand in a command a person copies into a root shell,
/// or `None` when it may not. It must be `https://`, then a host, then an optional port of one
/// to five digits, and nothing else. The host is either DNS labels (lowercase letters, digits
/// and inner hyphens, 1 to 63 characters each, at most 253 in all) or a bracketed IPv6 literal
/// (hex digits, colons and dots). So no shell syntax can pass: no `;`, `$`, backquote, `|`,
/// `&`, `<`, `>`, quote, space or newline.
///
/// A bracketed address comes back in single quotes: shell pathname expansion reads the brackets
/// as a pattern, and the command would fail or run with another word. The check allows no quote
/// inside, so the quotes can't be broken out of. A name comes back unchanged, so the usual
/// sentence names the server's origin byte for byte. The web page's `commandAddress` is the same
/// rule; change both together.
fn command_address(origin: &str) -> Option<String> {
    let rest = origin.strip_prefix("https://")?;
    let (bracketed, port) = if let Some(inside) = rest.strip_prefix('[') {
        let (literal, port) = inside.split_once(']')?;
        let literal_ok = !literal.is_empty()
            && literal
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f' | b':' | b'.'));
        if !literal_ok {
            return None;
        }
        (true, port)
    } else {
        let end = rest.find(':').unwrap_or(rest.len());
        let (host, port) = rest.split_at(end);
        if host.is_empty() || host.len() > 253 || !host.split('.').all(dns_label) {
            return None;
        }
        (false, port)
    };
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|digits| {
            (1..=5).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
        });
    if !port_ok {
        return None;
    }
    Some(if bracketed {
        format!("'{origin}'")
    } else {
        origin.to_owned()
    })
}

/// Whether `label` is one DNS label as [`command_address`] takes it: 1 to 63 lowercase letters,
/// digits and hyphens, starting and ending with a letter or digit.
fn dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let edge = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (1..=63).contains(&bytes.len())
        && bytes.first().is_some_and(edge)
        && bytes.last().is_some_and(edge)
        && bytes.iter().all(|byte| edge(byte) || *byte == b'-')
}

/// Most relays one person holds at once, so one account tapping Approve on many requests (and
/// never answering) cannot fill [`MAX_LINK_RELAYS`] and lock everyone else out for the
/// requests' 10 minutes. Eight lets a person set up several devices together; a redeemed or
/// released relay does not count against it, since its request is over.
pub(super) const MAX_RELAYS_PER_APPROVER: usize = 8;

/// Whether `fields`' offer parses (§5) and names the same host as the machine facts the
/// server keeps: installation ID equal to the host ID, the same name, and the same mode and
/// uid. A system install's legacy uid 0 is never mapped into the offer, whose uid is absent
/// (§5). This only keeps the server's own pages honest about an honest host; the approver
/// checks the offer itself and never relies on this.
pub(super) fn offer_matches(fields: &LinkFields, request: &JoinMachineRequest) -> bool {
    let Ok((offer, _)) = HostOffer::parse(&fields.offer) else {
        return false;
    };
    let mode = match (offer.mode, offer.execution_uid) {
        (InstallMode::System, None) => ("system", Some(0)),
        (InstallMode::User, Some(uid)) => ("user", Some(uid)),
        _ => return false,
    };
    offer.installation_id.0 == *request.host_id.as_bytes()
        && offer.name == request.hostname
        && (request.mode.as_str(), request.execution_uid) == mode
}

/// The host's offer as the server stored it, with its full identity key put back, for the
/// keeper's check that a proposal carries exactly this offer. `None` when the stored key is not the one the
/// offer's hash names: no approver can open such an offer (§7 step 2.3), so it is never
/// approved.
fn stored_offer(offer: &[u8], identity_key: &[u8]) -> Option<HostOffer> {
    let (mut fields, key_hash) = HostOffer::parse(offer).ok()?;
    let key = CompositeKey(Box::new(
        <[u8; COMPOSITE_KEY_BYTES]>::try_from(identity_key).ok()?,
    ));
    if key.sha256() != key_hash {
        return None;
    }
    fields.identity_key = key;
    Some(fields)
}

/// The approver's answer for one request.
#[derive(Clone)]
enum Answer {
    /// A signed proposal for the host to check and sign (§7 step 3.4).
    Proposal {
        proposal: Vec<u8>,
        tag_approver: Vec<u8>,
        pin: Vec<u8>,
        genesis_digest: Vec<u8>,
    },
    /// The anchor alone, for a host whose record is already live (§7, recovery step 2). It is
    /// decoded only to be refused (module docs): no relay ever holds one in L1.
    Anchor {
        tag_anchor: Vec<u8>,
        pin: Vec<u8>,
        genesis_digest: Vec<u8>,
    },
}

impl Answer {
    /// The pin this answer names; the host fetches the checkpoint at it.
    fn pin(&self) -> &[u8] {
        match self {
            Self::Proposal { pin, .. } | Self::Anchor { pin, .. } => pin,
        }
    }
}

/// Where one request's relay is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Stage {
    /// The person tapped; the approver has not sent an answer yet.
    Approved,
    /// A proposal waits for the host's possession proof.
    WaitingHost,
    /// The host's proof for the answer numbered here reached the server and its change is
    /// with the keeper. Reserved before the keeper is asked, so a second proof for the same
    /// answer never orders it again: it waits for this one's outcome
    /// ([`Auth::link_subject`]). The approver reads `waiting_host` meanwhile.
    Ordering(u32),
    /// The roster moved before the keeper could order the proposal. The approver verifies the new
    /// head and signs again.
    Stale,
    /// The keeper committed the change; the host collects it.
    Committed(Vec<u8>),
    /// The host redeemed its certificate after the stage named here (`"committed"`). Only the
    /// outcome is kept, for the approver's next status read; the change itself is let go.
    Redeemed(&'static str),
    /// The request ended without a change. The code is what the approver shows.
    Ended(&'static str),
}

impl Stage {
    /// The word the approver reads.
    fn word(&self) -> &'static str {
        match *self {
            Self::Approved => "approved",
            Self::WaitingHost | Self::Ordering(_) => "waiting_host",
            Self::Stale => "stale",
            Self::Committed(_) => "committed",
            Self::Redeemed(word) => word,
            Self::Ended(_) => "ended",
        }
    }
}

/// Where a relay stands with the server agent mark: the owner's choice to record the host as
/// the infraternal agent on this server, and whether it was written (#901, #1106). One state
/// rather than two flags, so "written" can never be set without "asked".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServerAgent {
    /// The approver did not ask for the mark.
    NotAsked,
    /// The owner asked for the mark; it is not written yet. A request in this state either
    /// commits with the mark written ([`Self::Marked`]) or ends with [`SERVER_AGENT_UNMARKED`].
    Asked,
    /// The approval row and the mark were written together, in one transaction, with the commit.
    Marked,
}

impl ServerAgent {
    /// The state for a tap that asked for the mark (`asked`) or not.
    fn chosen(asked: bool) -> Self {
        if asked { Self::Asked } else { Self::NotAsked }
    }

    /// Whether the owner asked for the mark, written yet or not.
    fn asked(self) -> bool {
        self != Self::NotAsked
    }
}

/// One request's relay: who approved it, the answer the host should see, and where it stands.
pub(super) struct Relay {
    /// The approving person, bound by their passkey tap.
    approver: String,
    /// The session that tapped. Only it may send answers.
    session_hash: String,
    /// The passkey that tapped, for the audit record.
    credential: String,
    /// How the approver reached the request, for the audit record.
    via: &'static str,
    /// Whether the owner asked to record this committed host as the infraternal agent on this
    /// server, and whether that mark was written with it (#901, #1106).
    server_agent: ServerAgent,
    /// The request's poll-token hash: the host's wake key.
    poll_hash: String,
    /// The host's offer with its full identity key, as the server stored them. The keeper
    /// orders a proposal only when it carries exactly this offer.
    offer: Arc<HostOffer>,
    /// When the relay may be dropped.
    expires: i64,
    /// Answers sent so far: the first plus each re-sign.
    sent: u8,
    /// The newest answer and its number; numbers start at 1.
    answer: Option<(u32, Answer)>,
    stage: Stage,
    /// Set once the request is over for its approver without a redeem (a refused anchor, or a
    /// committed change for a host the server already has a row for), and never cleared: a later
    /// end of the same relay (its checkpoint evicted, say) must not count it against the
    /// approver's cap again (#801).
    released: bool,
    /// Set with the commit when the change was the §9 re-join: an `AddMachine` for a host the
    /// server already has a row for. The approver's page shows a device coming back only then.
    /// Kept apart from [`Self::released`], which is only about the approver's places: any
    /// commit for a host with a row frees its place, a key replacement too, but a key
    /// replacement is no re-join.
    rejoined: bool,
    /// What the keeper made of each answer, by number, once a proof for it was ordered. Every
    /// decided answer keeps its own, not only the latest, so a retried proof for any older
    /// answer still reads what became of it (`stale`), never another answer's outcome
    /// ([`reply_for`]). Each answer is ordered at most once and a request has at most
    /// [`max_answers`] of them, so this holds at most that many entries.
    outcomes: Vec<(u32, LinkSubjectReply)>,
}

impl Relay {
    /// Whether the relay is still up at `now`: until its request ends, and a relay whose proof
    /// is with the keeper ([`Stage::Ordering`]) up to [`FINALIZE_GRACE`] longer, so the keeper's
    /// outcome is recorded and the host can still read it. The table keeps ([`LinkRelays::prune`])
    /// and the host's poll token finds ([`Auth::link_request`]) exactly these relays.
    fn live(&self, now: i64) -> bool {
        self.expires > now
            || (matches!(self.stage, Stage::Ordering(_))
                && self.expires.saturating_add(FINALIZE_GRACE) > now)
    }
}

/// Every live relay, keyed by the request's code hash.
#[derive(Default)]
pub(super) struct LinkRelays(HashMap<String, Relay>);

impl LinkRelays {
    /// Drop relays whose request is over. A relay whose proof is with the keeper
    /// ([`Stage::Ordering`]) stays up to [`FINALIZE_GRACE`] longer, so the keeper's outcome is
    /// recorded: a commit gets its grace and the host collects it.
    fn prune(&mut self, now: i64) {
        self.0.retain(|_, relay| relay.live(now));
    }

    /// Hold `relay` for the request `code_hash`, unless its approver already holds
    /// [`MAX_RELAYS_PER_APPROVER`] relays or the table holds [`MAX_LINK_RELAYS`]
    /// ([`Error::Throttled`] either way). Redeemed relays only wait for their approver's read,
    /// so they are dropped first to make room and never refuse a tap. A released relay is over
    /// for its approver too, so it counts against no approver's cap, whatever it became since,
    /// and in a full table it gives up its place next, an ended one before one whose host may
    /// still collect its commit: otherwise one person's released relays could fill the table and
    /// lock everyone else out (#801). The caller prunes first, so only live relays count.
    fn admit(&mut self, code_hash: &str, relay: Relay) -> Result<()> {
        let unredeemed = |held: &Relay| !matches!(held.stage, Stage::Redeemed(_));
        let open = |held: &Relay| !held.released && unredeemed(held);
        let mine = self
            .0
            .values()
            .filter(|held| open(held) && held.approver == relay.approver)
            .count();
        if mine >= MAX_RELAYS_PER_APPROVER {
            return Err(Error::Throttled);
        }
        if self.0.len() >= MAX_LINK_RELAYS {
            self.0.retain(|_, held| unredeemed(held));
        }
        if self.0.len() >= MAX_LINK_RELAYS {
            let evicted = self
                .0
                .iter()
                .filter(|(_, held)| held.released)
                .min_by_key(|(_, held)| matches!(held.stage, Stage::Committed(_)))
                .map(|(code, _)| code.clone());
            if let Some(code) = evicted {
                self.0.remove(&code);
            }
        }
        if self.0.len() >= MAX_LINK_RELAYS {
            return Err(Error::Throttled);
        }
        self.0.insert(code_hash.to_owned(), relay);
        Ok(())
    }

    /// Mark the relay of the request whose poll token hashes to `poll_hash` redeemed: the host
    /// has its certificate, so nothing is left to relay. The relay is not dropped at once: the
    /// approver's status read may still be on its way (its long poll was woken by the commit,
    /// and a host on a fast network redeems within milliseconds), and it must read the
    /// outcome, not a refusal. So the relay keeps the outcome alone, and goes at the
    /// approver's next read ([`Self::read_status`]), at its expiry (at most
    /// [`COMMITTED_GRACE`] from now), or when a new tap needs its place ([`Self::admit`]). A
    /// relay redeemed before any outcome (the request was approved some other way) has nothing
    /// to tell and is dropped.
    ///
    /// A relay whose proof is still with the keeper ([`Stage::Ordering`]) is kept as it is: an
    /// approval with the server agent mark approves its row before the relay records the commit
    /// ([`Auth::link_order_proof`], #1106), and a host that polls in that moment redeems. The
    /// proof records its outcome next, and the approver reads it; dropping the relay here would
    /// turn that commit into a refusal.
    fn redeem(&mut self, poll_hash: &str, now: i64) {
        self.0.retain(|_, relay| {
            if relay.poll_hash != poll_hash {
                return true;
            }
            let word = match relay.stage {
                Stage::Committed(_) => "committed",
                Stage::Redeemed(word) => word,
                Stage::Ordering(_) => return true,
                _ => return false,
            };
            relay.stage = Stage::Redeemed(word);
            relay.answer = None;
            relay.expires = relay.expires.min(now + COMMITTED_GRACE);
            true
        });
    }

    /// The approver's status of the relay `code_hash`, for the person `user` in the session
    /// hashing to `session_hash` ([`Error::Denied`] for anyone else or for no relay). A
    /// redeemed relay has told its outcome once read, so it is dropped here.
    fn read_status(&mut self, code_hash: &str, user: &str, session_hash: &str) -> Result<Value> {
        let relay = self.0.get(code_hash).ok_or(Error::Denied)?;
        if relay.approver != user || relay.session_hash != session_hash {
            return Err(Error::Denied);
        }
        let value = status(relay);
        if matches!(relay.stage, Stage::Redeemed(_)) {
            self.0.remove(code_hash);
        }
        Ok(value)
    }
}

/// The approver's answer, as it sends it (§7 step 3.4, recovery step 2).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LinkPropose {
    /// The user code from the link.
    pub(super) code: String,
    /// The proposal bytes; absent for an anchor.
    #[serde(default)]
    pub(super) proposal: Option<String>,
    /// `tag_approver`, with a proposal.
    #[serde(default)]
    pub(super) tag_approver: Option<String>,
    /// `tag_anchor`, without a proposal.
    #[serde(default)]
    pub(super) tag_anchor: Option<String>,
    /// The approver's verified pin.
    pub(super) pin: String,
    /// The genesis digest the approver verified.
    pub(super) genesis_digest: String,
}

/// The wake key of the approver for one request.
fn approver_key(code_hash: &str) -> String {
    format!("join-link:{code_hash}")
}

/// `now` moved on by the whole seconds spent since `since`. A read after a long poll (up to
/// 10 seconds) must see the request as it is then: one that expired during the wait is over,
/// not live for one more poll.
fn after_wait(now: i64, since: std::time::Instant) -> i64 {
    now.saturating_add(i64::try_from(since.elapsed().as_secs()).unwrap_or(i64::MAX))
}

/// Whether the person `user`, in the session hashing to `session_hash`, may send an answer
/// into `relay` now: only the session that tapped ([`Error::Denied`] for anyone else), and only
/// while no answer is out or the last one went stale ([`Error::Invalid`] otherwise).
fn may_answer(relay: &Relay, user: &str, session_hash: &str) -> Result<()> {
    if relay.approver != user || relay.session_hash != session_hash {
        return Err(Error::Denied);
    }
    if !matches!(relay.stage, Stage::Approved | Stage::Stale) {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// How long a second proof for an answer already with the keeper waits for that outcome.
/// Ordering is one keeper write, well under a second; past this the proof is told to keep
/// waiting on `link-wait` instead.
const ORDERING_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What a host's proof reads about an answer that is not (or no longer) waiting for it: a
/// committed change says committed, a stale answer stale, and anything else refused.
fn subject_reply(stage: &Stage) -> LinkSubjectReply {
    match stage {
        Stage::Committed(_) | Stage::Redeemed("committed") => LinkSubjectReply::Committed,
        Stage::Stale => LinkSubjectReply::Stale,
        _ => LinkSubjectReply::Refused,
    }
}

/// What a host's proof for the answer numbered `seq` reads once that answer is no longer
/// waiting for it: the outcome recorded for that answer (each answer keeps its own after
/// re-signs), else, for the relay's current answer, what its stage says. Every answer that was
/// decided has its outcome recorded, by the keeper or by its checkpoint going stale. So a
/// number with none that isn't the current answer was never sent, or its outcome has gone: it
/// is refused, and never reads another answer's commit (#801). A commit is
/// only ever read from its own record: a committed relay holds no current answer.
fn reply_for(relay: &Relay, seq: u32) -> LinkSubjectReply {
    if let Some((_, reply)) = relay.outcomes.iter().find(|(ordered, _)| *ordered == seq) {
        return *reply;
    }
    if relay
        .answer
        .as_ref()
        .is_some_and(|(current, _)| *current == seq)
    {
        subject_reply(&relay.stage)
    } else {
        LinkSubjectReply::Refused
    }
}

/// Most answers one request has: the first plus [`MAX_RESIGNS`] re-signs. Bounds
/// [`Relay::outcomes`].
fn max_answers() -> usize {
    usize::from(MAX_RESIGNS) + 1
}

/// Record the keeper's `reply` for the answer numbered `seq`. One answer is ordered once, so a
/// number is never recorded twice; the oldest entry gives way past [`max_answers`], which only
/// a broken caller could reach.
fn record_outcome(relay: &mut Relay, seq: u32, reply: LinkSubjectReply) {
    if relay.outcomes.len() >= max_answers() {
        relay.outcomes.remove(0);
    }
    relay.outcomes.push((seq, reply));
}

/// Whether a relay at `stage` has had an answer taken to the keeper, so whether the host is to
/// be the infraternal agent on this server is settled for it ([`Auth::link_bind`], #1106).
/// Before that (approved, waiting for the host, or stale) a tap from the approver's session
/// may still change it, and the next answer is checked for the new choice.
fn mark_is_fixed(stage: &Stage) -> bool {
    matches!(
        stage,
        Stage::Ordering(_) | Stage::Committed(_) | Stage::Redeemed(_) | Stage::Ended(_)
    )
}

/// The status the approver reads. An approval that asked for the server agent mark reaches
/// [`Stage::Committed`] only once the mark was written with its row ([`Auth::link_order_proof`],
/// #1106), so a commit for it always carries `"server_agent_marked": true`.
fn status(relay: &Relay) -> Value {
    let committed = matches!(relay.stage, Stage::Committed(_) | Stage::Redeemed(_));
    let word = relay.stage.word();
    let mut value = json!({
        "state": word,
        "resigns_left": (1 + MAX_RESIGNS).saturating_sub(relay.sent).min(MAX_RESIGNS),
    });
    // A §9 re-join (an `AddMachine` for a host the server already has a row for) is a device
    // coming back, which the approver's page shows as such ([`Auth::link_order_proof`]). A
    // relay that ended later says `ended` and nothing more.
    if relay.rejoined && matches!(relay.stage, Stage::Committed(_)) {
        value["rejoined"] = json!(true);
    }
    if relay.server_agent == ServerAgent::Marked && committed {
        value["server_agent_marked"] = json!(true);
    }
    if let Stage::Ended(reason) = relay.stage {
        value["reason"] = json!(reason);
    }
    value
}

/// `value`, a status, with the way out for a refused anchor added as its `message`, naming the
/// server at `origin` ([`anchor_refused_text`]). Every other status is left as it is.
fn with_way_out(mut value: Value, origin: &str) -> Value {
    if value["reason"] == ANCHOR_REFUSED {
        value["message"] = json!(anchor_refused_text(origin));
    }
    value
}

/// Stop here once if a test set `slot`: say so, then wait until the test resumes. Lets a test
/// land other work at exactly this point, with no timing assumption (#801).
#[cfg(test)]
async fn test_pause(slot: &tokio::sync::Mutex<Option<Arc<super::RecoveryPause>>>) {
    let pause = slot.lock().await.take();
    if let Some(pause) = pause {
        pause.verified.notify_one();
        pause.resume.notified().await;
    }
}

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Put the answer numbered `seq` of the request `code` on [`Stage::Ordering`], as a first
    /// proof does before it asks the keeper, without asking it: a test can then send a second
    /// proof while the first is still with the keeper, for as long as it needs.
    #[cfg(test)]
    pub(super) async fn link_hold_ordering_for_test(&self, code: &str, seq: u32) {
        let mut relays = self.link_relays.lock().await;
        relays.0.get_mut(&hash(code)).unwrap().stage = Stage::Ordering(seq);
    }

    /// Order the held answer numbered `seq` of the request `code` with the host's proof
    /// `subject_sig`, as the first proof's own task does once the keeper answers, and record its
    /// outcome as of `now`, the time that proof arrived. With
    /// [`Self::link_hold_ordering_for_test`], a test decides when the keeper's answer comes.
    #[cfg(test)]
    pub(super) async fn link_finish_ordering_for_test(
        &self,
        code: &str,
        seq: u32,
        subject_sig: &str,
        now: i64,
    ) -> Result<LinkSubjectReply> {
        let code_hash = hash(code);
        let (poll_hash, proposal, offer, mark) = {
            let relays = self.link_relays.lock().await;
            let relay = relays.0.get(&code_hash).ok_or(Error::Denied)?;
            let Some((_, Answer::Proposal { proposal, .. })) = &relay.answer else {
                return Err(Error::Invalid);
            };
            let proposal = Proposal::from_bytes(proposal).map_err(|_| Error::Invalid)?;
            (
                relay.poll_hash.clone(),
                proposal,
                Arc::clone(&relay.offer),
                relay.server_agent.asked(),
            )
        };
        let signature = decode_sized(subject_sig, SIGNATURE_BYTES, SIGNATURE_BYTES)?;
        let mut boxed = Box::new([0; SIGNATURE_BYTES]);
        boxed.copy_from_slice(&signature);
        let adds = matches!(proposal.operation(), Operation::AddMachine(_));
        let order = OrderedProof {
            code_hash,
            poll_hash,
            seq,
            proposal,
            signature: RawSignature(boxed),
            offer,
            adds,
            mark,
        };
        self.link_order_proof(order, now).await
    }

    /// Bind a tapped person to a host join request instead of approving it (§7 "Downgrade is
    /// closed"). The passkey ceremony was verified for this session and this request; the
    /// person may now send answers for it. Refuses a request without join-link fields. When the
    /// tap's `own_device` is set, refuses any approver who is not the server owner (#901).
    pub(super) async fn link_bind(
        &self,
        session_token: &str,
        user: &str,
        code_hash: &str,
        tap: LinkTap<'_>,
        now: i64,
    ) -> Result<()> {
        let LinkTap {
            credential,
            via,
            own_device,
        } = tap;
        let mut tx = self.pool.begin().await?;
        super::require_live_session_tx(&mut tx, &hash(session_token), user, now).await?;
        let row = sqlx::query(
            "SELECT token_hash,request_json,expires,link_offer,link_identity_key \
             FROM approvals WHERE code_hash=? AND expires>? AND user_id IS NULL \
             AND kind='join_machine' AND inspect_attempts>0",
        )
        .bind(code_hash)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        // The tap already reads the row; the offer is kept with the relay, so checking an
        // anchor later needs no second read.
        let offer = match (
            row.get::<Option<Vec<u8>>, _>("link_offer"),
            row.get::<Option<Vec<u8>>, _>("link_identity_key"),
        ) {
            (Some(offer), Some(identity_key)) => {
                Arc::new(stored_offer(&offer, &identity_key).ok_or(Error::Invalid)?)
            }
            _ => return Err(Error::LinkRequired),
        };
        let mode = super::device_approval::join_mode(row.get::<Option<&str>, _>("request_json"));
        if !can_approve_devices(&mut *tx, user, mode.as_deref()).await?
            || !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE id=? AND user_id=?)",
            )
            .bind(credential)
            .bind(user)
            .fetch_one(&mut *tx)
            .await?
        {
            return Err(Error::Denied);
        }
        if own_device && !is_server_owner(&mut tx, user).await? {
            return Err(Error::Denied);
        }
        tx.commit().await?;
        #[cfg(test)]
        test_pause(&self.link_bind_pause).await;
        let mut relays = self.link_relays.lock().await;
        relays.prune(now);
        // Another person cannot take over a request someone is already approving. The same
        // person tapping again from another session (the first one closed before it answered)
        // moves the relay to that session while no answer is out yet, so the new one can
        // answer; once an answer is out, only the session that sent it follows it.
        if let Some(relay) = relays.0.get_mut(code_hash) {
            let session_hash = hash(session_token);
            return if relay.approver != user {
                Err(Error::Denied)
            } else if relay.stage == Stage::Approved {
                relay.session_hash = session_hash;
                credential.clone_into(&mut relay.credential);
                relay.via = via;
                relay.server_agent = ServerAgent::chosen(own_device);
                Ok(())
            } else if relay.session_hash == session_hash {
                // Once an answer is with the keeper, the mark it was checked for is the one it
                // is written with: a tap that asks otherwise then is refused, never applied to
                // a commit that was not checked for it (#1106).
                // A tap that asks the same keeps the state, so a mark already written stays.
                if relay.server_agent.asked() != own_device {
                    if mark_is_fixed(&relay.stage) {
                        return Err(Error::Denied);
                    }
                    relay.server_agent = ServerAgent::chosen(own_device);
                }
                Ok(())
            } else {
                Err(Error::Denied)
            };
        }
        // A request the server refused for good ([`Self::link_refuse`]) stays refused when its
        // relay is gone: the new relay starts ended, so the tapping person reads the same
        // refusal and nothing is relayed or served (#801). Read here, under the relay lock the
        // refusal is written under, never from the row read above: a refusal that lands
        // between that read and this lock, and whose relay a full table then evicts, would
        // otherwise be revived as an approvable relay.
        let refused = self.link_row_refused(code_hash).await?;
        relays.admit(
            code_hash,
            Relay {
                approver: user.to_owned(),
                session_hash: hash(session_token),
                credential: credential.to_owned(),
                via,
                server_agent: ServerAgent::chosen(own_device),
                poll_hash: row.get("token_hash"),
                offer,
                expires: row.get("expires"),
                sent: 0,
                answer: None,
                stage: if refused {
                    Stage::Ended(ANCHOR_REFUSED)
                } else {
                    Stage::Approved
                },
                // Over for its approver from the start, so it holds none of their places.
                released: refused,
                rejoined: false,
                outcomes: Vec::new(),
            },
        )
    }

    /// Keep the anchor refusal of the request `code_hash` on its row, so it outlasts the
    /// request's relay: the relay lives in memory, and a full table can evict it while the row
    /// is still pending ([`Self::link_bind`] reads it back). Only a pending join row is marked;
    /// the row's expiry removes the mark with it.
    ///
    /// The caller holds the relay lock: a tap admits a new relay under that lock after it
    /// reads the mark, so it sees either the refusal or the relay this refusal ends.
    async fn link_refuse(&self, code_hash: &str) -> Result<()> {
        sqlx::query(
            "UPDATE approvals SET link_refused=? WHERE code_hash=? AND user_id IS NULL \
             AND kind='join_machine'",
        )
        .bind(ANCHOR_REFUSED)
        .bind(code_hash)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Whether the row of the request `code_hash` keeps an anchor refusal
    /// ([`Self::link_refuse`]). Read under the relay lock wherever a relay is admitted.
    async fn link_row_refused(&self, code_hash: &str) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM approvals WHERE code_hash=? AND link_refused=?)",
        )
        .bind(code_hash)
        .bind(ANCHOR_REFUSED)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Put the relay of the request `code` back to [`Stage::Approved`], as a tap that missed
    /// the refusal kept on the row would have admitted it, so a test can show that every later
    /// step still reads the row's refusal.
    #[cfg(test)]
    pub(super) async fn link_revive_for_test(&self, code: &str) {
        let mut relays = self.link_relays.lock().await;
        let relay = relays.0.get_mut(&hash(code)).unwrap();
        relay.stage = Stage::Approved;
        relay.released = false;
    }

    /// Approve the request `code` as its relay's approver would once the roster committed the
    /// change ([`Self::link_approve`]), so a test can show a refused row is never approved.
    #[cfg(test)]
    pub(super) async fn link_approve_for_test(&self, code: &str, now: i64) -> Result<()> {
        let code_hash = hash(code);
        let (grant, host) = {
            let relays = self.link_relays.lock().await;
            let relay = relays.0.get(&code_hash).unwrap();
            (LinkGrant::of(relay), relay.offer.installation_id.0)
        };
        self.link_approve(&code_hash, &grant, host, true, false, now)
            .await
    }

    /// Drop the relay of the request `code`, as a full table's eviction does, so a test can
    /// show what outlasts it.
    #[cfg(test)]
    pub(super) async fn link_evict_for_test(&self, code: &str) {
        self.link_relays.lock().await.0.remove(&hash(code));
    }

    /// Mark the relay of the join request whose poll token is `token` redeemed, once its host
    /// redeemed its certificate: the request is over, so its answer or change need not stay in
    /// memory for the rest of the grace. Only the outcome stays, for the approver's next status
    /// read ([`LinkRelays::redeem`]).
    pub(crate) async fn link_forget(&self, token: &str, now: i64) {
        self.link_relays.lock().await.redeem(&hash(token), now);
    }

    /// Whether the request `code_hash` is still pending: live, not yet approved and not refused
    /// for good ([`Self::link_refuse`]). A relay can outlive its request row (the row is pruned
    /// or removed while the relay waits), and no answer is relayed for a request the host could
    /// no longer redeem, or that was refused whatever its relay says.
    async fn link_request_pending(&self, code_hash: &str, now: i64) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM approvals WHERE code_hash=? AND expires>? \
             AND user_id IS NULL AND kind='join_machine' AND link_refused IS NULL)",
        )
        .bind(code_hash)
        .bind(now)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Take the approver's proposal and pass it to the waiting host (§7 step 3.4).
    ///
    /// The server checks only what it needs to relay safely: the sizes, that a proposal
    /// carries `tag_approver` (an anchor's `tag_anchor` comes without one, never both), that the
    /// proposal's header builds on the pin, and that the pin is the keeper's head now. A pin that
    /// is not the head makes the answer stale at once, and counts towards the re-sign limit. The
    /// host checks every tag and signature itself.
    ///
    /// An anchor-only answer ends the request as refused ([`ANCHOR_REFUSED`], module docs):
    /// nothing is approved or relayed, no keeper work is done, and the approver's place is freed.
    pub(super) async fn link_propose(
        &self,
        session_token: &str,
        request: LinkPropose,
        now: i64,
    ) -> Result<Value> {
        let session = self.session(session_token, now).await?;
        let code_hash = hash(&request.code);
        let session_hash = hash(session_token);
        let answer = decode_answer(&request)?;
        let pin = Pin::from_bytes(answer.pin()).map_err(|_| Error::Invalid)?;
        if let Answer::Proposal { proposal, .. } = &answer {
            let mut reader = Reader::new(proposal);
            let header = Header::read(&mut reader).map_err(|_| Error::Invalid)?;
            if header.object_type != ObjectType::Delta
                || header.deployment != pin.deployment
                || header.parent != pin.head
                || Some(header.generation) != pin.generation.checked_add(1)
            {
                return Err(Error::Invalid);
            }
        }
        let keeper = self.join_keeper.get().ok_or(Error::RemoteUnavailable)?;
        // Who may answer, and when, is settled before any keeper work: a caller who did not
        // tap, or an answer for a request already decided, costs one map lookup, never the
        // keeper's lock or a checkpoint encoding.
        {
            let mut relays = self.link_relays.lock().await;
            relays.prune(now);
            let relay = relays.0.get_mut(&code_hash).ok_or(Error::Denied)?;
            // A refused request answers every later answer from the person who tapped with
            // the same refusal and way out, whether this relay refused it or a new tap found
            // the refusal on the row ([`Self::link_bind`]).
            if relay.stage == Stage::Ended(ANCHOR_REFUSED)
                && relay.approver == session.user_id
                && relay.session_hash == session_hash
            {
                return Ok(with_way_out(status(relay), &self.origin()));
            }
            may_answer(relay, &session.user_id, &session_hash)?;
            if matches!(answer, Answer::Anchor { .. }) {
                // Refused without possession (module docs): the request ends here, nothing is
                // relayed or served, and the approver is done with it.
                relay.answer = None;
                relay.released = true;
                relay.stage = Stage::Ended(ANCHOR_REFUSED);
                let value = with_way_out(status(relay), &self.origin());
                let poll_hash = relay.poll_hash.clone();
                // Kept on the row before the lock goes: the relay is released now, so a full
                // table may evict it as soon as the lock is free ([`Self::link_bind`]).
                let kept = self.link_refuse(&code_hash).await;
                drop(relays);
                #[cfg(test)]
                test_pause(&self.link_refuse_pause).await;
                self.join_approval_changes.publish(&poll_hash, None);
                self.join_approval_changes
                    .publish(&approver_key(&code_hash), None);
                return kept.map(|()| value);
            }
        }
        if !self.link_request_pending(&code_hash, now).await? {
            return Err(Error::Denied);
        }
        // Cache the checkpoint now, while the pin is the head, so the host can fetch it even
        // if the head moves before it asks.
        let check = keeper.checkpoint_at(&pin, None).await?;
        let mut relays = self.link_relays.lock().await;
        relays.prune(now);
        let relay = relays.0.get_mut(&code_hash).ok_or(Error::Denied)?;
        // Checked again: another answer may have moved the relay on while the keeper worked.
        may_answer(relay, &session.user_id, &session_hash)?;
        relay.sent += 1;
        if check == PinCheck::Moved {
            relay.stage = if relay.sent > MAX_RESIGNS {
                relay.answer = None;
                Stage::Ended("roster_kept_changing")
            } else {
                Stage::Stale
            };
            let value = status(relay);
            self.join_approval_changes
                .publish(&approver_key(&code_hash), None);
            return Ok(value);
        }
        let seq = relay.answer.as_ref().map_or(1, |(seq, _)| seq + 1);
        relay.answer = Some((seq, answer));
        relay.stage = Stage::WaitingHost;
        let value = status(relay);
        let poll_hash = relay.poll_hash.clone();
        drop(relays);
        self.join_approval_changes.publish(&poll_hash, None);
        self.join_approval_changes
            .publish(&approver_key(&code_hash), None);
        Ok(value)
    }

    /// Where the approver's request stands. With `wait`, answers when it changes or after at
    /// most that long. Only the person who tapped, in the same session, may read it.
    pub(super) async fn link_status(
        &self,
        session_token: &str,
        code: &str,
        now: i64,
        wait: Option<std::time::Duration>,
    ) -> Result<Value> {
        let session = self.session(session_token, now).await?;
        let code_hash = hash(code);
        let session_hash = hash(session_token);
        let mut changes = self
            .join_approval_changes
            .subscribe(&approver_key(&code_hash));
        let first = self
            .link_status_read(&code_hash, &session.user_id, &session_hash, now)
            .await?;
        let Some(wait) = wait else {
            return Ok(first);
        };
        if matches!(
            first["state"].as_str(),
            Some("committed" | "ended" | "stale")
        ) {
            return Ok(first);
        }
        let Ok(_permit) = self.join_approval_waiters.try_acquire() else {
            return Ok(first);
        };
        let since = std::time::Instant::now();
        let _ = tokio::time::timeout(wait, changes.changed()).await;
        self.link_status_read(
            &code_hash,
            &session.user_id,
            &session_hash,
            after_wait(now, since),
        )
        .await
    }

    /// One read of the approver's status, for the person and session that tapped.
    async fn link_status_read(
        &self,
        code_hash: &str,
        user: &str,
        session_hash: &str,
        now: i64,
    ) -> Result<Value> {
        let value = {
            let mut relays = self.link_relays.lock().await;
            relays.prune(now);
            relays.read_status(code_hash, user, session_hash)?
        };
        Ok(with_way_out(value, &self.origin()))
    }

    /// The host's wait for the approver's answer, and after it signed, for the committed
    /// change (§7 steps 4 and 6). `after` is the newest answer number the host has; with
    /// `wait`, a host with nothing new waits at most that long.
    pub(crate) async fn link_wait(
        &self,
        token: &str,
        after: u32,
        now: i64,
        wait: Option<std::time::Duration>,
    ) -> Result<LinkWait> {
        let poll_hash = hash(token);
        let mut changes = self.join_approval_changes.subscribe(&poll_hash);
        let first = self.link_wait_read(&poll_hash, after, now).await?;
        let Some(wait) = wait else {
            return Ok(first);
        };
        if first != LinkWait::Pending {
            return Ok(first);
        }
        let Ok(_permit) = self.join_approval_waiters.try_acquire() else {
            return Ok(first);
        };
        let since = std::time::Instant::now();
        let _ = tokio::time::timeout(wait, changes.changed()).await;
        self.link_wait_read(&poll_hash, after, after_wait(now, since))
            .await
    }

    /// One read of what a waiting host should see now.
    async fn link_wait_read(&self, poll_hash: &str, after: u32, now: i64) -> Result<LinkWait> {
        let (code_hash, refused) = self.link_request_and_refusal(poll_hash, now).await?;
        // The refusal kept on the row ends the wait whatever the relay says: the relay that
        // refused an anchor may have been evicted, and no relay that outlived it is served.
        // The host stops as soon as the refusal is recorded instead of waiting out the request.
        if refused {
            return Ok(LinkWait::Ended);
        }
        let mut relays = self.link_relays.lock().await;
        relays.prune(now);
        // No relay: nobody has tapped Approve yet.
        let Some(relay) = relays.0.get(&code_hash) else {
            return Ok(LinkWait::Pending);
        };
        Ok(match (&relay.stage, &relay.answer) {
            (Stage::Committed(change), _) => LinkWait::Committed {
                change: B64.encode(change),
            },
            // A host that redeemed has its certificate; nothing is left for it here.
            (Stage::Ended(_) | Stage::Redeemed(_), _) => LinkWait::Ended,
            (_, Some((seq, answer))) if *seq > after => match answer {
                Answer::Proposal {
                    proposal,
                    tag_approver,
                    pin,
                    genesis_digest,
                } => LinkWait::Proposal {
                    seq: *seq,
                    proposal: B64.encode(proposal),
                    tag_approver: B64.encode(tag_approver),
                    pin: B64.encode(pin),
                    genesis_digest: B64.encode(genesis_digest),
                },
                // Never held in L1 ([`Auth::link_propose`] refuses it); served as the wire says
                // should one ever be.
                Answer::Anchor {
                    tag_anchor,
                    pin,
                    genesis_digest,
                } => LinkWait::Anchor {
                    seq: *seq,
                    tag_anchor: B64.encode(tag_anchor),
                    pin: B64.encode(pin),
                    genesis_digest: B64.encode(genesis_digest),
                },
            },
            _ => LinkWait::Pending,
        })
    }

    /// The code hash of the join-link request this poll token belongs to. A request that is
    /// pending, or approved and still live, answers; an untagged or unknown one is refused.
    /// An expired request whose relay is still up answers too, its code hash from the relay: a
    /// committed one in its grace, and one whose proof is still with the keeper, up to
    /// [`FINALIZE_GRACE`] past the end ([`Relay::live`]). So a host whose request ends while the
    /// keeper orders its change keeps waiting and collects the commit, never a refusal (#801).
    async fn link_request(&self, poll_hash: &str, now: i64) -> Result<String> {
        self.link_request_and_refusal(poll_hash, now)
            .await
            .map(|(code_hash, _)| code_hash)
    }

    /// [`Self::link_request`], read in the same query with whether the request's row keeps an
    /// anchor refusal ([`Self::link_refuse`]). A request found only through its relay reads as
    /// not refused here: its relay says how it stands.
    async fn link_request_and_refusal(&self, poll_hash: &str, now: i64) -> Result<(String, bool)> {
        let row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT code_hash,link_refused FROM approvals WHERE token_hash=? AND expires>? \
             AND kind='join_machine' AND link_offer IS NOT NULL",
        )
        .bind(poll_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        if let Some((code_hash, refused)) = row {
            return Ok((code_hash, refused.as_deref() == Some(ANCHOR_REFUSED)));
        }
        let relays = self.link_relays.lock().await;
        relays
            .0
            .iter()
            .find(|(_, relay)| relay.poll_hash == poll_hash && relay.live(now))
            .map(|(code_hash, _)| (code_hash.clone(), false))
            .ok_or(Error::Denied)
    }

    /// The checkpoint at the pin of the host's current answer (§7 step 4.2). Only that pin is
    /// served, so a poll token cannot make the server encode arbitrary states.
    ///
    /// The server keeps the checkpoints of the last [`CHECKPOINT_CACHE`] heads it gave answers
    /// on. When the one asked for is gone, the roster has moved past it several times, so the
    /// answer could never be ordered: the answer goes stale (or the request ends, past the
    /// re-sign limit) and the host
    /// gets [`Error::LinkStale`], which tells it to keep waiting rather than stop.
    pub(crate) async fn link_checkpoint(
        &self,
        token: &str,
        pin: &str,
        now: i64,
    ) -> Result<Vec<u8>> {
        let pin_bytes = decode_sized(pin, PIN_BYTES, PIN_BYTES)?;
        let code_hash = self.link_request(&hash(token), now).await?;
        let is_current = |relay: &Relay| {
            relay
                .answer
                .as_ref()
                .is_some_and(|(_, answer)| answer.pin() == pin_bytes)
        };
        {
            let relays = self.link_relays.lock().await;
            let relay = relays.0.get(&code_hash).ok_or(Error::Denied)?;
            if !is_current(relay) {
                return Err(Error::Denied);
            }
        }
        let pin = Pin::from_bytes(&pin_bytes).map_err(|_| Error::Invalid)?;
        let keeper = self.join_keeper.get().ok_or(Error::RemoteUnavailable)?;
        if let Some(bytes) = keeper.cached_checkpoint(&pin) {
            return Ok(bytes.as_ref().clone());
        }
        let mut relays = self.link_relays.lock().await;
        let relay = relays.0.get_mut(&code_hash).ok_or(Error::Denied)?;
        // Only the answer that is still current goes stale; one replaced meanwhile is left as
        // it is, and the host reads the newer one from `link-wait`. The answer's outcome is
        // recorded as the keeper's would be, so a proof for it that comes after a re-sign
        // committed reads `stale`, never that commit ([`reply_for`]).
        if is_current(relay)
            && let (Stage::WaitingHost, Some((seq, _))) = (&relay.stage, &relay.answer)
        {
            let seq = *seq;
            let reply = if relay.sent <= MAX_RESIGNS {
                relay.stage = Stage::Stale;
                LinkSubjectReply::Stale
            } else {
                relay.answer = None;
                relay.stage = Stage::Ended("roster_kept_changing");
                LinkSubjectReply::Refused
            };
            record_outcome(relay, seq, reply);
        }
        let poll_hash = relay.poll_hash.clone();
        drop(relays);
        self.join_approval_changes.publish(&poll_hash, None);
        self.join_approval_changes
            .publish(&approver_key(&code_hash), None);
        Err(Error::LinkStale)
    }

    /// Attach the host's possession proof to the proposal it answers and hand the change to
    /// the keeper (§7 step 5). The keeper orders it only on the proposal's parent and only for
    /// this request's offer ([`JoinKeys::order_link_change`]); a moved head makes it stale, and
    /// the approver may sign again until the limit.
    ///
    /// One answer is ordered once. The first proof for it reserves it ([`Stage::Ordering`])
    /// before the keeper is asked; a second proof for the same answer, sent while the first is
    /// with the keeper, waits for that outcome and answers with it, so a committed change is
    /// never reported stale or refused because of a retry (#801). The keeper's outcome is kept
    /// by answer number ([`Relay::outcomes`]), so a retry that comes after the approver re-signed
    /// still reads what became of its own answer.
    ///
    /// [`JoinKeys::order_link_change`]: super::join_keys::JoinKeys::order_link_change
    pub(crate) async fn link_subject(
        &self,
        token: &str,
        seq: u32,
        subject_sig: &str,
        now: i64,
    ) -> Result<LinkSubjectReply> {
        let signature = decode_sized(subject_sig, SIGNATURE_BYTES, SIGNATURE_BYTES)?;
        let mut boxed = Box::new([0; SIGNATURE_BYTES]);
        boxed.copy_from_slice(&signature);
        let signature = RawSignature(boxed);
        let poll_hash = hash(token);
        // Subscribed before the first read, so an outcome recorded right after it still wakes
        // a proof that waits for it.
        let mut changes = self.join_approval_changes.subscribe(&poll_hash);
        let code_hash = self.link_request(&poll_hash, now).await?;
        // Without a keeper nothing can be ordered, so nothing is reserved.
        self.join_keeper.get().ok_or(Error::RemoteUnavailable)?;
        // Take the proposal out and reserve it under the lock, order it without holding the
        // lock, and record the outcome only if the relay still holds that reservation.
        let (proposal, offer, adds, mark) = {
            let mut relays = self.link_relays.lock().await;
            let relay = relays.0.get_mut(&code_hash).ok_or(Error::Denied)?;
            let to_order = match (&relay.stage, &relay.answer) {
                (Stage::WaitingHost, Some((current, Answer::Proposal { proposal, .. })))
                    if *current == seq =>
                {
                    Some(Proposal::from_bytes(proposal).map_err(|_| Error::Invalid)?)
                }
                (Stage::Ordering(current), _) if *current == seq => None,
                _ => return Ok(reply_for(relay, seq)),
            };
            let Some(proposal) = to_order else {
                drop(relays);
                // Waiting holds one of the long-poll places every other wait shares; with none
                // free the retry is told to keep waiting on `link-wait`, where the outcome comes.
                let Ok(_waiting) = self.join_approval_waiters.try_acquire() else {
                    return Ok(LinkSubjectReply::Stale);
                };
                return self
                    .link_subject_outcome(&code_hash, seq, &mut changes)
                    .await;
            };
            relay.stage = Stage::Ordering(seq);
            // Read from the proposal before the keeper takes it: whether this change adds the
            // host's record (§9 re-join when the server has its row) or replaces its key.
            let adds = matches!(proposal.operation(), Operation::AddMachine(_));
            (
                proposal,
                Arc::clone(&relay.offer),
                adds,
                relay.server_agent.asked(),
            )
        };
        // Ordered and recorded in its own task: a caller that goes away (a closed connection
        // drops this future) must never leave the answer reserved, or a change the keeper
        // committed unrecorded.
        let auth = self.clone();
        let order = OrderedProof {
            code_hash,
            poll_hash,
            seq,
            proposal,
            signature,
            offer,
            adds,
            mark,
        };
        tokio::spawn(async move { auth.link_order_proof(order, now).await })
            .await
            .unwrap_or(Err(Error::RemoteUnavailable))
    }

    /// Order the reserved answer's change with the host's proof and record the outcome in the
    /// relay, which still holds the reservation unless the request ended meanwhile.
    ///
    /// An answer the owner approved as the infraternal agent on this server (`mark`) adds the
    /// host only together with the mark (#1106, module docs): the mark's rules are checked
    /// before the keeper is asked, and after the commit the approval row and the mark are
    /// written in one transaction before anyone is shown the commit. Either refusal ends the
    /// request with [`SERVER_AGENT_UNMARKED`].
    async fn link_order_proof(&self, order: OrderedProof, now: i64) -> Result<LinkSubjectReply> {
        let OrderedProof {
            code_hash,
            poll_hash,
            seq,
            proposal,
            signature,
            offer,
            adds,
            mark,
        } = order;
        let keeper = self.join_keeper.get().ok_or(Error::RemoteUnavailable)?;
        let host = offer.installation_id.0;
        // A storage error reads as "can't be marked": the approval is refused, never let
        // through without its mark.
        if mark
            && !self
                .server_agent_markable(&code_hash, &host, adds)
                .await
                .unwrap_or(false)
        {
            return Ok(self.link_end_unmarked(&code_hash, &poll_hash, seq).await);
        }
        let outcome = keeper.order_link_change(proposal, signature, offer).await;
        // A host the server already has a row for can never redeem: the redeem issues a receipt
        // only for a row its own approval made. The roster change stands on the host's own
        // proof; the old enrollment is neither touched nor vouched for. So its request is over
        // for the approver once it commits, whatever the change. Only an `AddMachine` for it is
        // the §9 re-join (one that predates the roster, adding its record) the page shows as
        // `rejoined`; a key replacement is not. A storage error reads as no row, which only
        // keeps the approver's place until the grace and says nothing of a re-join.
        let committed = matches!(outcome, LinkOrder::Committed(_));
        let known = committed && self.host_row_exists(&host).await.unwrap_or(false);
        #[cfg(test)]
        test_pause(&self.link_approve_pause).await;
        // With the mark asked for, the commit stays unseen (the relay keeps its reservation, so
        // the host and the approver read "waiting") until the approval row and the mark are
        // written together. A write that fails rolls both back and ends the request: the row is
        // never approved, so the host never collects a certificate.
        if committed && mark {
            let grant = {
                let relays = self.link_relays.lock().await;
                let relay = relays.0.get(&code_hash).ok_or(Error::Denied)?;
                if relay.stage != Stage::Ordering(seq) {
                    return Ok(reply_for(relay, seq));
                }
                LinkGrant::of(relay)
            };
            if self
                .link_approve(&code_hash, &grant, host, adds, true, now)
                .await
                .is_err()
            {
                // The roster holds the host's record now, with no enrollment the host can
                // collect: the one gap two stores leave (module docs).
                tracing::warn!(
                    "Could not record a device as the infraternal agent on this server after the roster added it; the approval was refused"
                );
                return Ok(self.link_end_unmarked(&code_hash, &poll_hash, seq).await);
            }
        }
        #[cfg(test)]
        test_pause(&self.link_record_pause).await;
        let mut relays = self.link_relays.lock().await;
        let relay = relays.0.get_mut(&code_hash).ok_or(Error::Denied)?;
        if relay.stage != Stage::Ordering(seq) {
            return Ok(reply_for(relay, seq));
        }
        let reply = match outcome {
            LinkOrder::Committed(change) => {
                relay.stage = Stage::Committed(change);
                // The host listens for the commit for 10 minutes after it signed, even past the
                // request's lifetime (§7 step 6.2), so a committed relay answers that long from
                // now. Set once: the relay is committed only once.
                relay.expires = now + COMMITTED_GRACE;
                relay.released = known;
                relay.rejoined = known && adds;
                // Reached with the mark asked for only once it was written above.
                if mark {
                    relay.server_agent = ServerAgent::Marked;
                }
                LinkSubjectReply::Committed
            }
            LinkOrder::Stale if relay.sent <= MAX_RESIGNS => {
                relay.stage = Stage::Stale;
                LinkSubjectReply::Stale
            }
            LinkOrder::Stale => {
                relay.stage = Stage::Ended("roster_kept_changing");
                LinkSubjectReply::Refused
            }
            LinkOrder::Refused => {
                relay.stage = Stage::Ended("refused");
                LinkSubjectReply::Refused
            }
        };
        // A decided request's answer is never read again, so its bytes go now; the committed
        // change, when there is one, is all the host still needs. A stale proposal stays until
        // the approver's re-sign replaces it.
        if reply != LinkSubjectReply::Stale {
            relay.answer = None;
        }
        record_outcome(relay, seq, reply);
        // An approval with the mark was written above; any other commit approves its row now.
        let grant = (reply == LinkSubjectReply::Committed && !mark).then(|| LinkGrant::of(relay));
        drop(relays);
        // The roster took the change whatever happens to the request row, so both sides are
        // woken before an approval that failed is reported.
        let approved = match grant {
            Some(grant) => {
                self.link_approve(&code_hash, &grant, host, adds, false, now)
                    .await
            }
            None => Ok(()),
        };
        self.join_approval_changes.publish(&poll_hash, None);
        self.join_approval_changes
            .publish(&approver_key(&code_hash), None);
        approved.map(|()| reply)
    }

    /// End the request `code_hash`, whose answer numbered `seq` is reserved for ordering, because
    /// the server agent mark its owner asked for can't be recorded with it (#1106): nothing was
    /// approved, and the approver reads [`SERVER_AGENT_UNMARKED`]. A relay that no longer holds
    /// the reservation is left as it is and its own outcome answered. Both sides are woken, as
    /// for any decided answer.
    async fn link_end_unmarked(
        &self,
        code_hash: &str,
        poll_hash: &str,
        seq: u32,
    ) -> LinkSubjectReply {
        let reply = {
            let mut relays = self.link_relays.lock().await;
            let Some(relay) = relays.0.get_mut(code_hash) else {
                return LinkSubjectReply::Refused;
            };
            if relay.stage != Stage::Ordering(seq) {
                return reply_for(relay, seq);
            }
            relay.stage = Stage::Ended(SERVER_AGENT_UNMARKED);
            relay.answer = None;
            record_outcome(relay, seq, LinkSubjectReply::Refused);
            LinkSubjectReply::Refused
        };
        self.join_approval_changes.publish(poll_hash, None);
        self.join_approval_changes
            .publish(&approver_key(code_hash), None);
        reply
    }

    /// Whether the owner's approval of the host `host` for the request `code_hash` could record
    /// it as the infraternal agent on this server, read before the keeper is asked (#1106): the
    /// request row is still waiting for its approval, and the mark may go on this host
    /// ([`server_agent_mark_allowed`]) for an `AddMachine`, or already names it for a key
    /// replacement, which keeps the installation ID and so never moves the mark. The same
    /// rules are applied again in the write ([`Self::link_approve`]), which is what decides.
    ///
    /// The relay lock is let go before the database is read: a tap reads the database under
    /// that lock ([`Self::link_bind`]), so holding both the other way round could deadlock.
    async fn server_agent_markable(
        &self,
        code_hash: &str,
        host: &[u8; 16],
        adds: bool,
    ) -> Result<bool> {
        let approver = self
            .link_relays
            .lock()
            .await
            .0
            .get(code_hash)
            .map(|relay| relay.approver.clone())
            .ok_or(Error::Denied)?;
        let mut tx = self.pool.begin().await?;
        let waiting = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM approvals WHERE code_hash=? AND user_id IS NULL \
             AND kind='join_machine' AND link_refused IS NULL)",
        )
        .bind(code_hash)
        .fetch_one(&mut *tx)
        .await?;
        let markable = match (waiting, adds) {
            (false, _) => false,
            (true, true) => server_agent_mark_allowed(&mut tx, host, &approver).await?,
            (true, false) => server_agent_names(&mut tx, host).await?,
        };
        tx.rollback().await?;
        Ok(markable)
    }

    /// The outcome of the answer numbered `seq` whose change another proof already took to the
    /// keeper: read once that proof recorded it, waiting at most [`ORDERING_WAIT`]. A proof
    /// still waiting then reads [`LinkSubjectReply::Stale`], which tells the host to keep
    /// waiting on `link-wait` (where the commit arrives), never that its request is over.
    async fn link_subject_outcome(
        &self,
        code_hash: &str,
        seq: u32,
        changes: &mut super::account_events::AccountSubscription,
    ) -> Result<LinkSubjectReply> {
        let settled = tokio::time::timeout(ORDERING_WAIT, async {
            loop {
                {
                    let relays = self.link_relays.lock().await;
                    let Some(relay) = relays.0.get(code_hash) else {
                        return Err(Error::Denied);
                    };
                    if relay.stage != Stage::Ordering(seq) {
                        return Ok(reply_for(relay, seq));
                    }
                }
                if changes.changed().await.is_err() {
                    return Ok(LinkSubjectReply::Stale);
                }
            }
        })
        .await;
        settled.unwrap_or(Ok(LinkSubjectReply::Stale))
    }

    /// Whether the server holds any row for the host whose installation ID is `host`, live or
    /// revoked. Its redeem can then never succeed: `ON CONFLICT DO NOTHING` keeps the older row,
    /// and the receipt is issued only for the row this approval made. The ID is the requester's
    /// choice, so this proves nothing about who asks, and is used for nothing that would: only
    /// to stop holding the approver's place for a redeem that can't come.
    async fn host_row_exists(&self, host: &[u8; 16]) -> Result<bool> {
        Ok(
            sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM remote_hosts WHERE id=?)")
                .bind(host.as_slice())
                .fetch_one(&self.pool)
                .await?,
        )
    }

    /// Approve the request row for the person who tapped, with the audit record, once the
    /// roster admitted the host. The host's existing redeem
    /// then collects its certificate. The roster is the authority here, not the tap: the row is
    /// approved even if it expired a moment ago, so a change that committed at the deadline
    /// is not lost (the redeem still needs a live row).
    ///
    /// With `mark`, the owner asked for the host to be the infraternal agent on this server,
    /// and the row is approved only together with that mark, in this one transaction (#1106):
    /// an `AddMachine` moves the mark to the host, a key replacement needs the mark to name it
    /// already. When the mark can't be recorded the whole transaction rolls back and this
    /// answers [`Error::Denied`], so the row stays unapproved.
    ///
    /// A row that is gone (pruned, removed with its person, or already approved) or refused for
    /// good ([`Self::link_refuse`]) is an error, [`Error::Denied`]: the host can never redeem it,
    /// and the caller must not report success.
    async fn link_approve(
        &self,
        code_hash: &str,
        grant: &LinkGrant,
        host: [u8; 16],
        adds: bool,
        mark: bool,
        now: i64,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query(
            "UPDATE approvals SET user_id=?,approved_session_hash=? \
             WHERE code_hash=? AND user_id IS NULL AND kind='join_machine' \
             AND link_refused IS NULL RETURNING token_hash,device,scopes,lifetime,request_json",
        )
        .bind(&grant.approver)
        .bind(&grant.session_hash)
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Err(Error::Denied);
        };
        record_approval(
            &mut tx,
            Approved {
                user: &grant.approver,
                kind: "join_machine",
                device: row.get("device"),
                scopes: row.get("scopes"),
                lifetime: row.get("lifetime"),
                request_json: row.get::<Option<&str>, _>("request_json"),
                passkey: Some(&grant.credential),
                via: grant.via,
            },
            now,
        )
        .await?;
        if mark && adds {
            if !server_agent_mark_allowed(&mut tx, &host, &grant.approver).await? {
                return Err(Error::Denied);
            }
            let changed =
                sqlx::query("UPDATE server_settings SET server_agent_host_id=? WHERE id=1")
                    .bind(host.as_slice())
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            if changed != 1 {
                return Err(Error::Denied);
            }
        } else if mark && !server_agent_names(&mut tx, &host).await? {
            return Err(Error::Denied);
        }
        // The host is not woken here: the caller wakes it once the relay records the commit
        // ([`Self::link_order_proof`]). Woken now, a host would redeem while an approval with
        // the mark still holds its reservation, before anyone may see the commit (#1106).
        self.commit_device_inbox(tx, false, None).await?;
        // The mesh is told, though: its server node follows the mark, and the old one must give
        // up the role now, not when the new host first connects, which may be never (#1116).
        // Telling it reveals nothing to the host.
        if mark && adds {
            self.server_agent_marked();
        }
        Ok(())
    }

    /// Install the hook told after an approval moved the server agent mark (the runtime wakes
    /// the mesh, #1116). Set once; later calls are ignored.
    pub(crate) fn on_server_agent_mark(&self, observer: super::SessionObserver) {
        let _ = self.server_agent_observer.set(observer);
    }

    /// Tell the hook that the server agent mark moved.
    fn server_agent_marked(&self) {
        if let Some(observer) = self.server_agent_observer.get() {
            observer();
        }
    }
}

/// Whether the server agent mark may go on the host `host` for the owner `approver` (#901): it
/// never lands on a host row that is revoked, someone else's, or waiting for its removal
/// cleanup to be confirmed, since each would trap the mark on a host on its way out. Nor on a
/// row that is not a host at all (a phone or tablet, `mode='device'`): the mark names the
/// server's own infraternal agent, which runs only as a rootless or rootful host (#1106, #1116).
/// A host with no row yet (a new device) may take it. Read on `conn`, so a caller inside a
/// transaction reads what it is about to write against.
async fn server_agent_mark_allowed(
    conn: &mut sqlx::SqliteConnection,
    host: &[u8; 16],
    approver: &str,
) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT NOT EXISTS(SELECT 1 FROM remote_hosts WHERE id=? \
         AND (revoked_at IS NOT NULL OR owner_id!=? OR mode NOT IN ('rootless','rootful'))) \
         AND NOT EXISTS(SELECT 1 FROM remote_login_cleanup WHERE host_id=? AND confirmed=0)",
    )
    .bind(host.as_slice())
    .bind(approver)
    .bind(host.as_slice())
    .fetch_one(conn)
    .await?)
}

/// Whether the server agent mark already names the host `host`. A key replacement keeps the
/// installation ID, so it never moves the mark: an owner approval asking for the mark on one
/// passes only for the host that already carries it, as a setup retry for the server's own
/// device does (#901, #1106).
async fn server_agent_names(conn: &mut sqlx::SqliteConnection, host: &[u8; 16]) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE(server_agent_host_id=?,0) FROM server_settings WHERE id=1",
    )
    .bind(host.as_slice())
    .fetch_optional(conn)
    .await?
    .unwrap_or(false))
}

/// The verified tap that binds a person to a host join request ([`Auth::link_bind`]): the
/// passkey that tapped and how the approver reached the request, for the audit record, and
/// whether the owner asked to record the host as the infraternal agent on this server (#901).
pub(super) struct LinkTap<'a> {
    /// The passkey credential that tapped.
    pub(super) credential: &'a str,
    /// How the approver reached the request.
    pub(super) via: &'static str,
    /// Whether the owner asked for the server agent mark on commit.
    pub(super) own_device: bool,
}

/// What [`Auth::link_approve`] needs from a relay, copied out so the relay lock is not held
/// across the database write.
struct LinkGrant {
    approver: String,
    session_hash: String,
    credential: String,
    via: &'static str,
}

impl LinkGrant {
    /// Copy the approval facts out of `relay`.
    fn of(relay: &Relay) -> Self {
        Self {
            approver: relay.approver.clone(),
            session_hash: relay.session_hash.clone(),
            credential: relay.credential.clone(),
            via: relay.via,
        }
    }
}

/// Whether `user` is the live server owner (`users.owner = 1`).
async fn is_server_owner(conn: &mut sqlx::SqliteConnection, user: &str) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND owner=1 AND removed_at IS NULL)",
    )
    .bind(user)
    .fetch_one(conn)
    .await?)
}

/// A host's proof whose answer is reserved for ordering ([`Auth::link_order_proof`]).
struct OrderedProof {
    code_hash: String,
    poll_hash: String,
    seq: u32,
    proposal: Proposal,
    signature: RawSignature,
    offer: Arc<HostOffer>,
    /// Whether the proposal adds the host's record (`AddMachine`) rather than replacing its key.
    adds: bool,
    /// Whether the owner asked for the host to be the infraternal agent on this server, read
    /// when the answer was reserved. The mark is checked and written for this value, whatever
    /// a later tap asks ([`mark_is_fixed`], #1106).
    mark: bool,
}

/// Decode the approver's answer: a proposal with `tag_approver`, or `tag_anchor` alone, each
/// with a pin and a genesis digest of the contract's sizes. Any other mix is refused (§7,
/// recovery step 4).
fn decode_answer(request: &LinkPropose) -> Result<Answer> {
    let pin = decode_sized(&request.pin, PIN_BYTES, PIN_BYTES)?;
    let genesis_digest = decode_sized(
        &request.genesis_digest,
        GENESIS_DIGEST_BYTES,
        GENESIS_DIGEST_BYTES,
    )?;
    match (
        &request.proposal,
        &request.tag_approver,
        &request.tag_anchor,
    ) {
        (Some(proposal), Some(tag), None) => Ok(Answer::Proposal {
            proposal: decode_sized(proposal, 1, infraternal_roster::limits::MAX_DELTA_BYTES)?,
            tag_approver: decode_sized(tag, TAG_BYTES, TAG_BYTES)?,
            pin,
            genesis_digest,
        }),
        (None, None, Some(tag)) => Ok(Answer::Anchor {
            tag_anchor: decode_sized(tag, TAG_BYTES, TAG_BYTES)?,
            pin,
            genesis_digest,
        }),
        _ => Err(Error::Invalid),
    }
}

/// The relay table's own rules: its caps and what a redeemed request keeps.
#[cfg(test)]
#[path = "join_link_relay_tests.rs"]
mod relay_tests;
