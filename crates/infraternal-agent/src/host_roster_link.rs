//! The host's checks on an approval that came back through a join link (#801 L1, D498,
//! `contracts/join-link.md` §7 steps 4 and 6, and "A record only a person can recover from").
//!
//! The work is split between the two processes on the host, so neither secret crosses the
//! local socket:
//!
//! - `up` holds the link secret `s` in a [`LinkRequest`]. It sends the offer and
//!   `tag_machine`, and checks each answer's tag first ([`LinkRequest::check_tags`], step
//!   4.1) with the shared core's `check_answer`: with proposal bytes only `tag_approver`
//!   checks, without them only `tag_anchor`, so an answer of the wrong shape is refused there.
//! - The infraternal agent holds the identity key. On a proposal whose tag checked, it repeats
//!   everything that needs no `s` and signs only after all of it passed ([`check_and_sign`],
//!   steps 4.2 to 4.5). On an anchor-only approval it checks its own record is live
//!   ([`check_anchor_only`]).
//! - After it signed, the host accepts any keeper-signed commit that verifies forward from a
//!   pin it checked under a valid tag and leaves its record live ([`accept_commits`], step 6).
//!   It keeps listening for [`LISTEN_AFTER_SIGNATURE`] after its last signature.
//!
//! Every refusal means "ignore this message and keep waiting"; none ends the request. A
//! [`LinkRequest`] composes the whole pipeline in one process for the tests and for a host
//! whose `up` and agent share one process.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the local join calls and `up` link mode use this once the join wire is fixed \
                  (#801 L1); the tests use it now"
    )
)]

use std::time::{Duration, Instant};

use infraternal_roster::join_link::{self, HostOffer, JoinSecret, Proposal};
use infraternal_roster::object::RawSignature;
use infraternal_roster::{
    Delta, DeploymentId, Digest, GenesisPin, Offer, Operation, Pin, RosterError, Verifier,
};

/// How long the host keeps listening for its commit after its last signature, even past the
/// request's lifetime, so a commit landing at the deadline is not lost (§7 step 6.2).
pub const LISTEN_AFTER_SIGNATURE: Duration = Duration::from_mins(10);

/// How many pins one request may check under `tag_approver`: the first proposal and at most
/// three re-signs on a moved head (§7 step 5.3). Each keeps a verified roster in memory, so a
/// request never holds more than this many.
pub const MAX_TAGGED_PINS: usize = 4;

/// One approver answer as it reaches the host: what the approver sent through the server,
/// already split into fields. Whether proposal bytes are present decides which tag `tag` must
/// be; the answer does not say which kind of tag it carries.
#[derive(Debug, Clone, Copy)]
pub struct Approval<'a> {
    /// The proposal bytes (`IJP1`), present for an `AddMachine` or `ReplaceMachineKey`, absent
    /// for an anchor-only answer.
    pub proposal: Option<&'a [u8]>,
    /// The answer's tag: `tag_approver` with a proposal, `tag_anchor` without one.
    pub tag: &'a [u8],
    /// The approver's pin: the head its proposal is built on, or its current head.
    pub pin: Pin,
    /// The genesis digest the approver verified.
    pub genesis: Digest,
}

/// Which way an approval goes once its tag checked.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "one short-lived join answer keeps its proposal inline"
)]
pub enum Tagged {
    /// A proposal under a valid `tag_approver`: the agent checks it and signs.
    Proposal(Proposal),
    /// A valid `tag_anchor` with no proposal: the agent checks its record is live.
    AnchorOnly,
}

/// Why the host ignored an approval. The request goes on; the person sees "still waiting".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRefusal {
    /// The proposal bytes do not decode as a proposal.
    ProposalBytes,
    /// An answer with proposal bytes whose tag is not a valid `tag_approver` over the
    /// recomputed proposal ID (step 4.1). A `tag_anchor` sent with proposal bytes lands here
    /// (§7 recovery step 4).
    ApproverTag,
    /// An answer without proposal bytes whose tag is not a valid `tag_anchor` (recovery step
    /// 3). A `tag_approver` sent without proposal bytes lands here (recovery step 4).
    AnchorTag,
    /// More proposals than one request allows.
    TooManyProposals,
    /// No checkpoint at the pin, or one that does not verify against it (step 4.2).
    Checkpoint,
    /// The proposal breaks a roster rule at the pin: parent, generation, the approver's
    /// signature or authority (step 4.3).
    Proposal(RosterError),
    /// The operation is not this host's offer (step 4.4).
    NotThisOffer,
    /// Anchor-only: this host's record is not live and equal to its offer at the pin.
    NotLive,
    /// The identity key could not sign the possession proof.
    Signing,
}

/// The refusal in plain words, for `up` to show while it keeps waiting.
impl std::fmt::Display for ApprovalRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProposalBytes => f.write_str("the proposal does not decode"),
            Self::ApproverTag => f.write_str("the approver tag does not check"),
            Self::AnchorTag => f.write_str("the anchor tag does not check"),
            Self::TooManyProposals => f.write_str("too many proposals for one request"),
            Self::Checkpoint => f.write_str("the checkpoint at the pin does not verify"),
            Self::Proposal(inner) => write!(f, "the proposal breaks a roster rule: {inner}"),
            Self::NotThisOffer => f.write_str("the proposal does not carry this host's offer"),
            Self::NotLive => f.write_str("this host's record is not live in the approver's roster"),
            Self::Signing => f.write_str("the possession proof could not be signed"),
        }
    }
}

/// A refusal is an error, so callers can use `?` with it.
impl std::error::Error for ApprovalRefusal {}

/// A pin this host checked under a valid tag in this request, with the roster it admitted
/// from the checkpoint at that pin and the genesis digest from the same tag.
#[derive(Debug, Clone)]
pub struct CheckedPin {
    /// The roster at the pin, verified against it.
    pub roster: Verifier,
    /// The approver's pin.
    pub pin: Pin,
    /// The genesis digest from the tag that covered `pin`.
    pub genesis: Digest,
}

/// A roster the host may pin: verified forward from a checked pin, with this host's record
/// live and equal to its offer.
#[derive(Debug, Clone)]
pub struct Accepted {
    /// The verified roster at its new head, holding the accepted commits as history.
    pub roster: Verifier,
    /// The anchor to store: the pin's deployment and the genesis digest from its tag
    /// (§7 step 6.1).
    pub anchor: GenesisPin,
    /// The lowest generation the host accepts from now on: the committed head.
    pub floor: u64,
}

/// Why a commit did not let the host pin (step 6). The host keeps listening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptRefusal {
    /// The host has signed nothing in this request, so it has no pin to verify from.
    NothingSigned,
    /// No commits were offered.
    Empty,
    /// The first commit is not an `AddMachine` or `ReplaceMachineKey`.
    NotAJoin,
    /// The commits verify forward from none of the checked pins (bad keeper signature, wrong
    /// parent, another deployment, or a gap).
    DoesNotVerify,
    /// The commits verify, but this host's record is not live and equal to its offer after
    /// them.
    NotLive,
}

/// The refusal in plain words, for `up` to show while it keeps waiting.
impl std::fmt::Display for AcceptRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NothingSigned => f.write_str("no checked pin to verify from"),
            Self::Empty => f.write_str("no commit"),
            Self::NotAJoin => f.write_str("the commit is not a join operation"),
            Self::DoesNotVerify => f.write_str("the commit does not verify from a checked pin"),
            Self::NotLive => f.write_str("the commit does not leave this host's record live"),
        }
    }
}

/// A refusal is an error, so callers can use `?` with it.
impl std::error::Error for AcceptRefusal {}

/// The host's side of one join request, held by `up`: the secret, the offer and what the
/// approver's tags covered so far. Dropping it wipes `s` (§7 step 7).
pub struct LinkRequest {
    /// `s`; it never leaves this process.
    secret: JoinSecret,
    /// The offer this request carries.
    offer: HostOffer,
    /// `SHA-256` of the offer bytes, which every tag covers.
    offer_digest: [u8; 32],
    /// `origin_digest` of the canonical server origin.
    origin_digest: [u8; 32],
    /// Pins checked under a valid `tag_approver`, oldest first.
    checked: Vec<CheckedPin>,
    /// When the host last signed a possession proof.
    last_signature: Option<Instant>,
}

impl std::fmt::Debug for LinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkRequest")
            .field("offer", &self.offer)
            .field("checked", &self.checked.len())
            .finish_non_exhaustive()
    }
}

impl LinkRequest {
    /// Start a request for `offer` at the canonical server `origin` with a freshly drawn `s`.
    #[must_use]
    pub fn new(secret: JoinSecret, offer: HostOffer, origin: &str) -> Self {
        let offer_digest = offer.digest();
        Self {
            secret,
            offer,
            offer_digest,
            origin_digest: join_link::origin_digest(origin),
            checked: Vec::new(),
            last_signature: None,
        }
    }

    /// The secret, for the link text only.
    #[must_use]
    pub fn secret(&self) -> &JoinSecret {
        &self.secret
    }

    /// What the start request carries (§7 step 1.2): the raw offer bytes, the full identity key
    /// and `tag_machine` over the offer.
    #[must_use]
    pub fn start(&self) -> (Vec<u8>, &[u8], [u8; 32]) {
        (
            self.offer.to_bytes(),
            &self.offer.identity_key.0[..],
            join_link::tag_machine(&self.secret, &self.offer_digest),
        )
    }

    /// Step 4.1, the host's first check on every answer, through the shared core's
    /// `check_answer`: with proposal bytes only `tag_approver` over the proposal ID recomputed
    /// from those bytes checks (the server's word for the ID is never used); without them only
    /// `tag_anchor` checks.
    ///
    /// # Errors
    /// The [`ApprovalRefusal`] that applies; the request goes on.
    pub fn check_tags(&self, approval: &Approval<'_>) -> Result<Tagged, ApprovalRefusal> {
        let answer = join_link::check_answer(
            &self.secret,
            &self.offer_digest,
            &approval.pin,
            &approval.genesis,
            &self.origin_digest,
            approval.proposal,
            approval.tag,
        );
        match (answer, approval.proposal.is_some()) {
            (Ok(Some(proposal)), _) => Ok(Tagged::Proposal(proposal)),
            (Ok(None), _) => Ok(Tagged::AnchorOnly),
            (Err(join_link::AnswerError::Proposal(_)), _) => Err(ApprovalRefusal::ProposalBytes),
            (Err(join_link::AnswerError::Tag(_)), true) => Err(ApprovalRefusal::ApproverTag),
            (Err(join_link::AnswerError::Tag(_)), false) => Err(ApprovalRefusal::AnchorTag),
        }
    }

    /// The whole step 4 in one process: tags, then [`check_and_sign`] or
    /// [`check_anchor_only`]. `checkpoint_at` fetches the checkpoint at a pin from the server
    /// (`None` when it has none); `sign` is the identity key's possession proof. A signed
    /// proposal's pin is kept for [`LinkRequest::accept`].
    ///
    /// # Errors
    /// The first [`ApprovalRefusal`] in the contract's order; nothing is signed then.
    pub fn check_approval(
        &mut self,
        approval: &Approval<'_>,
        checkpoint_at: impl FnOnce(&Pin) -> Option<Vec<u8>>,
        sign: impl FnOnce(&DeploymentId, &Operation) -> Result<RawSignature, RosterError>,
        now: Instant,
    ) -> Result<Checked, ApprovalRefusal> {
        match self.check_tags(approval)? {
            Tagged::Proposal(proposal) => {
                if self.checked.len() >= MAX_TAGGED_PINS {
                    return Err(ApprovalRefusal::TooManyProposals);
                }
                let checkpoint = checkpoint_at(&approval.pin).ok_or(ApprovalRefusal::Checkpoint)?;
                let (signature, checked) = check_and_sign(
                    &self.offer,
                    approval.pin,
                    approval.genesis,
                    &checkpoint,
                    &proposal,
                    sign,
                )?;
                self.checked.push(checked);
                self.last_signature = Some(now);
                Ok(Checked::Signed(signature))
            }
            Tagged::AnchorOnly => {
                let checkpoint = checkpoint_at(&approval.pin).ok_or(ApprovalRefusal::Checkpoint)?;
                check_anchor_only(&self.offer, approval.pin, approval.genesis, &checkpoint)
                    .map(Checked::Anchored)
            }
        }
    }

    /// Step 6 for this request: [`accept_commits`] from every pin it signed on.
    ///
    /// # Errors
    /// The [`AcceptRefusal`]; the host keeps listening.
    pub fn accept(&self, commits: &[&[u8]]) -> Result<Accepted, AcceptRefusal> {
        accept_commits(&self.checked, &self.offer, commits)
    }

    /// Whether the host still listens for its commit: while the request lives, and for
    /// [`LISTEN_AFTER_SIGNATURE`] after its last signature (§7 step 6.2).
    #[must_use]
    pub fn listening(&self, request_alive: bool, now: Instant) -> bool {
        request_alive
            || self.last_signature.is_some_and(|signed| {
                now.saturating_duration_since(signed) < LISTEN_AFTER_SIGNATURE
            })
    }
}

/// What a checked approval gave the host.
#[derive(Debug)]
pub enum Checked {
    /// The possession proof to send back for the server to attach.
    Signed(RawSignature),
    /// An anchor-only recovery the host may pin at once.
    Anchored(Accepted),
}

/// Steps 4.2 to 4.5 for a proposal whose `tag_approver` already checked: admit the checkpoint
/// at `pin`, run the proposal rules on that state, check the operation is this host's offer,
/// and only then sign the possession proof with `sign`. Returns the proof and the checked pin
/// that step 6 verifies from.
///
/// # Errors
/// [`ApprovalRefusal::Checkpoint`], [`ApprovalRefusal::Proposal`],
/// [`ApprovalRefusal::NotThisOffer`] or [`ApprovalRefusal::Signing`], in that order; `sign` is
/// not called unless every check passed.
pub fn check_and_sign(
    offer: &HostOffer,
    pin: Pin,
    genesis: Digest,
    checkpoint: &[u8],
    proposal: &Proposal,
    sign: impl FnOnce(&DeploymentId, &Operation) -> Result<RawSignature, RosterError>,
) -> Result<(RawSignature, CheckedPin), ApprovalRefusal> {
    let roster =
        Verifier::from_checkpoint(checkpoint, &pin).map_err(|_| ApprovalRefusal::Checkpoint)?;
    let state = roster.view();
    join_link::check_proposal(&state, proposal).map_err(ApprovalRefusal::Proposal)?;
    // check_proposal_for_offer runs check_proposal again (one more signature check, well under
    // a millisecond once per proposal) before the operation check; calling it after the plain
    // check keeps the two refusals apart, so the host can say which step failed.
    join_link::check_proposal_for_offer(&state, proposal, offer)
        .map_err(|_| ApprovalRefusal::NotThisOffer)?;
    let signature =
        sign(&pin.deployment, proposal.operation()).map_err(|_| ApprovalRefusal::Signing)?;
    Ok((
        signature,
        CheckedPin {
            roster,
            pin,
            genesis,
        },
    ))
}

/// Anchor-only recovery after its `tag_anchor` checked: admit the checkpoint at `pin` and
/// require this host's record to be live in it and equal to `offer` on every offer field.
/// The result pins at `pin` itself.
///
/// # Errors
/// [`ApprovalRefusal::Checkpoint`] or [`ApprovalRefusal::NotLive`].
pub fn check_anchor_only(
    offer: &HostOffer,
    pin: Pin,
    genesis: Digest,
    checkpoint: &[u8],
) -> Result<Accepted, ApprovalRefusal> {
    let roster =
        Verifier::from_checkpoint(checkpoint, &pin).map_err(|_| ApprovalRefusal::Checkpoint)?;
    if !offer.is_live_in(&roster.view()) {
        return Err(ApprovalRefusal::NotLive);
    }
    Ok(Accepted {
        roster,
        anchor: GenesisPin {
            deployment: pin.deployment,
            digest: genesis,
        },
        floor: pin.generation,
    })
}

/// Step 6: accept `commits` when they verify forward, keeper-signed, from one of `checked`
/// (newest first), the first is an `AddMachine` or `ReplaceMachineKey`, and this host's record
/// is live and equal to `offer` after them. The generation ID need not be one the host saw:
/// its proof covers the record, not one proposal. Later commits in the list are verified too;
/// a gap ends the list.
///
/// # Errors
/// The [`AcceptRefusal`]; nothing is stored.
pub fn accept_commits(
    checked: &[CheckedPin],
    offer: &HostOffer,
    commits: &[&[u8]],
) -> Result<Accepted, AcceptRefusal> {
    let Some(first) = commits.first() else {
        return Err(AcceptRefusal::Empty);
    };
    if checked.is_empty() {
        return Err(AcceptRefusal::NothingSigned);
    }
    let joins = Delta::from_bytes(first).is_ok_and(|delta| {
        matches!(
            delta.op,
            Operation::AddMachine(_) | Operation::ReplaceMachineKey(_)
        )
    });
    if !joins {
        return Err(AcceptRefusal::NotAJoin);
    }
    let mut verified_but_not_live = false;
    for start in checked.iter().rev() {
        let Some(roster) = forward(&start.roster, commits) else {
            continue;
        };
        if offer.is_live_in(&roster.view()) {
            return Ok(Accepted {
                floor: roster.head().generation,
                roster,
                anchor: GenesisPin {
                    deployment: start.pin.deployment,
                    digest: start.genesis,
                },
            });
        }
        verified_but_not_live = true;
    }
    Err(if verified_but_not_live {
        AcceptRefusal::NotLive
    } else {
        AcceptRefusal::DoesNotVerify
    })
}

/// `roster` moved forward by `commits`, or `None` when the first does not apply right after
/// the pin or any later one is refused. A gap ends the list early.
fn forward(roster: &Verifier, commits: &[&[u8]]) -> Option<Verifier> {
    let mut roster = roster.clone();
    let mut commits = commits.iter();
    // The first commit must be the change right after the pin, not one already in it.
    if roster.offer(commits.next()?).ok()? != Offer::Applied {
        return None;
    }
    for commit in commits {
        match roster.offer(commit).ok()? {
            Offer::Applied | Offer::Known | Offer::Stale => {}
            Offer::Gap { .. } => break,
        }
    }
    Some(roster)
}

/// The step-4 checks, step 6 and anchor-only recovery against a real roster.
#[cfg(test)]
#[path = "host_roster_link_tests.rs"]
mod tests;
