//! The host's wait for its join answer: `contracts/join-link.md` §7 steps 4 to 6, run by `up`
//! after it showed the link (#801 L1, D498, D532).
//!
//! `up` holds the link secret `s` in a [`LinkTags`] and does the one check that needs it:
//! every answer's tag ([`LinkTags::check_tags`], step 4.1). Everything else happens in the
//! process that holds the identity key, behind a [`KeyHolder`]: the privileged helper of a
//! fresh install, or the running infraternal agent of an installed host. So `s` never reaches
//! the key holder, and the identity key never reaches `up`.
//!
//! [`wait_for_join`] asks the server for the next answer ([`LinkServer::wait`]) until the
//! request ends:
//!
//! - a proposal whose `tag_approver` checks goes to the key holder with the checkpoint at its
//!   pin; the key holder checks and signs, and `up` sends the possession proof back
//!   ([`LinkServer::subject`]);
//! - an anchor whose `tag_anchor` checks goes to the key holder, which pins at once when this
//!   host's record is live (§7 "A record only a person can recover from");
//! - a committed change goes to the key holder, which pins it when it verifies forward from a
//!   pin it signed on (step 6).
//!
//! Every refusal is shown as a plain "still waiting" note and the wait goes on (§7 step 4:
//! "ignores that proposal, and keeps waiting"). The wait ends when the server says so, or when
//! the request's lifetime is over and ten minutes have passed since the last signature (step
//! 6.2, `host_roster::link::LISTEN_AFTER_SIGNATURE`). An end after a signature is
//! [`LinkEnd::CommitUnknown`], because the keeper may have committed the change anyway; that
//! holds when the key holder breaks after a signature too.
//!
//! No note, error or log line here carries `s`, the link, a tag or a signature.

use std::time::Instant;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use infraternal_agent::host_roster::link::{Approval, LinkTags, Tagged, still_listening};
use infraternal_roster::object::RawSignature;
use infraternal_roster::{Digest, Pin};
use infraternal_sign_in::join_link::{GENESIS_DIGEST_BYTES, LinkSubjectReply, LinkWait};

/// Why one call to the server did not give an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireFailure {
    /// The server could not be reached or answered with a passing error: ask again.
    Transient,
    /// The server no longer knows the request (its poll token is refused): it is over.
    Gone,
}

/// The server's join-link routes as `up` uses them (`/auth/link-wait`, `/auth/link-checkpoint`,
/// `/auth/link-subject`), each with the start reply's poll token.
///
/// An implementation must not answer [`LinkServer::wait`] in a tight loop: when the server
/// answers at once, the next call waits out the rest of the poll interval, so a server that
/// keeps repeating one answer costs one request per interval.
pub(crate) trait LinkServer {
    /// The next answer after answer number `after`; the server holds the call open for a while
    /// when it has nothing newer.
    async fn wait(&mut self, after: u32) -> Result<LinkWait, WireFailure>;
    /// The checkpoint at `pin` (the base64url pin from the answer), decoded.
    async fn checkpoint(&mut self, pin: &str) -> Result<Vec<u8>, WireFailure>;
    /// Send the possession proof for answer `seq` and learn what the keeper did with it.
    async fn subject(
        &mut self,
        seq: u32,
        subject_sig: &str,
    ) -> Result<LinkSubjectReply, WireFailure>;
}

/// Why the key holder refused or could not act.
#[derive(Debug)]
pub(crate) enum HolderError {
    /// It refused this answer, in plain words; the wait goes on.
    Refused(String),
    /// It cannot answer any more (its process ended, its pipe or socket broke); the wait ends.
    Broken(std::io::Error),
}

/// The process that holds the identity key, as `up` reaches it. It keeps the pins it checked
/// for this request between calls, so [`KeyHolder::accept`] verifies only from those.
pub(crate) trait KeyHolder {
    /// What a finished join hands back: the accepted roster to pin, or the word that the
    /// key holder already pinned it.
    type Joined;
    /// Steps 4.2 to 4.5 for proposal bytes whose `tag_approver` `up` checked: admit the
    /// checkpoint at `pin`, check the proposal and that it carries this host's offer, and only
    /// then sign the possession proof.
    async fn sign(
        &mut self,
        proposal: &[u8],
        pin: Pin,
        genesis: Digest,
        checkpoint: &[u8],
    ) -> Result<RawSignature, HolderError>;
    /// Anchor-only recovery whose `tag_anchor` `up` checked.
    async fn anchor(
        &mut self,
        pin: Pin,
        genesis: Digest,
        checkpoint: &[u8],
    ) -> Result<Self::Joined, HolderError>;
    /// Step 6: the committed change, accepted only from a pin this key holder signed on.
    async fn accept(&mut self, change: &[u8]) -> Result<Self::Joined, HolderError>;
}

/// How the wait for a join answer ended without a join.
///
/// Once this host has sent a possession proof, [`wait_for_join`] reports every end as
/// [`LinkEnd::CommitUnknown`]: neither the listen window closing, nor the server ending the
/// request, nor the key holder breaking proves that the keeper did not commit the change
/// (Astra r6 P2-6, #901 r8).
#[derive(Debug)]
pub(crate) enum LinkEnd {
    /// The server ended the request before this host signed anything: it expired, was
    /// refused, or the roster kept changing.
    Ended,
    /// The request's lifetime is over and this host never signed.
    Expired,
    /// This host signed a possession proof, and the request ended without a commit it could
    /// verify: the server ended it, the ten minutes of listening after the last signature ran
    /// out, or the key holder broke (its error is kept for the diagnostic). The device may
    /// already be in the roster.
    CommitUnknown(Option<std::io::Error>),
    /// The key holder can no longer answer, and nothing was signed.
    Holder(std::io::Error),
}

/// One fact `up` tells the person while it waits. None carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Note {
    /// An answer was refused; the wait goes on.
    Refused(String),
    /// This host signed its possession proof and the server sent it to the keeper.
    Signed(LinkSubjectReply),
}

/// Plain words for the person at the terminal.
impl std::fmt::Display for Note {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(reason) => write!(f, "Still waiting: an answer was ignored ({reason})."),
            Self::Signed(LinkSubjectReply::Committed) => {
                f.write_str("Approved. Waiting for the roster change.")
            }
            Self::Signed(LinkSubjectReply::Stale) => {
                f.write_str("The roster moved on. Waiting for the approver to sign again.")
            }
            Self::Signed(LinkSubjectReply::Refused) => {
                f.write_str("The server did not take this approval. Still waiting.")
            }
        }
    }
}

/// Wait for the join to finish: see the module docs. `deadline` is the end of the request's
/// lifetime from the start reply; `now` reads the clock (tests move it); `note` is told every
/// refusal and every signature.
///
/// # Errors
/// [`LinkEnd`] when the request ends without a join; after a signature, every end is
/// [`LinkEnd::CommitUnknown`].
pub(crate) async fn wait_for_join<S: LinkServer, H: KeyHolder>(
    tags: &LinkTags,
    server: &mut S,
    holder: &mut H,
    deadline: Instant,
    now: impl Fn() -> Instant,
    note: impl FnMut(Note),
) -> Result<H::Joined, LinkEnd> {
    let mut last_signed: Option<Instant> = None;
    let joined = listen(tags, server, holder, deadline, now, note, &mut last_signed).await;
    joined.map_err(|end| after_signature(end, last_signed.is_some()))
}

/// `end` as the person must read it: once a possession proof went out, a server end, an
/// expiry or a broken key holder is [`LinkEnd::CommitUnknown`], keeping the holder's error.
fn after_signature(end: LinkEnd, signed: bool) -> LinkEnd {
    match end {
        LinkEnd::Ended | LinkEnd::Expired if signed => LinkEnd::CommitUnknown(None),
        LinkEnd::Holder(error) if signed => LinkEnd::CommitUnknown(Some(error)),
        end => end,
    }
}

/// The wait loop of [`wait_for_join`]. It records the time of each signature in
/// `last_signed`, which both keeps it listening (§7 step 6.2) and tells the caller that a
/// signature went out.
async fn listen<S: LinkServer, H: KeyHolder>(
    tags: &LinkTags,
    server: &mut S,
    holder: &mut H,
    deadline: Instant,
    now: impl Fn() -> Instant,
    mut note: impl FnMut(Note),
    last_signed: &mut Option<Instant>,
) -> Result<H::Joined, LinkEnd> {
    let mut after = 0;
    loop {
        let at = now();
        if !still_listening(at < deadline, *last_signed, at) {
            return Err(LinkEnd::Expired);
        }
        let answer = match server.wait(after).await {
            Ok(answer) => answer,
            Err(WireFailure::Transient) => continue,
            Err(WireFailure::Gone) => return Err(LinkEnd::Ended),
        };
        match answer {
            LinkWait::Pending => {}
            LinkWait::Ended => return Err(LinkEnd::Ended),
            LinkWait::Proposal {
                seq,
                proposal,
                tag_approver,
                pin,
                genesis_digest,
            } => {
                after = after.max(seq);
                let signed = answer_proposal(
                    tags,
                    server,
                    holder,
                    &Fields {
                        proposal: Some(&proposal),
                        tag: &tag_approver,
                        pin: &pin,
                        genesis: &genesis_digest,
                    },
                )
                .await;
                match signed {
                    Ok(signature) => {
                        *last_signed = Some(now());
                        match server.subject(seq, &B64.encode(&signature.0[..])).await {
                            Ok(reply) => note(Note::Signed(reply)),
                            Err(WireFailure::Gone) => return Err(LinkEnd::Ended),
                            // The keeper may have committed anyway: the wait shows it.
                            Err(WireFailure::Transient) => {}
                        }
                    }
                    Err(Step::Refused(reason)) => note(Note::Refused(reason)),
                    Err(Step::Broken(error)) => return Err(LinkEnd::Holder(error)),
                    Err(Step::Gone) => return Err(LinkEnd::Ended),
                }
            }
            LinkWait::Anchor {
                seq,
                tag_anchor,
                pin,
                genesis_digest,
            } => {
                after = after.max(seq);
                let fields = Fields {
                    proposal: None,
                    tag: &tag_anchor,
                    pin: &pin,
                    genesis: &genesis_digest,
                };
                match answer_anchor(tags, server, holder, &fields).await {
                    Ok(joined) => return Ok(joined),
                    Err(Step::Refused(reason)) => note(Note::Refused(reason)),
                    Err(Step::Broken(error)) => return Err(LinkEnd::Holder(error)),
                    Err(Step::Gone) => return Err(LinkEnd::Ended),
                }
            }
            LinkWait::Committed { change } => {
                let Ok(change) = B64.decode(change) else {
                    note(Note::Refused("the change does not decode".to_owned()));
                    continue;
                };
                match holder.accept(&change).await {
                    Ok(joined) => return Ok(joined),
                    Err(HolderError::Refused(reason)) => note(Note::Refused(reason)),
                    Err(HolderError::Broken(error)) => return Err(LinkEnd::Holder(error)),
                }
            }
        }
    }
}

/// One answer's fields as the server sent them, still base64url.
struct Fields<'a> {
    /// The proposal bytes, absent for an anchor-only answer.
    proposal: Option<&'a str>,
    /// `tag_approver` or `tag_anchor`.
    tag: &'a str,
    /// The approver's pin.
    pin: &'a str,
    /// The genesis digest the approver vouches for.
    genesis: &'a str,
}

/// How one answer's handling stopped short of a result.
enum Step {
    /// Refused in plain words; the wait goes on.
    Refused(String),
    /// The key holder can no longer answer.
    Broken(std::io::Error),
    /// The server no longer knows the request.
    Gone,
}

impl From<HolderError> for Step {
    fn from(error: HolderError) -> Self {
        match error {
            HolderError::Refused(reason) => Self::Refused(reason),
            HolderError::Broken(error) => Self::Broken(error),
        }
    }
}

/// An answer's fields decoded, with its tag already checked by `up`.
struct Checked {
    /// The proposal bytes, when the answer has them.
    proposal: Option<Vec<u8>>,
    /// The approver's pin.
    pin: Pin,
    /// The genesis digest the approver vouches for.
    genesis: Digest,
    /// Whether the tag that checked was `tag_approver` over a proposal.
    tagged_proposal: bool,
}

/// Decode `fields` and check their tag with `s` (step 4.1). Nothing reaches the key holder or
/// the server before this passed.
fn decode_and_check(tags: &LinkTags, fields: &Fields<'_>) -> Result<Checked, Step> {
    let refused = |reason: &str| Step::Refused(reason.to_owned());
    let pin = B64
        .decode(fields.pin)
        .ok()
        .and_then(|bytes| Pin::from_bytes(&bytes).ok())
        .ok_or_else(|| refused("the pin does not decode"))?;
    let genesis = B64
        .decode(fields.genesis)
        .ok()
        .and_then(|bytes| <[u8; GENESIS_DIGEST_BYTES]>::try_from(bytes.as_slice()).ok())
        .map(Digest)
        .ok_or_else(|| refused("the genesis digest does not decode"))?;
    let tag = B64
        .decode(fields.tag)
        .map_err(|_| refused("the tag does not decode"))?;
    let proposal = fields
        .proposal
        .map(|proposal| B64.decode(proposal))
        .transpose()
        .map_err(|_| refused("the proposal does not decode"))?;
    let tagged = tags
        .check_tags(&Approval {
            proposal: proposal.as_deref(),
            tag: &tag,
            pin,
            genesis,
        })
        .map_err(|refusal| Step::Refused(refusal.to_string()))?;
    Ok(Checked {
        tagged_proposal: matches!(tagged, Tagged::Proposal(_)),
        proposal,
        pin,
        genesis,
    })
}

/// The checkpoint at `pin` from the server, as a refusal when it has none.
async fn checkpoint<S: LinkServer>(server: &mut S, pin: &str) -> Result<Vec<u8>, Step> {
    match server.checkpoint(pin).await {
        Ok(checkpoint) => Ok(checkpoint),
        Err(WireFailure::Transient) => Err(Step::Refused(
            "the checkpoint at the pin could not be fetched".to_owned(),
        )),
        Err(WireFailure::Gone) => Err(Step::Gone),
    }
}

/// Step 4 for a proposal answer: the tag here, then the checkpoint and the key holder's checks
/// and signature.
async fn answer_proposal<S: LinkServer, H: KeyHolder>(
    tags: &LinkTags,
    server: &mut S,
    holder: &mut H,
    fields: &Fields<'_>,
) -> Result<RawSignature, Step> {
    let checked = decode_and_check(tags, fields)?;
    let Some(proposal) = checked.proposal.filter(|_| checked.tagged_proposal) else {
        return Err(Step::Refused("the approver tag does not check".to_owned()));
    };
    let checkpoint = checkpoint(server, fields.pin).await?;
    Ok(holder
        .sign(&proposal, checked.pin, checked.genesis, &checkpoint)
        .await?)
}

/// Anchor-only recovery: the tag here, then the checkpoint and the key holder's liveness check.
async fn answer_anchor<S: LinkServer, H: KeyHolder>(
    tags: &LinkTags,
    server: &mut S,
    holder: &mut H,
    fields: &Fields<'_>,
) -> Result<H::Joined, Step> {
    let checked = decode_and_check(tags, fields)?;
    if checked.tagged_proposal {
        return Err(Step::Refused("the anchor tag does not check".to_owned()));
    }
    let checkpoint = checkpoint(server, fields.pin).await?;
    Ok(holder
        .anchor(checked.pin, checked.genesis, &checkpoint)
        .await?)
}

/// The whole wait against a real roster, a fixture approver and an in-process key holder.
#[cfg(test)]
#[path = "up_link_wait_tests.rs"]
pub(crate) mod tests;
