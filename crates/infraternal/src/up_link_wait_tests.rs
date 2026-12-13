//! `up`'s wait for a join answer against a real roster: a fixture approver signs `AddMachine`
//! proposals with a throwaway admin key, a fixture server relays them and countersigns as the
//! keeper, and an in-process key holder stands in for the helper or the agent (#801 L1). The
//! real approver is slice b; these fixtures use only the roster crate's public builders.
//!
//! The helper pipe's tests (`up_link_helper`) reuse the same fixtures.
//!
//! Each test breaks one step of the wait and checks the join does not happen, or happens only
//! through the step that is left; see the mutant rows in the #801 finish comment.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::*;
use infraternal_agent::host_roster::link::{Accepted, LinkHost};
use infraternal_roster::join_link::{self, HostOffer, JoinSecret, Proposal};
use infraternal_roster::object::contexts;
use infraternal_roster::{
    AccountId, CompositeKey, Delta, DeploymentId, GenesisBuilder, GenesisPin, InstallMode,
    InstallationId, LocalAdminKey, Offer, Operation, RoleKey, Verifier, prove_possession,
};

/// The origin the fixture server serves; `up` and the approver both use it.
pub(crate) const ORIGIN: &str = "https://mesh.example.org:8443";

/// Most `wait` calls one test allows, so a broken loop fails instead of spinning.
const WAIT_BUDGET: u32 = 40;

/// The approver's deployment: one admin, a keeper delegation and the verified roster.
pub(crate) struct Deployment {
    pub(crate) admin: LocalAdminKey,
    pub(crate) keeper: RoleKey,
    pub(crate) genesis: GenesisPin,
    pub(crate) verifier: Verifier,
}

impl Deployment {
    /// A fresh one-admin deployment.
    pub(crate) fn new() -> Self {
        let admin = LocalAdminKey::generate(AccountId([7; 16])).unwrap();
        let keeper = RoleKey::generate().unwrap();
        let builder = GenesisBuilder::new(DeploymentId::random().unwrap())
            .admin(admin.record())
            .delegation(keeper.delegation(infraternal_roster::Role::Keeper, 1));
        let genesis = builder.pin().unwrap();
        let bytes = builder.sign(&[&admin], &keeper).unwrap().to_bytes();
        let verifier = Verifier::from_genesis(&bytes, &genesis).unwrap();
        Self {
            admin,
            keeper,
            genesis,
            verifier,
        }
    }

    /// Countersign `delta` as the keeper and apply it; the committed bytes, or `None` when the
    /// keeper's head is no longer the change's parent.
    ///
    /// The change is tried on a clone first. A keeper-ordered change whose parent is no longer
    /// the head is a second child of that parent: the verifier keeps it as fork evidence and
    /// refuses every later change, so the honest change after a stale one could never commit.
    /// A real keeper never orders a stale change; it only refuses it, which is what keeping
    /// the clone only on success models. Cloning is cheap, since the state is shared.
    fn commit(&mut self, mut delta: Delta) -> Option<Vec<u8>> {
        let digest = delta.digest();
        delta.keeper_sig = Some(self.keeper.sign(contexts::ORDER, &digest.0).unwrap());
        let bytes = delta.to_bytes();
        let mut next = self.verifier.clone();
        if next.offer(&bytes).ok()? != Offer::Applied {
            return None;
        }
        self.verifier = next;
        Some(bytes)
    }

    /// Add another host the normal way, moving the head by one.
    fn add_other_host(&mut self) {
        let other = Joiner::new();
        let op = Operation::AddMachine(other.offer.record(
            self.admin.record().account_id,
            Some([100, 80, 0, 9]),
            None,
            vec![],
        ));
        let proof =
            prove_possession(&self.verifier.view().deployment(), &op, &other.secret).unwrap();
        let delta =
            infraternal_roster::propose(&self.verifier.view(), op, &self.admin, Some(proof))
                .unwrap();
        self.commit(delta).unwrap();
    }
}

/// A host about to join: its identity secret and its offer.
pub(crate) struct Joiner {
    pub(crate) secret: infraternal_sig::SecretKey,
    pub(crate) offer: HostOffer,
}

impl Joiner {
    /// A system-install host with fresh keys.
    pub(crate) fn new() -> Self {
        let secret = infraternal_sig::SecretKey::generate().unwrap();
        let mut wireguard = [0; 32];
        wireguard[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        wireguard[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let offer = HostOffer::new(
            InstallationId::random().unwrap(),
            CompositeKey::from_public(secret.public_key()),
            Some(wireguard),
            InstallMode::System,
            None,
            "build-01".to_owned(),
        )
        .unwrap();
        Self { secret, offer }
    }
}

/// What the fixture approver sends: tagged with the secret it read from the link.
pub(crate) enum Answer {
    /// An `AddMachine` proposal on the head the approver holds now.
    Propose,
    /// A proposal tagged under another request's secret (a forged answer).
    ProposeWrongSecret,
    /// A proposal with a `tag_anchor` (the wrong tag kind).
    ProposeWithAnchorTag,
    /// The anchor alone, for a record that is already live.
    Anchor,
    /// The anchor alone, tagged under another request's secret (a forged anchor).
    AnchorWrongSecret,
    /// A correctly tagged proposal whose record is some other host's offer: only the key
    /// holder's own offer check catches it.
    ProposeOtherHost,
}

/// The server and the approver in one fixture. It holds at most one answer, numbered as the
/// real relay numbers them, and the committed change once the keeper took it.
pub(crate) struct Fixture {
    deployment: Deployment,
    /// The approver's copy of `s`, read from the link.
    secret: JoinSecret,
    /// The offer the host started with.
    offer: HostOffer,
    /// Answers the approver sends, oldest first; one is sent each time the host has seen the
    /// last.
    pub(crate) script: Vec<Answer>,
    /// The current answer, by number.
    current: Option<(u32, LinkWait)>,
    /// The proposal bytes of the current answer, for the subject step.
    proposal: Option<Vec<u8>>,
    /// The committed change, once there is one.
    committed: Option<Vec<u8>>,
    /// Move the keeper's head by one just before the next subject step.
    move_head_once: bool,
    /// End the request after the approver's answers run out.
    end_when_done: bool,
    /// How many more `wait` calls see `pending` instead of the committed change.
    commit_delay: u32,
    /// Calls to `wait`, bounded by [`WAIT_BUDGET`].
    waits: u32,
    /// Calls to `subject`.
    pub(crate) subjects: u32,
}

impl Fixture {
    /// A fixture for `offer` and the link secret `secret`.
    pub(crate) fn new(deployment: Deployment, secret: &JoinSecret, offer: &HostOffer) -> Self {
        Self {
            deployment,
            secret: JoinSecret::from_bytes(secret.expose()).unwrap(),
            offer: offer.clone(),
            script: Vec::new(),
            current: None,
            proposal: None,
            committed: None,
            move_head_once: false,
            end_when_done: true,
            commit_delay: 0,
            waits: 0,
            subjects: 0,
        }
    }

    /// The next answer from the script, numbered after `seq`.
    fn next_answer(&mut self, seq: u32) -> Option<LinkWait> {
        if self.script.is_empty() {
            return None;
        }
        let answer = self.script.remove(0);
        let state = self.deployment.verifier.view();
        let pin = self.deployment.verifier.checkpoint().1;
        let genesis = self.deployment.genesis.digest;
        let origin = join_link::origin_digest(ORIGIN);
        let shown = if matches!(answer, Answer::ProposeOtherHost) {
            Joiner::new().offer
        } else {
            self.offer.clone()
        };
        let record = shown.record(
            self.deployment.admin.record().account_id,
            Some([100, 80, 0, 7]),
            None,
            vec![],
        );
        let proposal = || {
            join_link::propose_join(
                &state,
                Operation::AddMachine(record.clone()),
                &self.deployment.admin,
            )
            .unwrap()
        };
        let wait = match answer {
            Answer::Propose
            | Answer::ProposeWrongSecret
            | Answer::ProposeWithAnchorTag
            | Answer::ProposeOtherHost => {
                let proposal = proposal();
                let other = JoinSecret::random().unwrap();
                let tag = match answer {
                    Answer::ProposeWithAnchorTag => join_link::tag_anchor(
                        &self.secret,
                        &self.offer.digest(),
                        &pin,
                        &genesis,
                        &origin,
                    ),
                    _ => join_link::tag_approver(
                        if matches!(answer, Answer::ProposeWrongSecret) {
                            &other
                        } else {
                            &self.secret
                        },
                        &self.offer.digest(),
                        &pin,
                        &genesis,
                        &proposal.id(),
                        &origin,
                    ),
                };
                self.proposal = Some(proposal.to_bytes());
                LinkWait::Proposal {
                    seq,
                    proposal: B64.encode(proposal.to_bytes()),
                    tag_approver: B64.encode(tag),
                    pin: B64.encode(pin.to_bytes()),
                    genesis_digest: B64.encode(genesis.0),
                }
            }
            Answer::Anchor | Answer::AnchorWrongSecret => {
                self.proposal = None;
                let other = JoinSecret::random().unwrap();
                LinkWait::Anchor {
                    seq,
                    tag_anchor: B64.encode(join_link::tag_anchor(
                        if matches!(answer, Answer::AnchorWrongSecret) {
                            &other
                        } else {
                            &self.secret
                        },
                        &self.offer.digest(),
                        &pin,
                        &genesis,
                        &origin,
                    )),
                    pin: B64.encode(pin.to_bytes()),
                    genesis_digest: B64.encode(genesis.0),
                }
            }
        };
        Some(wait)
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "the fixture answers at once; the trait is async for the real server"
)]
impl LinkServer for Fixture {
    async fn wait(&mut self, after: u32) -> Result<LinkWait, WireFailure> {
        self.waits += 1;
        assert!(self.waits <= WAIT_BUDGET, "the wait never ended");
        if let Some(change) = &self.committed {
            if self.commit_delay > 0 {
                self.commit_delay -= 1;
                return Ok(LinkWait::Pending);
            }
            return Ok(LinkWait::Committed {
                change: B64.encode(change),
            });
        }
        let seq = self.current.as_ref().map_or(0, |(seq, _)| *seq);
        if seq > after {
            return Ok(self.current.as_ref().map(|(_, wait)| wait.clone()).unwrap());
        }
        if let Some(wait) = self.next_answer(seq + 1) {
            self.current = Some((seq + 1, wait.clone()));
            return Ok(wait);
        }
        Ok(if self.end_when_done {
            LinkWait::Ended
        } else {
            LinkWait::Pending
        })
    }

    async fn checkpoint(&mut self, pin: &str) -> Result<Vec<u8>, WireFailure> {
        let (checkpoint, at) = self.deployment.verifier.checkpoint();
        if B64.encode(at.to_bytes()) == pin {
            Ok(checkpoint)
        } else {
            Err(WireFailure::Transient)
        }
    }

    async fn subject(
        &mut self,
        seq: u32,
        subject_sig: &str,
    ) -> Result<LinkSubjectReply, WireFailure> {
        self.subjects += 1;
        if self.current.as_ref().map(|(current, _)| *current) != Some(seq) {
            return Ok(LinkSubjectReply::Refused);
        }
        let Some(proposal) = self.proposal.clone() else {
            return Ok(LinkSubjectReply::Refused);
        };
        if std::mem::take(&mut self.move_head_once) {
            self.deployment.add_other_host();
        }
        let signature = B64.decode(subject_sig).unwrap();
        let signature = RawSignature(Box::new(signature.try_into().unwrap()));
        let change = Proposal::from_bytes(&proposal)
            .unwrap()
            .attach_possession(signature);
        Ok(match self.deployment.commit(change) {
            Some(bytes) => {
                self.committed = Some(bytes);
                LinkSubjectReply::Committed
            }
            None => LinkSubjectReply::Stale,
        })
    }
}

/// The key holder in this process: a [`LinkHost`] and the joiner's identity key, counting the
/// signatures it makes.
struct InProcess {
    host: LinkHost,
    secret: infraternal_sig::SecretKey,
    signatures: Rc<Cell<u32>>,
    /// Break, as a dying helper's pipe does, when asked to accept a committed change.
    break_on_accept: bool,
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "the in-process holder answers at once; the trait is async for the helper pipe"
)]
impl KeyHolder for InProcess {
    type Joined = Accepted;

    async fn sign(
        &mut self,
        proposal: &[u8],
        pin: Pin,
        genesis: Digest,
        checkpoint: &[u8],
    ) -> Result<RawSignature, HolderError> {
        let proposal = Proposal::from_bytes(proposal)
            .map_err(|_| HolderError::Refused("the proposal does not decode".to_owned()))?;
        let signatures = Rc::clone(&self.signatures);
        let secret = &self.secret;
        self.host
            .sign(
                &proposal,
                pin,
                genesis,
                checkpoint,
                |deployment, op| {
                    signatures.set(signatures.get() + 1);
                    prove_possession(deployment, op, secret)
                },
                Instant::now(),
            )
            .map_err(|refusal| HolderError::Refused(refusal.to_string()))
    }

    async fn anchor(
        &mut self,
        pin: Pin,
        genesis: Digest,
        checkpoint: &[u8],
    ) -> Result<Accepted, HolderError> {
        self.host
            .anchor(pin, genesis, checkpoint)
            .map_err(|refusal| HolderError::Refused(refusal.to_string()))
    }

    async fn accept(&mut self, change: &[u8]) -> Result<Accepted, HolderError> {
        if self.break_on_accept {
            return Err(HolderError::Broken(std::io::Error::from(
                std::io::ErrorKind::BrokenPipe,
            )));
        }
        self.host
            .accept(&[change])
            .map_err(|refusal| HolderError::Refused(refusal.to_string()))
    }
}

/// One join attempt: `up`'s tags, the fixture and the in-process key holder.
struct Run {
    tags: LinkTags,
    fixture: Fixture,
    holder: InProcess,
    signatures: Rc<Cell<u32>>,
    offer: HostOffer,
}

impl Run {
    /// A fresh joiner against `deployment`, whose approver will send `script`.
    fn new(deployment: Deployment, script: Vec<Answer>) -> Self {
        let joiner = Joiner::new();
        Self::for_joiner(deployment, joiner, script)
    }

    /// `joiner` against `deployment`.
    fn for_joiner(deployment: Deployment, joiner: Joiner, script: Vec<Answer>) -> Self {
        let tags = LinkTags::new(JoinSecret::random().unwrap(), &joiner.offer, ORIGIN);
        let mut fixture = Fixture::new(deployment, tags.secret(), &joiner.offer);
        fixture.script = script;
        let signatures = Rc::new(Cell::new(0));
        Self {
            tags,
            fixture,
            holder: InProcess {
                host: LinkHost::new(joiner.offer.clone()),
                secret: joiner.secret,
                signatures: Rc::clone(&signatures),
                break_on_accept: false,
            },
            signatures,
            offer: joiner.offer,
        }
    }

    /// Run the wait with a ten-minute lifetime on a clock that stands still.
    async fn wait(&mut self) -> (Result<Accepted, LinkEnd>, Vec<Note>) {
        self.wait_until(Duration::from_secs(600), Duration::ZERO)
            .await
    }

    /// Run the wait with a lifetime of `lifetime` on a fake clock that moves `step` forward
    /// each time the wait reads it; the outcome and every note.
    async fn wait_until(
        &mut self,
        lifetime: Duration,
        step: Duration,
    ) -> (Result<Accepted, LinkEnd>, Vec<Note>) {
        let start = Instant::now();
        let clock = Cell::new(start);
        let mut notes = Vec::new();
        let outcome = wait_for_join(
            &self.tags,
            &mut self.fixture,
            &mut self.holder,
            start + lifetime,
            || {
                let at = clock.get();
                clock.set(at + step);
                at
            },
            |note| notes.push(note),
        )
        .await;
        (outcome, notes)
    }
}

/// The happy path: one proposal, one signature, the keeper's commit pinned with the
/// approver's genesis as the anchor and the committed generation as the floor.
#[tokio::test]
async fn a_tagged_proposal_is_signed_and_its_commit_accepted() {
    let mut run = Run::new(Deployment::new(), vec![Answer::Propose]);
    let parent = run.fixture.deployment.verifier.head().generation;
    let (outcome, notes) = run.wait().await;
    let accepted = outcome.unwrap();
    assert_eq!(accepted.anchor, run.fixture.deployment.genesis);
    assert_eq!(accepted.floor, parent + 1);
    assert_eq!(
        accepted.roster.head(),
        run.fixture.deployment.verifier.head()
    );
    assert!(run.offer.is_live_in(&accepted.roster.view()));
    assert_eq!(run.signatures.get(), 1);
    assert_eq!(notes, vec![Note::Signed(LinkSubjectReply::Committed)]);
}

/// A forged answer (another request's `s`) and an answer with the wrong tag kind are ignored
/// before the key holder or the server sees them; the honest answer after them still joins.
#[tokio::test]
async fn answers_whose_tag_fails_are_ignored_before_signing() {
    let mut run = Run::new(
        Deployment::new(),
        vec![
            Answer::ProposeWrongSecret,
            Answer::ProposeWithAnchorTag,
            Answer::Propose,
        ],
    );
    let (outcome, notes) = run.wait().await;
    outcome.unwrap();
    assert_eq!(run.signatures.get(), 1, "a refused answer was signed");
    assert_eq!(
        run.fixture.subjects, 1,
        "a refused answer reached the server"
    );
    assert_eq!(
        notes,
        vec![
            Note::Refused("the approver tag does not check".to_owned()),
            Note::Refused("the approver tag does not check".to_owned()),
            Note::Signed(LinkSubjectReply::Committed),
        ]
    );
}

/// With only forged answers the host signs nothing and the wait ends with the request.
#[tokio::test]
async fn only_forged_answers_never_join() {
    let mut run = Run::new(Deployment::new(), vec![Answer::ProposeWrongSecret]);
    let (outcome, _) = run.wait().await;
    assert!(matches!(outcome, Err(LinkEnd::Ended)));
    assert_eq!(run.signatures.get(), 0);
    assert_eq!(run.fixture.subjects, 0);
}

/// The roster moves between the proposal and the keeper: the keeper refuses the stale change,
/// the approver signs again on the new head, the host checks and signs that too, and its
/// commit is accepted.
#[tokio::test]
async fn a_stale_proposal_is_signed_again_on_the_new_head() {
    let mut run = Run::new(Deployment::new(), vec![Answer::Propose, Answer::Propose]);
    run.fixture.move_head_once = true;
    let (outcome, notes) = run.wait().await;
    let accepted = outcome.unwrap_or_else(|end| panic!("{end:?}, notes {notes:?}"));
    assert!(
        run.fixture.deployment.verifier.halted().is_none(),
        "the stale change forked the fixture roster"
    );
    assert_eq!(run.signatures.get(), 2);
    assert_eq!(
        accepted.roster.head(),
        run.fixture.deployment.verifier.head()
    );
    assert_eq!(
        notes,
        vec![
            Note::Signed(LinkSubjectReply::Stale),
            Note::Signed(LinkSubjectReply::Committed),
        ]
    );
}

/// Anchor-only recovery: a host whose record is already live takes the approver's anchor and
/// signs nothing; a host whose record is not live ignores the same kind of answer.
#[tokio::test]
async fn an_anchor_answer_pins_only_a_live_record() {
    // First join the host for real, then run a second request with the same offer.
    let mut first = Run::new(Deployment::new(), vec![Answer::Propose]);
    first.wait().await.0.unwrap();
    let joiner = Joiner {
        secret: first.holder.secret,
        offer: first.offer,
    };
    let mut again = Run::for_joiner(first.fixture.deployment, joiner, vec![Answer::Anchor]);
    let (outcome, notes) = again.wait().await;
    let accepted = outcome.unwrap();
    assert_eq!(accepted.anchor, again.fixture.deployment.genesis);
    assert_eq!(again.signatures.get(), 0);
    assert_eq!(notes, Vec::<Note>::new());

    let mut stranger = Run::new(Deployment::new(), vec![Answer::Anchor]);
    let (outcome, notes) = stranger.wait().await;
    assert!(matches!(outcome, Err(LinkEnd::Ended)));
    assert_eq!(
        notes,
        vec![Note::Refused(
            "this device is no longer in the approver's device list".to_owned()
        )]
    );
}

/// An anchor answer tagged under another request's secret is ignored before the key holder
/// sees it, even for a host whose record is live: a forged anchor never pins. (A failed
/// proposal tag is caught twice, by the tag and by the answer's kind; an anchor has only its
/// tag.)
#[tokio::test]
async fn an_anchor_answer_whose_tag_fails_never_pins() {
    let mut first = Run::new(Deployment::new(), vec![Answer::Propose]);
    first.wait().await.0.unwrap();
    let joiner = Joiner {
        secret: first.holder.secret,
        offer: first.offer,
    };
    let mut again = Run::for_joiner(
        first.fixture.deployment,
        joiner,
        vec![Answer::AnchorWrongSecret],
    );
    let (outcome, notes) = again.wait().await;
    assert!(matches!(outcome, Err(LinkEnd::Ended)), "{outcome:?}");
    assert_eq!(
        notes,
        vec![Note::Refused("the anchor tag does not check".to_owned())]
    );
}

/// A committed change the host never signed for is refused: nothing pins.
#[tokio::test]
async fn a_commit_without_a_signature_here_is_refused() {
    let mut run = Run::new(Deployment::new(), vec![]);
    // Someone else's change, committed by the keeper, offered to this host.
    let before = run.fixture.deployment.verifier.head().generation;
    run.fixture.deployment.add_other_host();
    let change = run
        .fixture
        .deployment
        .verifier
        .suffix_after(before)
        .unwrap()
        .first()
        .unwrap()
        .to_vec();
    run.fixture.committed = Some(change);
    run.fixture.end_when_done = false;
    // Each pass reads the clock once and the server answers at once, so a 30-second step
    // ends the ten-minute lifetime in 20 passes, within the wait budget.
    let (outcome, notes) = run
        .wait_until(Duration::from_secs(600), Duration::from_secs(30))
        .await;
    assert!(matches!(outcome, Err(LinkEnd::Expired)), "{outcome:?}");
    assert!(
        notes
            .iter()
            .all(|note| *note == Note::Refused("no checked pin to verify from".to_owned()))
    );
}

/// A request whose lifetime is over, with no signature, ends before asking the server.
#[tokio::test]
async fn an_expired_request_ends_without_asking() {
    let mut run = Run::new(Deployment::new(), vec![Answer::Propose]);
    let (outcome, _) = run.wait_until(Duration::ZERO, Duration::ZERO).await;
    assert!(matches!(outcome, Err(LinkEnd::Expired)));
    assert_eq!(run.fixture.waits, 0);
}

/// After it signed, the host keeps listening past the request's lifetime for ten minutes, so
/// a commit that shows up late still pins; one that shows up later than that does not, and
/// the end says the commit is unknown, never that the link merely expired.
#[tokio::test]
async fn the_host_listens_ten_minutes_after_signing() {
    // A one-minute lifetime on a clock that moves 30 seconds a read: the signature lands at
    // 30 s, so the request's lifetime is over from the second pass on.
    let mut late = Run::new(Deployment::new(), vec![Answer::Propose]);
    late.fixture.commit_delay = 5;
    let (outcome, _) = late
        .wait_until(Duration::from_secs(60), Duration::from_secs(30))
        .await;
    outcome.unwrap();

    let mut too_late = Run::new(Deployment::new(), vec![Answer::Propose]);
    too_late.fixture.commit_delay = 30;
    let (outcome, _) = too_late
        .wait_until(Duration::from_secs(60), Duration::from_secs(30))
        .await;
    assert!(
        matches!(outcome, Err(LinkEnd::CommitUnknown(None))),
        "{outcome:?}"
    );
    assert_eq!(too_late.signatures.get(), 1);
}

/// The key holder breaks while it accepts the committed change, after this host sent its
/// proof: the keeper did commit, so the end is "commit unknown" with the holder's error kept
/// for the diagnostic, never a partial install (Astra #901 r8). Before any signature a broken
/// holder stays what it is.
#[tokio::test]
async fn a_holder_that_breaks_after_a_signature_leaves_the_commit_unknown() {
    let mut run = Run::new(Deployment::new(), vec![Answer::Propose]);
    run.holder.break_on_accept = true;
    let (outcome, notes) = run.wait().await;
    let Err(LinkEnd::CommitUnknown(Some(error))) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(run.signatures.get(), 1);
    assert_eq!(notes, vec![Note::Signed(LinkSubjectReply::Committed)]);
}

/// The rule on its own: only a signature turns an end into "commit unknown"; before one, a
/// broken holder, a server end and an expiry keep their kind.
#[test]
fn only_a_signature_makes_the_commit_unknown() {
    use super::after_signature;
    let broken = || LinkEnd::Holder(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
    assert!(matches!(
        after_signature(broken(), false),
        LinkEnd::Holder(_)
    ));
    assert!(matches!(
        after_signature(LinkEnd::Ended, false),
        LinkEnd::Ended
    ));
    assert!(matches!(
        after_signature(LinkEnd::Expired, false),
        LinkEnd::Expired
    ));
    assert!(matches!(
        after_signature(broken(), true),
        LinkEnd::CommitUnknown(Some(_))
    ));
    for end in [LinkEnd::Ended, LinkEnd::Expired] {
        assert!(matches!(
            after_signature(end, true),
            LinkEnd::CommitUnknown(None)
        ));
    }
}

/// The server ends the request after this host signed (here the keeper refused the change as
/// stale and no new answer came): the keeper may still have committed, so the end is
/// "commit unknown", not "ended" (Astra r6 P2-6).
#[tokio::test]
async fn a_server_end_after_a_signature_is_commit_unknown() {
    let mut run = Run::new(Deployment::new(), vec![Answer::Propose]);
    run.fixture.move_head_once = true;
    let (outcome, notes) = run.wait().await;
    assert!(
        matches!(outcome, Err(LinkEnd::CommitUnknown(None))),
        "{outcome:?}"
    );
    assert_eq!(run.signatures.get(), 1);
    assert_eq!(notes, vec![Note::Signed(LinkSubjectReply::Stale)]);
}

/// Notes are plain words and carry no tag, pin or signature.
#[test]
fn notes_are_plain_words() {
    assert_eq!(
        Note::Refused("the approver tag does not check".to_owned()).to_string(),
        "Still waiting: an answer was ignored (the approver tag does not check)."
    );
    assert_eq!(
        Note::Signed(LinkSubjectReply::Committed).to_string(),
        "Approved. Waiting for the roster change."
    );
}
