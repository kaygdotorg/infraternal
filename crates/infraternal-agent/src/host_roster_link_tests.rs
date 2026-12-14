//! The host's checks on a join-link approval against a real roster: every step-4 refusal comes
//! before the identity key signs, anchor-only recovery needs a live record, and step 6 accepts
//! only keeper-signed commits from a pin a valid tag covered (#801 L1, D498).

use std::cell::Cell;

use super::*;
use infraternal_roster::object::contexts;
use infraternal_roster::{
    AccountId, CompositeKey, GenesisBuilder, InstallMode, InstallationId, LocalAdminKey,
    MachineRecord, RoleKey, prove_possession,
};

/// The origin every test approver serves.
const ORIGIN: &str = "https://mesh.example.org:8443";

/// A one-admin deployment and its keeper, as the approver and the server see it.
struct Roster {
    admin: LocalAdminKey,
    keeper: RoleKey,
    genesis: GenesisPin,
    verifier: Verifier,
}

impl Roster {
    /// A fresh deployment with one admin and a keeper delegation.
    fn new() -> Self {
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

    /// Countersign `delta` as the keeper and apply it; returns the committed bytes.
    fn commit(&mut self, delta: Delta) -> Vec<u8> {
        let bytes = ordered(delta, &self.keeper);
        assert_eq!(self.verifier.offer(&bytes).unwrap(), Offer::Applied);
        bytes
    }

    /// Add some other host through the normal path, moving the head by one.
    fn add_other_host(&mut self) {
        let other = Host::new();
        let record = other.record(&self.admin);
        let op = Operation::AddMachine(record);
        let proof =
            prove_possession(&self.verifier.view().deployment(), &op, &other.secret).unwrap();
        let delta =
            infraternal_roster::propose(&self.verifier.view(), op, &self.admin, Some(proof))
                .unwrap();
        self.commit(delta);
    }

    /// The approver's side of step 3 for `offer` under `secret`: an `AddMachine` proposal on
    /// the current head, its `tag_approver`, the pin and the checkpoint at it.
    fn approve(&self, secret: &JoinSecret, offer: &HostOffer) -> Approved {
        let state = self.verifier.view();
        let record = offer.record(
            self.admin.record().account_id,
            Some([100, 80, 0, 9]),
            None,
            vec![],
        );
        let proposal =
            join_link::propose_join(&state, Operation::AddMachine(record), &self.admin).unwrap();
        let (checkpoint, pin) = self.verifier.checkpoint();
        let tag = join_link::tag_approver(
            secret,
            &offer.digest(),
            &pin,
            &self.genesis.digest,
            &proposal.id(),
            &join_link::origin_digest(ORIGIN),
        );
        Approved {
            proposal: proposal.to_bytes(),
            tag,
            pin,
            checkpoint,
            genesis: self.genesis.digest,
        }
    }

    /// The approver's anchor-only answer under `secret`: its pin, checkpoint and `tag_anchor`.
    fn anchor_only(&self, secret: &JoinSecret, offer: &HostOffer) -> Approved {
        let (checkpoint, pin) = self.verifier.checkpoint();
        let tag = join_link::tag_anchor(
            secret,
            &offer.digest(),
            &pin,
            &self.genesis.digest,
            &join_link::origin_digest(ORIGIN),
        );
        Approved {
            proposal: Vec::new(),
            tag,
            pin,
            checkpoint,
            genesis: self.genesis.digest,
        }
    }
}

/// Countersign `delta` as `keeper` would.
fn ordered(mut delta: Delta, keeper: &RoleKey) -> Vec<u8> {
    let digest = delta.digest();
    delta.keeper_sig = Some(keeper.sign(contexts::ORDER, &digest.0).unwrap());
    delta.to_bytes()
}

/// What one approval sends, kept so a test can tamper with any part.
struct Approved {
    proposal: Vec<u8>,
    tag: [u8; 32],
    pin: Pin,
    checkpoint: Vec<u8>,
    genesis: Digest,
}

impl Approved {
    /// The message with the proposal and `tag_approver`.
    fn with_proposal(&self) -> Approval<'_> {
        Approval {
            proposal: Some(&self.proposal),
            tag: &self.tag,
            pin: self.pin,
            genesis: self.genesis,
        }
    }

    /// The message with `tag_anchor` only.
    fn anchor(&self) -> Approval<'_> {
        Approval {
            proposal: None,
            tag: &self.tag,
            pin: self.pin,
            genesis: self.genesis,
        }
    }

    /// The checkpoint, as the server would serve it for exactly this pin.
    fn checkpoint_at(&self) -> impl FnOnce(&Pin) -> Option<Vec<u8>> + '_ {
        |pin| (*pin == self.pin).then(|| self.checkpoint.clone())
    }
}

/// A host about to join: its identity secret and the offer it sends.
struct Host {
    secret: infraternal_sig::SecretKey,
    offer: HostOffer,
}

impl Host {
    /// A system-install host with fresh keys.
    fn new() -> Self {
        let secret = infraternal_sig::SecretKey::generate().unwrap();
        let offer = HostOffer::new(
            InstallationId::random().unwrap(),
            CompositeKey::from_public(secret.public_key()),
            Some(rand_key()),
            InstallMode::System,
            None,
            "build-01".to_owned(),
        )
        .unwrap();
        Self { secret, offer }
    }

    /// The record an admin would add for this host.
    fn record(&self, admin: &LocalAdminKey) -> MachineRecord {
        self.offer.record(
            admin.record().account_id,
            Some([100, 80, 0, 7]),
            None,
            vec![],
        )
    }

    /// The identity key's possession proof, counting each call in `calls`.
    fn signer<'a>(
        &'a self,
        calls: &'a Cell<u32>,
    ) -> impl FnOnce(&DeploymentId, &Operation) -> Result<RawSignature, RosterError> + 'a {
        move |deployment, op| {
            calls.set(calls.get() + 1);
            prove_possession(deployment, op, &self.secret)
        }
    }
}

/// A random non-zero `WireGuard` key.
fn rand_key() -> [u8; 32] {
    let mut key = [0; 32];
    key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    key
}

/// A request for `host` with a fresh `s`.
fn request(host: &Host) -> LinkRequest {
    LinkRequest::new(JoinSecret::random().unwrap(), host.offer.clone(), ORIGIN)
}

/// The happy path: the host checks the approval, signs, and pins the keeper's commit with the
/// anchor from the tag and the committed generation as its floor.
#[test]
fn a_tagged_proposal_is_signed_and_its_commit_pinned() {
    let mut roster = Roster::new();
    let host = Host::new();
    let mut request = request(&host);
    let approved = roster.approve(request.secret(), &host.offer);
    let calls = Cell::new(0);
    let Checked::Signed(signature) = request
        .check_approval(
            &approved.with_proposal(),
            approved.checkpoint_at(),
            host.signer(&calls),
            Instant::now(),
        )
        .unwrap()
    else {
        panic!("a proposal is signed, not anchored");
    };
    assert_eq!(calls.get(), 1);
    let proposal = Proposal::from_bytes(&approved.proposal).unwrap();
    let commit = roster.commit(proposal.attach_possession(signature));
    let accepted = request.accept(&[&commit]).unwrap();
    assert_eq!(accepted.anchor, roster.genesis);
    assert_eq!(accepted.floor, approved.pin.generation + 1);
    assert_eq!(accepted.roster.head(), roster.verifier.head());
    assert!(host.offer.is_live_in(&accepted.roster.view()));
}

/// Every step-4 refusal, and the tag-shape refusals, leave the identity key unused.
#[test]
fn every_step_four_refusal_comes_before_signing() {
    let mut roster = Roster::new();
    let host = Host::new();
    let mut request = request(&host);
    let calls = Cell::new(0);
    let refused =
        |request: &mut LinkRequest, approval: &Approval<'_>, checkpoint: Option<Vec<u8>>| {
            request
                .check_approval(
                    approval,
                    |_| checkpoint,
                    host.signer(&calls),
                    Instant::now(),
                )
                .unwrap_err()
        };
    let good = roster.approve(request.secret(), &host.offer);
    let checkpoint = Some(good.checkpoint.clone());

    // Answer shape (§7 recovery step 4 and "Downgrade is closed"): a valid tag_anchor sent
    // with proposal bytes, a valid tag_approver sent without them, and no tag at all.
    let anchor = roster.anchor_only(request.secret(), &host.offer);
    let mut anchor_with_proposal = good.with_proposal();
    anchor_with_proposal.tag = &anchor.tag;
    assert_eq!(
        refused(&mut request, &anchor_with_proposal, checkpoint.clone()),
        ApprovalRefusal::ApproverTag
    );
    let mut approver_without_proposal = good.with_proposal();
    approver_without_proposal.proposal = None;
    assert_eq!(
        refused(&mut request, &approver_without_proposal, checkpoint.clone()),
        ApprovalRefusal::AnchorTag
    );
    let mut untagged = good.with_proposal();
    untagged.tag = &[];
    assert_eq!(
        refused(&mut request, &untagged, checkpoint.clone()),
        ApprovalRefusal::ApproverTag
    );
    let mut garbage = good.with_proposal();
    garbage.proposal = Some(b"IJP1 not a proposal");
    assert_eq!(
        refused(&mut request, &garbage, checkpoint.clone()),
        ApprovalRefusal::ProposalBytes
    );

    // 4.1: a tag under another secret, and a tag over another proposal.
    let stranger = roster.approve(&JoinSecret::random().unwrap(), &host.offer);
    assert_eq!(
        refused(
            &mut request,
            &stranger.with_proposal(),
            Some(stranger.checkpoint.clone())
        ),
        ApprovalRefusal::ApproverTag
    );
    let other = Host::new();
    let swapped = roster.approve(request.secret(), &other.offer);
    let mut swapped_proposal = good.with_proposal();
    swapped_proposal.proposal = Some(&swapped.proposal);
    assert_eq!(
        refused(&mut request, &swapped_proposal, checkpoint.clone()),
        ApprovalRefusal::ApproverTag
    );

    // 4.2: no checkpoint, or one from another head.
    assert_eq!(
        refused(&mut request, &good.with_proposal(), None),
        ApprovalRefusal::Checkpoint
    );
    let (foreign_checkpoint, _) = Roster::new().verifier.checkpoint();
    assert_eq!(
        refused(
            &mut request,
            &good.with_proposal(),
            Some(foreign_checkpoint)
        ),
        ApprovalRefusal::Checkpoint
    );

    // 4.3: a valid tag over a pin whose head is not the proposal's parent.
    let stale_proposal = good.proposal.clone();
    roster.add_other_host();
    let (newer_checkpoint, newer_pin) = roster.verifier.checkpoint();
    let stale_tag = join_link::tag_approver(
        request.secret(),
        &host.offer.digest(),
        &newer_pin,
        &roster.genesis.digest,
        &Proposal::from_bytes(&stale_proposal).unwrap().id(),
        &join_link::origin_digest(ORIGIN),
    );
    let stale = Approval {
        proposal: Some(&stale_proposal),
        tag: &stale_tag,
        pin: newer_pin,
        genesis: roster.genesis.digest,
    };
    assert!(matches!(
        refused(&mut request, &stale, Some(newer_checkpoint)),
        ApprovalRefusal::Proposal(_)
    ));

    // 4.4: a valid tag over a proposal that adds another host.
    let mut foreign = roster.approve(request.secret(), &other.offer);
    foreign.tag = join_link::tag_approver(
        request.secret(),
        &host.offer.digest(),
        &foreign.pin,
        &foreign.genesis,
        &Proposal::from_bytes(&foreign.proposal).unwrap().id(),
        &join_link::origin_digest(ORIGIN),
    );
    assert_eq!(
        refused(
            &mut request,
            &foreign.with_proposal(),
            Some(foreign.checkpoint.clone())
        ),
        ApprovalRefusal::NotThisOffer
    );

    assert_eq!(
        calls.get(),
        0,
        "the identity key signed before every check passed"
    );
}

/// One request signs at most the first proposal and three re-signs.
#[test]
fn a_request_signs_at_most_four_proposals() {
    let roster = Roster::new();
    let host = Host::new();
    let mut request = request(&host);
    let approved = roster.approve(request.secret(), &host.offer);
    let calls = Cell::new(0);
    for _ in 0..MAX_TAGGED_PINS {
        request
            .check_approval(
                &approved.with_proposal(),
                approved.checkpoint_at(),
                host.signer(&calls),
                Instant::now(),
            )
            .unwrap();
    }
    assert_eq!(
        request
            .check_approval(
                &approved.with_proposal(),
                approved.checkpoint_at(),
                host.signer(&calls),
                Instant::now()
            )
            .unwrap_err(),
        ApprovalRefusal::TooManyProposals
    );
    assert_eq!(calls.get(), 4);
}

/// Anchor-only recovery: a valid `tag_anchor` pins at the approver's pin, but only when this
/// host's record is live there and equal to its offer; a wrong tag is refused first.
#[test]
fn anchor_only_recovery_needs_a_live_record() {
    let mut roster = Roster::new();
    let host = Host::new();
    let request = {
        let mut request = request(&host);
        // Not yet in the roster: the anchor alone is refused.
        let early = roster.anchor_only(request.secret(), &host.offer);
        let calls = Cell::new(0);
        assert_eq!(
            request
                .check_approval(
                    &early.anchor(),
                    early.checkpoint_at(),
                    host.signer(&calls),
                    Instant::now()
                )
                .unwrap_err(),
            ApprovalRefusal::NotLive
        );
        assert_eq!(calls.get(), 0);
        request
    };
    // The host signed and lost the commit: its record is live, it holds no pin.
    let op = Operation::AddMachine(host.record(&roster.admin));
    let proof = prove_possession(&roster.verifier.view().deployment(), &op, &host.secret).unwrap();
    let delta =
        infraternal_roster::propose(&roster.verifier.view(), op, &roster.admin, Some(proof))
            .unwrap();
    roster.commit(delta);

    let mut request = request;
    let calls = Cell::new(0);
    let wrong = roster.anchor_only(&JoinSecret::random().unwrap(), &host.offer);
    assert_eq!(
        request
            .check_approval(
                &wrong.anchor(),
                wrong.checkpoint_at(),
                host.signer(&calls),
                Instant::now()
            )
            .unwrap_err(),
        ApprovalRefusal::AnchorTag
    );
    let answer = roster.anchor_only(request.secret(), &host.offer);
    let Checked::Anchored(accepted) = request
        .check_approval(
            &answer.anchor(),
            answer.checkpoint_at(),
            host.signer(&calls),
            Instant::now(),
        )
        .unwrap()
    else {
        panic!("an anchor-only answer pins without signing");
    };
    assert_eq!(calls.get(), 0);
    assert_eq!(accepted.anchor, roster.genesis);
    assert_eq!(accepted.floor, answer.pin.generation);
}

/// Step 6 takes a commit only from a pin a valid tag covered, only keeper-signed, only a join
/// that leaves this host's record live; a commit on an older checked pin counts too.
#[test]
fn step_six_accepts_only_keeper_signed_joins_from_a_checked_pin() {
    let mut roster = Roster::new();
    let host = Host::new();
    let mut request = request(&host);
    let calls = Cell::new(0);
    assert_eq!(request.accept(&[]).unwrap_err(), AcceptRefusal::Empty);

    let first = roster.approve(request.secret(), &host.offer);
    let first_proposal = Proposal::from_bytes(&first.proposal).unwrap();
    // A commit before the host signed anything is not taken.
    let unsigned_commit = ordered(first_proposal.delta().clone(), &roster.keeper);
    assert_eq!(
        request.accept(&[&unsigned_commit]).unwrap_err(),
        AcceptRefusal::NothingSigned
    );

    let Checked::Signed(first_signature) = request
        .check_approval(
            &first.with_proposal(),
            first.checkpoint_at(),
            host.signer(&calls),
            Instant::now(),
        )
        .unwrap()
    else {
        panic!("signed");
    };

    // The head moves; the approver re-signs on the new head and the host signs again.
    roster.add_other_host();
    let second = roster.approve(request.secret(), &host.offer);
    request
        .check_approval(
            &second.with_proposal(),
            second.checkpoint_at(),
            host.signer(&calls),
            Instant::now(),
        )
        .unwrap();

    // Not a change at all.
    assert_eq!(
        request.accept(&[b"not a change"]).unwrap_err(),
        AcceptRefusal::NotAJoin
    );
    // Not keeper-signed.
    let unordered = first_proposal
        .clone()
        .attach_possession(first_signature.clone())
        .to_bytes();
    assert_eq!(
        request.accept(&[&unordered]).unwrap_err(),
        AcceptRefusal::DoesNotVerify
    );
    // Signed by a key that is not the keeper.
    let forged = ordered(
        first_proposal
            .clone()
            .attach_possession(first_signature.clone()),
        &RoleKey::generate().unwrap(),
    );
    assert_eq!(
        request.accept(&[&forged]).unwrap_err(),
        AcceptRefusal::DoesNotVerify
    );
    // Another host's join from the checked pin: verifies, but this host is not live.
    let other = Host::new();
    let other_op = Operation::AddMachine(other.record(&roster.admin));
    let other_proof = prove_possession(&first.pin.deployment, &other_op, &other.secret).unwrap();
    let mut at_first = Verifier::from_checkpoint(&first.checkpoint, &first.pin).unwrap();
    let other_commit = ordered(
        infraternal_roster::propose(&at_first.view(), other_op, &roster.admin, Some(other_proof))
            .unwrap(),
        &roster.keeper,
    );
    assert_eq!(at_first.offer(&other_commit).unwrap(), Offer::Applied);
    assert_eq!(
        request.accept(&[&other_commit]).unwrap_err(),
        AcceptRefusal::NotLive
    );

    // The server commits the first proposal (on the older pin), not the re-signed one: the
    // host takes it, with the anchor from the first tag.
    let commit = ordered(
        first_proposal.attach_possession(first_signature),
        &roster.keeper,
    );
    let accepted = request.accept(&[&commit]).unwrap();
    assert_eq!(accepted.floor, first.pin.generation + 1);
    assert_eq!(accepted.anchor, roster.genesis);
    assert!(host.offer.is_live_in(&accepted.roster.view()));
}

/// The host listens while the request lives, and for ten minutes after its last signature.
#[test]
fn the_host_listens_ten_minutes_after_its_last_signature() {
    let roster = Roster::new();
    let host = Host::new();
    let mut request = request(&host);
    let start = Instant::now();
    assert!(request.listening(true, start));
    assert!(
        !request.listening(false, start),
        "nothing signed, request over"
    );
    let approved = roster.approve(request.secret(), &host.offer);
    let calls = Cell::new(0);
    request
        .check_approval(
            &approved.with_proposal(),
            approved.checkpoint_at(),
            host.signer(&calls),
            start,
        )
        .unwrap();
    assert!(
        request.listening(
            false,
            (start + LISTEN_AFTER_SIGNATURE)
                .checked_sub(Duration::from_secs(1))
                .unwrap()
        )
    );
    assert!(!request.listening(false, start + LISTEN_AFTER_SIGNATURE));
    assert!(request.listening(true, start + LISTEN_AFTER_SIGNATURE * 2));
}

/// The start request carries the exact offer bytes, the full key, and a `tag_machine` an
/// approver checks with the same `s`.
#[test]
fn the_start_request_carries_offer_key_and_machine_tag() {
    let host = Host::new();
    let request = request(&host);
    let (offer, key, tag) = request.start();
    let opened = HostOffer::open(request.secret(), &offer, key, &tag).unwrap();
    assert_eq!(opened, host.offer);
    assert!(HostOffer::open(&JoinSecret::random().unwrap(), &offer, key, &tag).is_err());
}

/// The split used in production: `up` checks the tag with [`LinkTags`], and the key holder's
/// [`LinkHost`], which never sees `s`, signs and later pins the commit. A fifth proposal is
/// refused before the key is used, as in one process.
#[test]
fn the_tag_half_and_the_key_half_join_apart() {
    let mut roster = Roster::new();
    let host = Host::new();
    let tags = LinkTags::new(JoinSecret::random().unwrap(), &host.offer, ORIGIN);
    let mut holder = LinkHost::new(host.offer.clone());
    let approved = roster.approve(tags.secret(), &host.offer);
    let Tagged::Proposal(proposal) = tags.check_tags(&approved.with_proposal()).unwrap() else {
        panic!("a proposal answer is a proposal");
    };
    let calls = Cell::new(0);
    let signature = holder
        .sign(
            &proposal,
            approved.pin,
            approved.genesis,
            &approved.checkpoint,
            host.signer(&calls),
            Instant::now(),
        )
        .unwrap();
    for _ in 1..MAX_TAGGED_PINS {
        holder
            .sign(
                &proposal,
                approved.pin,
                approved.genesis,
                &approved.checkpoint,
                host.signer(&calls),
                Instant::now(),
            )
            .unwrap();
    }
    assert_eq!(
        holder
            .sign(
                &proposal,
                approved.pin,
                approved.genesis,
                &approved.checkpoint,
                host.signer(&calls),
                Instant::now(),
            )
            .unwrap_err(),
        ApprovalRefusal::TooManyProposals
    );
    assert_eq!(calls.get(), 4);
    let commit = roster.commit(proposal.attach_possession(signature));
    let accepted = holder.accept(&[&commit]).unwrap();
    assert_eq!(accepted.anchor, roster.genesis);
    assert!(host.offer.is_live_in(&accepted.roster.view()));
    // `up`'s own copy of the listening rule matches the holder's.
    let signed = Instant::now();
    assert!(still_listening(false, Some(signed), signed));
    assert!(!still_listening(false, None, signed));
    assert_eq!(format!("{tags:?}"), "LinkTags { .. }");
}
