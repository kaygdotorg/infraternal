//! The server's part of the join link, end to end against a real keeper (D498, #801):
//! storing the start fields unchanged, the closed legacy path for hosts, the relay between
//! the approver and the host, the checkpoint at the answer's pin, ordering with the host's
//! possession proof, stale proposals and their re-sign limit, the refusal of anchor-only
//! answers, and how long a relay lives.
//!
//! The approver and host sides here are written with the roster crate's join-link functions,
//! as the real page and `up` use them; the server under test sees only their bytes.
use super::*;
use crate::auth::{
    devices::JoinMachineRequest,
    join_keys::{KeeperSlot, LinkOrder},
    join_link::LinkPropose,
};
use infraternal_roster::{
    AccountId, Checkpoint, CompositeKey, DeploymentId, GenesisBuilder, GenesisPin, InstallMode,
    InstallationId, LocalAdminKey, Operation, Pin, Role, RoleKey, RosterState, Verifier,
    join_link::{self, HostOffer, JoinSecret},
    keeper::Keeper,
    prove_possession,
};
use infraternal_sign_in::join_link::{LinkStart, LinkSubjectReply, LinkWait, MAX_RESIGNS};

/// The approver's side: the admin key, the genesis it verified and its current view.
struct Approver {
    admin: LocalAdminKey,
    genesis: Vec<u8>,
    genesis_pin: GenesisPin,
    /// Every committed change, in order, so the view can be rebuilt like a browser does.
    changes: Vec<Vec<u8>>,
    /// Kept so the keeper directory outlives the test.
    _storage: infraternal_test_support::SocketTempDir,
}

impl Approver {
    /// The approver's verified view at its newest change.
    fn view(&self) -> std::sync::Arc<RosterState> {
        let mut verifier = Verifier::from_genesis(&self.genesis, &self.genesis_pin).unwrap();
        for change in &self.changes {
            verifier.offer(change).unwrap();
        }
        verifier.view()
    }

    /// The pin of the approver's verified head.
    fn pin(&self) -> Pin {
        Checkpoint::encode(&self.view()).1
    }
}

/// One host about to join: its secret, offer and keys.
struct Host {
    secret: JoinSecret,
    key: infraternal_sig::SecretKey,
    offer: HostOffer,
    id: Uuid,
    name: String,
}

impl Host {
    /// A fresh user-mode host called `name`.
    fn new(name: &str) -> Self {
        Self::with_id(Uuid::new_v4(), name)
    }

    /// A fresh user-mode host with the caller's installation ID and `name`.
    fn with_id(id: Uuid, name: &str) -> Self {
        let key = infraternal_sig::SecretKey::generate().unwrap();
        let offer = HostOffer::new(
            InstallationId(*id.as_bytes()),
            CompositeKey::from_public(key.public_key()),
            Some(rand::random::<[u8; 32]>()),
            InstallMode::User,
            Some(1000),
            name.to_owned(),
        )
        .unwrap();
        Self {
            secret: JoinSecret::random().unwrap(),
            key,
            offer,
            id,
            name: name.to_owned(),
        }
    }

    /// The machine facts of today's start request.
    fn request(&self) -> JoinMachineRequest {
        JoinMachineRequest {
            host_id: self.id,
            hostname: self.name.clone(),
            mode: "user".into(),
            execution_uid: Some(1000),
            key_fingerprint: format!(
                "SHA256:{}",
                FINGERPRINT_B64.encode(rand::random::<[u8; 32]>())
            ),
        }
    }

    /// The join-link fields of its start request.
    fn link(&self) -> LinkStart {
        let offer = self.offer.to_bytes();
        LinkStart {
            offer: B64.encode(&offer),
            identity_key: B64.encode(&self.offer.identity_key.0[..]),
            tag_machine: B64.encode(join_link::tag_machine(
                &self.secret,
                &join_link::offer_digest(&offer),
            )),
        }
    }
}

/// The origin the fixture server answers on, as a digest (§6).
fn origin_digest() -> [u8; 32] {
    join_link::origin_digest(ORIGIN)
}

/// A signed-in fixture whose server holds a keeper with an empty roster, and the approver
/// that verified it.
async fn keeper_fixture() -> (Fixture, Approver) {
    let mut f = fixture().await;
    let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let role = RoleKey::generate().unwrap();
    let builder = GenesisBuilder::new(DeploymentId([41; 32]))
        .admin(admin.record())
        .delegation(role.delegation(Role::Keeper, 0));
    let genesis_pin = builder.pin().unwrap();
    let genesis = builder.sign(&[&admin], &role).unwrap().to_bytes();
    let storage = infraternal_test_support::SocketTempDir::new("join-link").unwrap();
    let dir = storage.path().join("keeper");
    drop(Keeper::create(&dir, &genesis, &genesis_pin, role).unwrap());
    f.auth.join_keeper = KeeperSlot::opened(dir).await;
    assert!(f.auth.join_keeper.get().is_some());
    (
        f,
        Approver {
            admin,
            genesis,
            genesis_pin,
            changes: Vec::new(),
            _storage: storage,
        },
    )
}

/// Start `host`'s join with or without its link and return (poll token, user code).
async fn start(f: &Fixture, host: &Host, link: bool) -> (String, String) {
    let link = link.then(|| host.link());
    let reply = f
        .auth
        .device_join_start(&host.name, host.request(), link.as_ref(), TEST_SOURCE, NOW)
        .await
        .unwrap();
    (
        str_field(&reply, "poll_token").to_owned(),
        str_field(&reply, "user_code").to_owned(),
    )
}

/// Start `host`'s join with its link from network `10.0.<net>.0/24` and return its user code,
/// for tests that start more requests than one source may hold.
async fn start_from(f: &Fixture, host: &Host, net: u8) -> String {
    let source = std::net::IpAddr::from([10, 0, net, 1]);
    let reply = f
        .auth
        .device_join_start(&host.name, host.request(), Some(&host.link()), source, NOW)
        .await
        .unwrap();
    str_field(&reply, "user_code").to_owned()
}

/// Inspect and tap to approve `code`, binding the fixture person to its join link.
async fn tap(f: &mut Fixture, code: &str) -> Result<()> {
    f.auth.device_inspect(&f.session, code, NOW).await?;
    let start = f.auth.device_approve_start(&f.session, code, NOW).await?;
    let proof = f.software.login(&start, ORIGIN, true);
    f.auth
        .device_approve_finish(&f.session, code, str_field(&start, "ceremony"), proof, NOW)
        .await
}

/// The record the approver admits for `host`.
fn record(approver: &Approver, host: &Host) -> infraternal_roster::MachineRecord {
    host.offer
        .record(approver.admin.record().account_id, None, None, Vec::new())
}

/// The approver's `AddMachine` answer for `host` on its current view.
fn add_answer(approver: &Approver, host: &Host, code: &str) -> LinkPropose {
    let view = approver.view();
    let pin = Checkpoint::encode(&view).1;
    let proposal = join_link::propose_join(
        &view,
        Operation::AddMachine(record(approver, host)),
        &approver.admin,
    )
    .unwrap();
    let tag = join_link::tag_approver(
        &host.secret,
        &join_link::offer_digest(&host.offer.to_bytes()),
        &pin,
        &approver.genesis_pin.digest,
        &proposal.id(),
        &origin_digest(),
    );
    LinkPropose {
        code: code.to_owned(),
        proposal: Some(B64.encode(proposal.to_bytes())),
        tag_approver: Some(B64.encode(tag)),
        tag_anchor: None,
        pin: B64.encode(pin.to_bytes()),
        genesis_digest: B64.encode(approver.genesis_pin.digest.0),
    }
}

/// The host's possession proof for its `AddMachine`.
fn subject_sig(host: &Host, approver: &Approver) -> String {
    let proof = prove_possession(
        &approver.genesis_pin.deployment,
        &Operation::AddMachine(record(approver, host)),
        &host.key,
    )
    .unwrap();
    B64.encode(&proof.0[..])
}

/// The start fields reach the approver unchanged; an untagged host request can be inspected
/// but never approved; a phone sends no link; an offer that names another host is refused.
#[tokio::test]
async fn the_start_fields_are_kept_unchanged_and_an_untagged_host_cannot_be_approved() {
    let (mut f, _approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (_, code) = start(&f, &host, true).await;
    let review = f
        .auth
        .device_inspect(&f.session, code.as_str(), NOW)
        .await
        .unwrap();
    let link = host.link();
    assert_eq!(review["link"]["offer"], link.offer);
    assert_eq!(review["link"]["identity_key"], link.identity_key);
    assert_eq!(review["link"]["tag_machine"], link.tag_machine);

    let untagged = Host::new("build-02");
    let (poll, code) = start(&f, &untagged, false).await;
    let review = f
        .auth
        .device_inspect(&f.session, code.as_str(), NOW)
        .await
        .unwrap();
    assert_eq!(review["link"], Value::Null);
    assert!(matches!(
        f.auth
            .device_approve_start(&f.session, code.as_str(), NOW)
            .await,
        Err(Error::LinkRequired)
    ));
    assert!(matches!(tap(&mut f, &code).await, Err(Error::LinkRequired)));
    assert!(!f.auth.device_join_approved(&poll, NOW).await.unwrap());

    let mut phone = Host::new("iphone").request();
    phone.mode = "device".into();
    phone.execution_uid = None;
    assert!(matches!(
        f.auth
            .device_join_start("iphone", phone, Some(&link), TEST_SOURCE, NOW)
            .await,
        Err(Error::Invalid)
    ));
    let mut other = host.request();
    other.hostname = "someone-else".into();
    assert!(matches!(
        f.auth
            .device_join_start("someone-else", other, Some(&link), TEST_SOURCE, NOW)
            .await,
        Err(Error::Invalid)
    ));
    let mut short = host.link();
    short.tag_machine = B64.encode([1; 31]);
    assert!(matches!(
        f.auth
            .device_join_start(&host.name, host.request(), Some(&short), TEST_SOURCE, NOW)
            .await,
        Err(Error::Invalid)
    ));
}

/// The whole flow: a tap binds but approves nothing; the proposal reaches the host with the
/// checkpoint at its pin; the host's proof commits the change; then the request is approved
/// once, with its audit record, and the host collects the committed change.
#[tokio::test]
async fn a_proposal_commits_only_with_the_hosts_proof() {
    let (mut f, mut approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    assert!(!f.auth.device_join_approved(&poll, NOW).await.unwrap());
    let status = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "approved");
    assert_eq!(status["resigns_left"], 3);
    assert_eq!(
        f.auth.link_wait(&poll, 0, NOW, None).await.unwrap(),
        LinkWait::Pending
    );

    let answer = add_answer(&approver, &host, &code);
    let sent_pin = answer.pin.clone();
    let status = f.auth.link_propose(&f.session, answer, NOW).await.unwrap();
    assert_eq!(status["state"], "waiting_host");
    let LinkWait::Proposal { seq, pin, .. } = f.auth.link_wait(&poll, 0, NOW, None).await.unwrap()
    else {
        panic!("the host saw no proposal");
    };
    assert_eq!(seq, 1);
    assert_eq!(pin, sent_pin);
    assert_eq!(
        f.auth.link_wait(&poll, 1, NOW, None).await.unwrap(),
        LinkWait::Pending
    );

    // The checkpoint verifies against the pin the host was given, and no other pin is served.
    let checkpoint = f.auth.link_checkpoint(&poll, &pin, NOW).await.unwrap();
    let pin_value = Pin::from_bytes(&B64.decode(&pin).unwrap()).unwrap();
    Checkpoint::verify(&checkpoint, &pin_value).unwrap();
    let mut other = pin_value;
    other.generation += 1;
    assert!(
        f.auth
            .link_checkpoint(&poll, &B64.encode(other.to_bytes()), NOW)
            .await
            .is_err()
    );

    // A proof for another answer number does nothing.
    assert_eq!(
        f.auth
            .link_subject(&poll, 2, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Refused
    );
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    assert!(f.auth.device_join_approved(&poll, NOW).await.unwrap());
    let LinkWait::Committed { change } = f.auth.link_wait(&poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the host saw no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());
    assert!(host.offer.is_live_in(&approver.view()));
    let status = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "committed");
    let approvals: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mesh_audit WHERE action='device.approve' AND resource=?",
    )
    .bind(host.id.to_string())
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(approvals, 1);
}

/// A proposal whose parent is no longer the head is stale: the page may sign again on the
/// head it verified, at most three times.
#[tokio::test]
async fn a_moved_head_makes_the_proposal_stale_and_resigning_is_limited() {
    let (mut f, mut approver) = keeper_fixture().await;
    let first = Host::new("build-01");
    let second = Host::new("build-02");
    let (first_poll, first_code) = start(&f, &first, true).await;
    let (second_poll, second_code) = start(&f, &second, true).await;
    tap(&mut f, &first_code).await.unwrap();
    tap(&mut f, &second_code).await.unwrap();
    let first_answer = add_answer(&approver, &first, &first_code);
    let second_answer = add_answer(&approver, &second, &second_code);
    f.auth
        .link_propose(&f.session, first_answer, NOW)
        .await
        .unwrap();
    f.auth
        .link_propose(&f.session, second_answer, NOW)
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .link_subject(&first_poll, 1, &subject_sig(&first, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    assert_eq!(
        f.auth
            .link_subject(&second_poll, 1, &subject_sig(&second, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Stale
    );
    let status = f
        .auth
        .link_status(&f.session, &second_code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "stale");
    assert_eq!(status["resigns_left"], 3);

    // An answer on the old head is stale at once; each counts.
    for left in [2, 1] {
        let status = f
            .auth
            .link_propose(
                &f.session,
                add_answer(&approver, &second, &second_code),
                NOW,
            )
            .await
            .unwrap();
        assert_eq!(status["state"], "stale");
        assert_eq!(status["resigns_left"], left);
    }
    // The last re-sign, on the verified new head, goes to the host.
    let LinkWait::Committed { change } = f.auth.link_wait(&first_poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the first host saw no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());
    let status = f
        .auth
        .link_propose(
            &f.session,
            add_answer(&approver, &second, &second_code),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(status["state"], "waiting_host");
    assert_eq!(status["resigns_left"], 0);
    let LinkWait::Proposal { seq, .. } =
        f.auth.link_wait(&second_poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the host saw no re-signed proposal");
    };
    assert_eq!(seq, 2);
}

/// After the last re-sign is stale too, the request ends and the page says why.
#[tokio::test]
async fn the_roster_kept_changing_ends_the_request() {
    let (mut f, approver) = keeper_fixture().await;
    let first = Host::new("build-01");
    let second = Host::new("build-02");
    let (first_poll, first_code) = start(&f, &first, true).await;
    let (second_poll, second_code) = start(&f, &second, true).await;
    tap(&mut f, &first_code).await.unwrap();
    tap(&mut f, &second_code).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &first, &first_code), NOW)
        .await
        .unwrap();
    f.auth
        .link_subject(&first_poll, 1, &subject_sig(&first, &approver), NOW)
        .await
        .unwrap();
    // The approver keeps signing on the old head.
    for _ in 0..4 {
        f.auth
            .link_propose(
                &f.session,
                add_answer(&approver, &second, &second_code),
                NOW,
            )
            .await
            .unwrap();
    }
    let status = f
        .auth
        .link_status(&f.session, &second_code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "ended");
    assert_eq!(status["reason"], "roster_kept_changing");
    assert!(
        f.auth
            .link_propose(
                &f.session,
                add_answer(&approver, &second, &second_code),
                NOW
            )
            .await
            .is_err()
    );
    assert_eq!(
        f.auth.link_wait(&second_poll, 0, NOW, None).await.unwrap(),
        LinkWait::Ended
    );
}

/// What every refused anchor leaves (#801 L1 slice c, module docs of `join_link`): the approver
/// reads `ended` for `anchor_refused` with the way out, the request is not approved (so no redeem
/// can ever collect a certificate for it), the host's wait is over and no checkpoint is served
/// for the anchor's pin, and the approver can send nothing more into it.
async fn assert_anchor_refused(
    f: &Fixture,
    status: &Value,
    answer: LinkPropose,
    poll: &str,
    code: &str,
    case: &str,
) {
    assert_eq!(status["state"], "ended", "{case}");
    assert_eq!(status["reason"], "anchor_refused", "{case}");
    assert_eq!(
        status["message"],
        format!(
            "This device is already in your roster, and it can't be trusted again from here. To join it again as a new device, run sudo infraternal up {ORIGIN} --start-over on it."
        ),
        "{case}"
    );
    let read = f
        .auth
        .link_status(&f.session, code, NOW, None)
        .await
        .unwrap();
    assert_eq!(&read, status, "{case}");
    assert!(
        !f.auth.device_join_approved(poll, NOW).await.unwrap(),
        "{case}: the request was approved"
    );
    assert_eq!(
        f.auth.link_wait(poll, 0, NOW, None).await.unwrap(),
        LinkWait::Ended,
        "{case}: the host saw an answer"
    );
    assert!(
        f.auth
            .link_checkpoint(poll, &answer.pin, NOW)
            .await
            .is_err(),
        "{case}: a checkpoint was served"
    );
    assert_eq!(
        &f.auth.link_propose(&f.session, answer, NOW).await.unwrap(),
        status,
        "{case}: the ended request took another answer"
    );
}

/// An interrupted enrollment (#801): the host's change committed, but it never redeemed, so the
/// server has no row for it; it starts again with the same offer and the approver answers with
/// the anchor alone. Nothing ties that anchor to the host that owns the record, so it is refused
/// as [`assert_anchor_refused`] says, and the relay frees its approver's place: with the first
/// request's committed relay still held, seven more taps fill the person's eight. An answer that
/// mixes the two shapes, or names a proposal tag without a proposal, is refused as invalid.
#[tokio::test]
async fn an_anchor_after_an_interrupted_enrollment_is_refused_and_frees_its_place() {
    let (mut f, mut approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    f.auth
        .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
        .await
        .unwrap();
    let LinkWait::Committed { change } = f.auth.link_wait(&poll, 1, NOW, None).await.unwrap()
    else {
        panic!("no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());

    // The same host starts again, after it lost the commit and before it redeemed.
    let again = Host {
        secret: JoinSecret::random().unwrap(),
        ..host
    };
    let (poll, code) = start(&f, &again, true).await;
    tap(&mut f, &code).await.unwrap();
    let anchor = anchor_answer(&approver, &again, &code);
    let mixed = LinkPropose {
        tag_anchor: anchor.tag_anchor.clone(),
        ..add_answer(&approver, &Host::new("build-03"), &code)
    };
    assert!(matches!(
        f.auth.link_propose(&f.session, mixed, NOW).await,
        Err(Error::Invalid)
    ));
    let approver_tag = LinkPropose {
        tag_approver: anchor.tag_anchor.clone(),
        tag_anchor: None,
        ..anchor_answer(&approver, &again, &code)
    };
    assert!(matches!(
        f.auth.link_propose(&f.session, approver_tag, NOW).await,
        Err(Error::Invalid)
    ));
    let status = f.auth.link_propose(&f.session, anchor, NOW).await.unwrap();
    let anchor = anchor_answer(&approver, &again, &code);
    assert_anchor_refused(&f, &status, anchor, &poll, &code, "interrupted").await;

    tap_more(&mut f, super::join_link::MAX_RELAYS_PER_APPROVER - 1)
        .await
        .unwrap();
    let last = Host::new("build-last");
    let last_code = start_from(&f, &last, 200).await;
    assert!(matches!(
        tap(&mut f, &last_code).await,
        Err(Error::Throttled)
    ));
}

/// An anchor refusal is final even when its relay is gone (#801): the relay table
/// lives in memory and can evict it while the request row is still pending. The host's wait
/// reads the refusal kept on the row and is over at once, before anyone taps again. A new tap
/// reads it too: the approver's next answer, a proposal now, gets the same
/// refusal and way out, the host's wait is over, no checkpoint is cached or served for the
/// proposal's pin, and the request is never approved. A request that was never refused taps,
/// answers and commits as before.
#[tokio::test]
async fn an_anchor_refusal_outlasts_its_relay() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    let refused = f
        .auth
        .link_propose(&f.session, anchor_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    assert_eq!(refused["reason"], "anchor_refused");

    f.auth.link_evict_for_test(&code).await;
    assert_eq!(
        f.auth.link_wait(&poll, 0, NOW, None).await.unwrap(),
        LinkWait::Ended
    );
    tap(&mut f, &code).await.unwrap();
    let proposal = add_answer(&approver, &host, &code);
    let pin = proposal.pin.clone();
    let again = f
        .auth
        .link_propose(&f.session, proposal, NOW)
        .await
        .unwrap();
    assert_eq!(again["state"], "ended");
    assert_eq!(again["reason"], "anchor_refused");
    assert_eq!(again["message"], refused["message"]);
    assert_eq!(
        f.auth
            .link_status(&f.session, &code, NOW, None)
            .await
            .unwrap(),
        again
    );
    assert_eq!(
        f.auth.link_wait(&poll, 0, NOW, None).await.unwrap(),
        LinkWait::Ended
    );
    let pin_bytes = B64.decode(&pin).unwrap();
    let keeper = f.auth.join_keeper.get().unwrap();
    assert!(
        keeper
            .cached_checkpoint(&Pin::from_bytes(&pin_bytes).unwrap())
            .is_none()
    );
    assert!(f.auth.link_checkpoint(&poll, &pin, NOW).await.is_err());
    assert!(!f.auth.device_join_approved(&poll, NOW).await.unwrap());

    // Another request, never refused, is unaffected by the first one's mark.
    let other = Host::new("build-02");
    let (other_poll, other_code) = start(&f, &other, true).await;
    assert_eq!(
        f.auth.link_wait(&other_poll, 0, NOW, None).await.unwrap(),
        LinkWait::Pending
    );
    tap(&mut f, &other_code).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &other, &other_code), NOW)
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .link_subject(&other_poll, 1, &subject_sig(&other, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
}

/// A tap that read its request row before an anchor refusal landed still ends refused (#801).
/// The tap reads the row, the refusal ends and releases the relay, a full table evicts it, and
/// only then does the tap take the relay lock: the relay it admits starts ended, because the
/// refusal is read again under that lock. The person reads the refusal, their next answer gets
/// it too, the host's wait is over, no checkpoint is cached or served and nothing is approved.
#[tokio::test]
async fn a_tap_racing_an_anchor_refusal_never_revives_the_request() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();

    // The second tap reads the row now and stops before the relay lock.
    f.auth.device_inspect(&f.session, &code, NOW).await.unwrap();
    let ceremony = f
        .auth
        .device_approve_start(&f.session, &code, NOW)
        .await
        .unwrap();
    let proof = f.software.login(&ceremony, ORIGIN, true);
    let pause = std::sync::Arc::new(crate::auth::RecoveryPause::default());
    *f.auth.link_bind_pause.lock().await = Some(pause.clone());
    let racing = {
        let (auth, session, code) = (f.auth.clone(), f.session.clone(), code.clone());
        let ceremony = str_field(&ceremony, "ceremony").to_owned();
        tokio::spawn(async move {
            auth.device_approve_finish(&session, code.as_str(), &ceremony, proof, NOW)
                .await
        })
    };
    pause.verified.notified().await;

    let refused = f
        .auth
        .link_propose(&f.session, anchor_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    assert_eq!(refused["reason"], "anchor_refused");
    f.auth.link_evict_for_test(&code).await;
    pause.resume.notify_one();
    racing.await.unwrap().unwrap();

    assert_eq!(
        f.auth
            .link_status(&f.session, &code, NOW, None)
            .await
            .unwrap(),
        refused
    );
    let proposal = add_answer(&approver, &host, &code);
    let pin = proposal.pin.clone();
    assert_eq!(
        f.auth
            .link_propose(&f.session, proposal, NOW)
            .await
            .unwrap(),
        refused
    );
    assert_eq!(
        f.auth.link_wait(&poll, 0, NOW, None).await.unwrap(),
        LinkWait::Ended
    );
    let keeper = f.auth.join_keeper.get().unwrap();
    let pin_bytes = B64.decode(&pin).unwrap();
    assert!(
        keeper
            .cached_checkpoint(&Pin::from_bytes(&pin_bytes).unwrap())
            .is_none()
    );
    assert!(f.auth.link_checkpoint(&poll, &pin, NOW).await.is_err());
    assert!(!f.auth.device_join_approved(&poll, NOW).await.unwrap());
}

/// An anchor refusal is on the row before its relay lock is free (#801). The refusal stops at
/// the first moment a full table could evict its released relay; the relay is evicted and the
/// person taps again then. The new relay must start ended: a refusal written only after the
/// lock went would let that tap admit an approvable relay.
#[tokio::test]
async fn an_anchor_refusal_is_kept_before_its_relay_can_go() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();

    let pause = std::sync::Arc::new(crate::auth::RecoveryPause::default());
    *f.auth.link_refuse_pause.lock().await = Some(pause.clone());
    let refusing = {
        let (auth, session) = (f.auth.clone(), f.session.clone());
        let answer = anchor_answer(&approver, &host, &code);
        tokio::spawn(async move { auth.link_propose(&session, answer, NOW).await })
    };
    pause.verified.notified().await;
    f.auth.link_evict_for_test(&code).await;
    tap(&mut f, &code).await.unwrap();
    let read = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(read["state"], "ended");
    assert_eq!(read["reason"], "anchor_refused");
    pause.resume.notify_one();
    let refused = refusing.await.unwrap().unwrap();
    assert_eq!(read, refused);
    assert_eq!(
        f.auth.link_wait(&poll, 0, NOW, None).await.unwrap(),
        LinkWait::Ended
    );
    assert!(!f.auth.device_join_approved(&poll, NOW).await.unwrap());
}

/// The refusal kept on the row wins over any relay (#801): should a relay for a refused request
/// ever be approvable again, its next answer is refused before any keeper work, the host's wait
/// is over, no checkpoint is cached or served, and an approval asked for it is refused.
#[tokio::test]
async fn a_kept_refusal_wins_over_a_live_relay() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    f.auth
        .link_propose(&f.session, anchor_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    f.auth.link_revive_for_test(&code).await;

    let proposal = add_answer(&approver, &host, &code);
    let pin = proposal.pin.clone();
    assert!(matches!(
        f.auth.link_propose(&f.session, proposal, NOW).await,
        Err(Error::Denied)
    ));
    let keeper = f.auth.join_keeper.get().unwrap();
    let pin_bytes = B64.decode(&pin).unwrap();
    assert!(
        keeper
            .cached_checkpoint(&Pin::from_bytes(&pin_bytes).unwrap())
            .is_none()
    );
    assert!(f.auth.link_checkpoint(&poll, &pin, NOW).await.is_err());
    assert_eq!(
        f.auth.link_wait(&poll, 0, NOW, None).await.unwrap(),
        LinkWait::Ended
    );
    assert!(matches!(
        f.auth.link_approve_for_test(&code, NOW).await,
        Err(Error::Denied)
    ));
    assert!(!f.auth.device_join_approved(&poll, NOW).await.unwrap());
}

/// Commit `op` on the server's keeper as the approver's admin, with `subject`'s possession
/// proof when the operation needs one, and add the change to the approver's view.
async fn commit(
    f: &Fixture,
    approver: &mut Approver,
    op: Operation,
    subject: Option<&infraternal_sig::SecretKey>,
) {
    let subject_sig =
        subject.map(|key| prove_possession(&approver.genesis_pin.deployment, &op, key).unwrap());
    let delta =
        infraternal_roster::propose(&approver.view(), op, &approver.admin, subject_sig).unwrap();
    let keeper = f.auth.join_keeper.get().unwrap();
    let LinkOrder::Committed(change) = keeper.order_fixture_change(delta).await else {
        panic!("the keeper did not commit the fixture change");
    };
    approver.changes.push(change);
}

/// The anchor-only answer for `host`'s request `code`, on the approver's current head.
fn anchor_answer(approver: &Approver, host: &Host, code: &str) -> LinkPropose {
    let pin = approver.pin();
    let tag = join_link::tag_anchor(
        &host.secret,
        &join_link::offer_digest(&host.offer.to_bytes()),
        &pin,
        &approver.genesis_pin.digest,
        &origin_digest(),
    );
    LinkPropose {
        code: code.to_owned(),
        proposal: None,
        tag_approver: None,
        tag_anchor: Some(B64.encode(tag)),
        pin: B64.encode(pin.to_bytes()),
        genesis_digest: B64.encode(approver.genesis_pin.digest.0),
    }
}

/// Redeem the approved join of the request whose poll token is `poll` through the server's own
/// redeem, as the host's `up` does once its link join committed, and say whether it was issued.
/// The redeem makes the host's server row; it refuses an approval for a host that had one.
async fn redeem(f: &Fixture, poll: &str) -> bool {
    let material = crate::ca::tests::test_material();
    let source = std::sync::Arc::new(crate::ca_memory::MemoryCaSource::cold_start_with_https(
        material.issuer().clone(),
        material.issuer().clone(),
    ));
    let endpoint = crate::remote_http::EnrollmentEndpoint {
        ca_der: material.issuer().to_der().unwrap(),
        endpoint: Some("127.0.0.1:4443".parse().unwrap()),
        server_name: "localhost".into(),
    };
    let issuer = crate::remote_http::InvitationIssuer::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        crate::remote_http::EnrollmentService { source, endpoint },
    );
    let approval = f.auth.approved_device_join(poll, NOW).await.unwrap();
    issuer
        .issue_approved_machine_join(poll, approval, NOW)
        .await
        .is_ok()
}

/// The way out the refusal names works when followed (D545, #801), on both paths it leads to.
/// Interrupted (no server row): `up <address> --start-over` retires the pending join and makes a
/// new installation ID and new keys under the same name. Enrolled (a server row): `up` refuses
/// `--start-over` on the installed device and prints its next step, uninstall then `up`, which
/// makes the new ID and keys (slice a proves both device sides: its start-over tests and
/// `start_over_on_an_installed_device_names_the_uninstall` with
/// `uninstall_then_up_joins_again_as_a_new_device`). Either way the server then sees a fresh
/// offer, whose link join commits, is approved and redeems through the server's own redeem,
/// which makes its server row. The old record stays in the roster, harmless, since its key went
/// with the old install (its cleanup is #1008), and the old server row is left as it was. The
/// fresh device is new to the server, so it never reads `rejoined`.
#[tokio::test]
async fn the_way_out_of_a_refused_anchor_joins_the_device_again() {
    for enrolled in [false, true] {
        let (mut f, mut approver) = keeper_fixture().await;
        let host = Host::new("build-01");
        let add = Operation::AddMachine(record(&approver, &host));
        commit(&f, &mut approver, add, Some(&host.key)).await;
        if enrolled {
            enroll(&f, &host, false).await;
        }
        let host = Host {
            secret: JoinSecret::random().unwrap(),
            ..host
        };
        let (poll, code) = start(&f, &host, true).await;
        tap(&mut f, &code).await.unwrap();
        let status = f
            .auth
            .link_propose(&f.session, anchor_answer(&approver, &host, &code), NOW)
            .await
            .unwrap();
        assert_eq!(status["reason"], "anchor_refused", "enrolled {enrolled}");
        assert!(!f.auth.device_join_approved(&poll, NOW).await.unwrap());

        // The printed step on the device: `up --start-over` when its join was interrupted, and
        // on an enrolled one, the uninstall then `up` that `up --start-over` names there. Both
        // end in a new installation ID and new keys, under the same name.
        let fresh = Host::new(&host.name);
        let (poll, code) = start(&f, &fresh, true).await;
        tap(&mut f, &code).await.unwrap();
        f.auth
            .link_propose(&f.session, add_answer(&approver, &fresh, &code), NOW)
            .await
            .unwrap();
        assert_eq!(
            f.auth
                .link_subject(&poll, 1, &subject_sig(&fresh, &approver), NOW)
                .await
                .unwrap(),
            LinkSubjectReply::Committed,
            "enrolled {enrolled}"
        );
        assert!(f.auth.device_join_approved(&poll, NOW).await.unwrap());
        let status = f
            .auth
            .link_status(&f.session, &code, NOW, None)
            .await
            .unwrap();
        assert_eq!(status["state"], "committed");
        assert!(status.get("rejoined").is_none(), "{status}");
        assert!(
            host.offer.is_live_in(&approver.view()),
            "the old record went"
        );
        assert!(
            redeem(&f, &poll).await,
            "enrolled {enrolled}: the redeem was refused"
        );
        for (id, rows) in [(fresh.id, 1), (host.id, i64::from(enrolled))] {
            let held: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM remote_hosts WHERE id=?")
                .bind(id.as_bytes().as_slice())
                .fetch_one(&f.auth.pool)
                .await
                .unwrap();
            assert_eq!(held, rows, "enrolled {enrolled}");
        }
    }
}

/// An anchor is refused whatever the roster holds for its offer (#801): no record, a retired
/// one, one whose keys were replaced, or a live one equal to the offer. Before, the server
/// approved an anchor for a live equal record; that check proved what the record says, never
/// who sent the request. Each case ends as [`assert_anchor_refused`] says.
#[tokio::test]
async fn an_anchor_is_refused_whatever_the_roster_holds() {
    for state in ["no record", "retired", "superseded", "live and equal"] {
        let (mut f, mut approver) = keeper_fixture().await;
        let host = Host::new("build-01");
        if state != "no record" {
            let add = Operation::AddMachine(record(&approver, &host));
            commit(&f, &mut approver, add, Some(&host.key)).await;
        }
        match state {
            "retired" => {
                commit(
                    &f,
                    &mut approver,
                    Operation::RemoveMachine(host.offer.installation_id),
                    None,
                )
                .await;
            }
            "superseded" => {
                let mut renewed = Host::new("build-01");
                renewed.offer.installation_id = host.offer.installation_id;
                commit(
                    &f,
                    &mut approver,
                    Operation::ReplaceMachineKey(renewed.offer.replacement()),
                    Some(&renewed.key),
                )
                .await;
            }
            _ => {}
        }
        // The host starts again with its old offer and a new secret.
        let host = Host {
            secret: JoinSecret::random().unwrap(),
            ..host
        };
        let (poll, code) = start(&f, &host, true).await;
        tap(&mut f, &code).await.unwrap();
        let status = f
            .auth
            .link_propose(&f.session, anchor_answer(&approver, &host, &code), NOW)
            .await
            .unwrap();
        let anchor = anchor_answer(&approver, &host, &code);
        assert_anchor_refused(&f, &status, anchor, &poll, &code, state).await;
    }
}

/// Only the session that tapped may answer or read the status, and a poll token that is not a
/// join link's sees nothing.
#[tokio::test]
async fn only_the_tapping_session_answers() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (_, code) = start(&f, &host, true).await;
    // No tap yet: no relay to answer into.
    assert!(
        f.auth
            .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
            .await
            .is_err()
    );
    tap(&mut f, &code).await.unwrap();
    let stranger = "x".repeat(43);
    assert!(
        f.auth
            .link_propose(&stranger, add_answer(&approver, &host, &code), NOW)
            .await
            .is_err()
    );
    assert!(
        f.auth
            .link_status(&stranger, &code, NOW, None)
            .await
            .is_err()
    );
    assert!(
        f.auth
            .link_wait(&"y".repeat(43), 0, NOW, None)
            .await
            .is_err()
    );
}

/// Two hosts approved on the same head: the first commits, so the second's proposal is stale
/// when its host signs at `signed`. Returns the second host's poll token and code.
async fn second_goes_stale(
    f: &mut Fixture,
    approver: &Approver,
    signed: i64,
) -> (Host, String, String) {
    let first = Host::new("build-01");
    let second = Host::new("build-02");
    let (first_poll, first_code) = start(f, &first, true).await;
    let (second_poll, second_code) = start(f, &second, true).await;
    tap(f, &first_code).await.unwrap();
    tap(f, &second_code).await.unwrap();
    for (host, code) in [(&first, &first_code), (&second, &second_code)] {
        f.auth
            .link_propose(&f.session, add_answer(approver, host, code), NOW)
            .await
            .unwrap();
    }
    f.auth
        .link_subject(&first_poll, 1, &subject_sig(&first, approver), NOW)
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .link_subject(&second_poll, 1, &subject_sig(&second, approver), signed)
            .await
            .unwrap(),
        LinkSubjectReply::Stale
    );
    (second, second_poll, second_code)
}

/// A stale signature right before the deadline does not keep the request alive: once the
/// request's own 10 minutes are over, the host's wait and the approver's re-sign are both
/// refused. Before, every signature granted the relay 10 more minutes, so a re-sign could
/// commit a change for a request whose row was already gone, and the host could never redeem.
#[tokio::test]
async fn a_stale_signature_does_not_outlive_the_request() {
    let (mut f, approver) = keeper_fixture().await;
    let deadline = NOW + 600;
    let (second, poll, code) = second_goes_stale(&mut f, &approver, deadline - 5).await;
    assert!(f.auth.link_wait(&poll, 1, deadline - 1, None).await.is_ok());
    assert!(matches!(
        f.auth.link_wait(&poll, 1, deadline + 1, None).await,
        Err(Error::Denied)
    ));
    assert!(
        f.auth
            .link_propose(
                &f.session,
                add_answer(&approver, &second, &code),
                deadline + 1
            )
            .await
            .is_err()
    );
}

/// A committed relay answers for exactly the 10-minute grace after the commit, not twice that.
#[tokio::test]
async fn a_committed_relay_answers_for_the_grace_once() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    let committed = NOW + 10;
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), committed)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    assert!(matches!(
        f.auth.link_wait(&poll, 1, committed + 599, None).await,
        Ok(LinkWait::Committed { .. })
    ));
    assert!(matches!(
        f.auth.link_wait(&poll, 1, committed + 601, None).await,
        Err(Error::Denied)
    ));
}

/// A host's live server row, as an earlier enrollment left it; `revoked` marks it revoked.
async fn enroll(f: &Fixture, host: &Host, revoked: bool) {
    sqlx::query(
        "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved,hostname,revoked_at) \
         VALUES(?,?,'rootless',1000,1,1,?,?)",
    )
    .bind(host.id.as_bytes().as_slice())
    .bind(&f.user)
    .bind(&host.name)
    .bind(revoked.then_some(2_i64))
    .execute(&f.auth.pool)
    .await
    .unwrap();
}

/// Tap `count` more requests from new hosts, each from its own network under the per-source
/// start caps, and say whether the last tap was let in.
async fn tap_more(f: &mut Fixture, count: usize) -> Result<()> {
    let mut last = Ok(());
    for n in 0..count {
        let other = Host::new(&format!("build-{n:02}x"));
        let other_code = start_from(f, &other, u8::try_from(n).unwrap()).await;
        last = tap(f, &other_code).await;
    }
    last
}

/// A host the server already has a row for, live or revoked, but no roster record (one that
/// predates the roster, §9) re-joins with `AddMachine` on its own possession proof. The change
/// commits and the approver reads `committed`; the old row is neither touched nor vouched for,
/// and since a redeem never collects a certificate over an existing row, the relay is released
/// for its approver at the commit: eight more taps still fit, the ninth does not (#801).
#[tokio::test]
async fn a_host_with_a_server_row_joins_the_roster_and_frees_its_place() {
    for revoked in [false, true] {
        let (mut f, approver) = keeper_fixture().await;
        let host = Host::new("build-01");
        enroll(&f, &host, revoked).await;
        let (poll, code) = start(&f, &host, true).await;
        tap(&mut f, &code).await.unwrap();
        f.auth
            .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
            .await
            .unwrap();
        assert_eq!(
            f.auth
                .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
                .await
                .unwrap(),
            LinkSubjectReply::Committed,
            "revoked {revoked}"
        );
        for _ in 0..2 {
            let status = f
                .auth
                .link_status(&f.session, &code, NOW, None)
                .await
                .unwrap();
            assert_eq!(status["state"], "committed", "revoked {revoked}");
            assert_eq!(status["rejoined"], true, "revoked {revoked}");
        }
        assert!(matches!(
            f.auth.link_wait(&poll, 1, NOW, None).await,
            Ok(LinkWait::Committed { .. })
        ));
        tap_more(&mut f, super::join_link::MAX_RELAYS_PER_APPROVER)
            .await
            .unwrap();
        let last = Host::new("build-last");
        let last_code = start_from(&f, &last, 200).await;
        assert!(matches!(
            tap(&mut f, &last_code).await,
            Err(Error::Throttled)
        ));
    }
}

/// A host already in the roster, reinstalled with new keys: the same installation ID, name, mode
/// and uid, as [`HostOffer::new`] makes it.
fn reinstalled(host: &Host) -> Host {
    let key = infraternal_sig::SecretKey::generate().unwrap();
    let offer = HostOffer::new(
        InstallationId(*host.id.as_bytes()),
        CompositeKey::from_public(key.public_key()),
        Some(rand::random::<[u8; 32]>()),
        InstallMode::User,
        Some(1000),
        host.name.clone(),
    )
    .unwrap();
    Host {
        secret: JoinSecret::random().unwrap(),
        key,
        offer,
        id: host.id,
        name: host.name.clone(),
    }
}

/// A key replacement for a host the server has a row for frees its approver's place, since no
/// redeem can come, but it is no §9 re-join: the page reads `committed` with no `rejoined`
/// (#801). The host joined the roster by link first; its server row is from that enrollment.
#[tokio::test]
async fn a_key_replacement_frees_its_place_but_is_no_rejoin() {
    let (mut f, mut approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    let LinkWait::Committed { change } = f.auth.link_wait(&poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the host saw no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());
    enroll(&f, &host, false).await;

    let again = reinstalled(&host);
    let view = approver.view();
    assert_eq!(
        join_link::which_operation(&view, &again.offer),
        join_link::JoinOperation::Replace
    );
    let (poll, code) = start(&f, &again, true).await;
    tap(&mut f, &code).await.unwrap();
    let pin = Checkpoint::encode(&view).1;
    let operation = Operation::ReplaceMachineKey(again.offer.replacement());
    let proposal = join_link::propose_join(&view, operation.clone(), &approver.admin).unwrap();
    let tag = join_link::tag_approver(
        &again.secret,
        &join_link::offer_digest(&again.offer.to_bytes()),
        &pin,
        &approver.genesis_pin.digest,
        &proposal.id(),
        &origin_digest(),
    );
    let answer = LinkPropose {
        code: code.clone(),
        proposal: Some(B64.encode(proposal.to_bytes())),
        tag_approver: Some(B64.encode(tag)),
        tag_anchor: None,
        pin: B64.encode(pin.to_bytes()),
        genesis_digest: B64.encode(approver.genesis_pin.digest.0),
    };
    f.auth.link_propose(&f.session, answer, NOW).await.unwrap();
    let proof = prove_possession(&approver.genesis_pin.deployment, &operation, &again.key).unwrap();
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &B64.encode(&proof.0[..]), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    let status = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "committed");
    assert!(status.get("rejoined").is_none(), "{status}");
    // The first join's relay still holds one place (its redeem may come); the replacement holds
    // none, so seven more taps fit and the eighth does not.
    tap_more(&mut f, super::join_link::MAX_RELAYS_PER_APPROVER - 1)
        .await
        .unwrap();
    let last = Host::new("build-last");
    let last_code = start_from(&f, &last, 200).await;
    assert!(matches!(
        tap(&mut f, &last_code).await,
        Err(Error::Throttled)
    ));
}

/// A copied offer (#801): someone who read a host's offer (its ID, name and public key) starts a
/// request with it and their own secret, and asks for the anchor alone, whether or not the
/// server holds a live row for that host. Before, an anchor for a live equal record was
/// approved, and with no row yet the copier could redeem first with an enrollment key of their
/// own. Now it is refused as [`assert_anchor_refused`] says, and nothing is approved to redeem.
/// The copier can't take the proposal path either: its possession proof needs the host's key.
#[tokio::test]
async fn an_anchor_for_a_copied_offer_is_refused() {
    for enrolled in [false, true] {
        let (mut f, mut approver) = keeper_fixture().await;
        let host = Host::new("build-01");
        let add = Operation::AddMachine(record(&approver, &host));
        commit(&f, &mut approver, add, Some(&host.key)).await;
        if enrolled {
            enroll(&f, &host, false).await;
        }
        let copier = Host {
            secret: JoinSecret::random().unwrap(),
            key: infraternal_sig::SecretKey::generate().unwrap(),
            offer: host.offer.clone(),
            id: host.id,
            name: host.name.clone(),
        };
        let (poll, code) = start(&f, &copier, true).await;
        tap(&mut f, &code).await.unwrap();
        let status = f
            .auth
            .link_propose(&f.session, anchor_answer(&approver, &copier, &code), NOW)
            .await
            .unwrap();
        let case = format!("enrolled {enrolled}");
        let anchor = anchor_answer(&approver, &copier, &code);
        assert_anchor_refused(&f, &status, anchor, &poll, &code, &case).await;
    }
}

/// A proposal is ordered only for the request whose offer it carries (#801).
/// An approver who also holds a poll token sends another host's proposal, with that host's
/// proof, on this request; or a proposal for this installation ID with other keys. The keeper
/// refuses both under its lock, nothing commits, the request ends and stays unapproved.
#[tokio::test]
async fn a_proposal_for_another_offer_is_refused() {
    for case in ["another host", "other keys"] {
        let (mut f, approver) = keeper_fixture().await;
        let host = Host::new("build-01");
        let mut other = Host::new("build-02");
        if case == "other keys" {
            other.id = host.id;
            other.offer.installation_id = host.offer.installation_id;
        }
        let (poll, code) = start(&f, &host, true).await;
        tap(&mut f, &code).await.unwrap();
        f.auth
            .link_propose(&f.session, add_answer(&approver, &other, &code), NOW)
            .await
            .unwrap();
        assert_eq!(
            f.auth
                .link_subject(&poll, 1, &subject_sig(&other, &approver), NOW)
                .await
                .unwrap(),
            LinkSubjectReply::Refused,
            "{case}"
        );
        let status = f
            .auth
            .link_status(&f.session, &code, NOW, None)
            .await
            .unwrap();
        assert_eq!(status["state"], "ended", "{case}");
        assert_eq!(status["reason"], "refused", "{case}");
        assert!(!f.auth.device_join_approved(&poll, NOW).await.unwrap());
        // The same roster head still takes this host's own proposal, on a new request: nothing
        // was ordered.
        assert!(!other.offer.is_live_in(&approver.view()), "{case}");
        let again = Host {
            secret: JoinSecret::random().unwrap(),
            ..host
        };
        let (poll, code) = start(&f, &again, true).await;
        tap(&mut f, &code).await.unwrap();
        f.auth
            .link_propose(&f.session, add_answer(&approver, &again, &code), NOW)
            .await
            .unwrap();
        assert_eq!(
            f.auth
                .link_subject(&poll, 1, &subject_sig(&again, &approver), NOW)
                .await
                .unwrap(),
            LinkSubjectReply::Committed,
            "{case}"
        );
    }
}

/// Two proofs for one answer at once (a host retrying): the answer is ordered once, and both
/// read `committed`, never a stale or refused retry that lost a race with the commit (#801).
#[tokio::test]
async fn two_proofs_for_one_answer_order_it_once() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    let sig = subject_sig(&host, &approver);
    let (first, second) = tokio::join!(
        f.auth.link_subject(&poll, 1, &sig, NOW),
        f.auth.link_subject(&poll, 1, &sig, NOW)
    );
    assert_eq!(first.unwrap(), LinkSubjectReply::Committed);
    assert_eq!(second.unwrap(), LinkSubjectReply::Committed);
    assert!(matches!(
        f.auth.link_wait(&poll, 1, NOW, None).await.unwrap(),
        LinkWait::Committed { .. }
    ));
    assert!(f.auth.device_join_approved(&poll, NOW).await.unwrap());
}

/// A retried proof reads what became of its own answer (#801): a proof for answer 1 went stale,
/// the approver re-signed (answer 2 now waits for the host), and the host's retry of its first
/// proof reads `stale` again, never `refused`, which would tell it its request is over.
#[tokio::test]
async fn a_retried_proof_after_a_resign_reads_its_own_outcome() {
    let (mut f, mut approver) = keeper_fixture().await;
    let first = Host::new("build-01");
    let second = Host::new("build-02");
    let (first_poll, first_code) = start(&f, &first, true).await;
    let (poll, code) = start(&f, &second, true).await;
    tap(&mut f, &first_code).await.unwrap();
    tap(&mut f, &code).await.unwrap();
    for (host, code) in [(&first, &first_code), (&second, &code)] {
        f.auth
            .link_propose(&f.session, add_answer(&approver, host, code), NOW)
            .await
            .unwrap();
    }
    f.auth
        .link_subject(&first_poll, 1, &subject_sig(&first, &approver), NOW)
        .await
        .unwrap();
    let stale_sig = subject_sig(&second, &approver);
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &stale_sig, NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Stale
    );
    let LinkWait::Committed { change } = f.auth.link_wait(&first_poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the first host saw no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());
    let status = f
        .auth
        .link_propose(&f.session, add_answer(&approver, &second, &code), NOW)
        .await
        .unwrap();
    assert_eq!(status["state"], "waiting_host");
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &stale_sig, NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Stale
    );
    assert_eq!(
        f.auth
            .link_subject(&poll, 2, &subject_sig(&second, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
}

/// Each decided answer keeps its own outcome, not only the latest (#801): answers 1 and 2 of
/// one request both went stale at the keeper and answer 3 waits for the host. A late retry of
/// proof 1 reads `stale`, never `refused` (what the waiting answer would say) or answer 2's
/// outcome, and once answer 3 commits, the retries of proofs 1 and 2 still read `stale`, never
/// the newer answer's `committed`.
#[tokio::test]
async fn every_decided_answer_keeps_its_own_outcome() {
    let (mut f, mut approver) = keeper_fixture().await;
    let first = Host::new("build-01");
    let second = Host::new("build-02");
    let third = Host::new("build-03");
    let (first_poll, first_code) = start(&f, &first, true).await;
    let (poll, code) = start(&f, &second, true).await;
    let reply = f
        .auth
        .device_join_start(
            &third.name,
            third.request(),
            Some(&third.link()),
            std::net::IpAddr::from([10, 0, 3, 1]),
            NOW,
        )
        .await
        .unwrap();
    let (third_poll, third_code) = (
        str_field(&reply, "poll_token").to_owned(),
        str_field(&reply, "user_code").to_owned(),
    );
    for code in [&first_code, &code, &third_code] {
        tap(&mut f, code).await.unwrap();
    }
    for (host, code) in [(&first, &first_code), (&second, &code)] {
        f.auth
            .link_propose(&f.session, add_answer(&approver, host, code), NOW)
            .await
            .unwrap();
    }
    let sig = subject_sig(&second, &approver);
    // Answer 1: the first host's proposal went in with it, on the same head.
    assert_eq!(
        f.auth
            .link_subject(&first_poll, 1, &subject_sig(&first, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    let LinkWait::Committed { change } = f.auth.link_wait(&first_poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the first host saw no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());
    assert_eq!(
        f.auth.link_subject(&poll, 1, &sig, NOW).await.unwrap(),
        LinkSubjectReply::Stale
    );
    // Answer 2, on the new head; the third host commits before its proof, moving the head.
    let status = f
        .auth
        .link_propose(&f.session, add_answer(&approver, &second, &code), NOW)
        .await
        .unwrap();
    assert_eq!(status["state"], "waiting_host");
    f.auth
        .link_propose(&f.session, add_answer(&approver, &third, &third_code), NOW)
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .link_subject(&third_poll, 1, &subject_sig(&third, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    let LinkWait::Committed { change } = f.auth.link_wait(&third_poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the third host saw no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());
    assert_eq!(
        f.auth.link_subject(&poll, 2, &sig, NOW).await.unwrap(),
        LinkSubjectReply::Stale
    );
    // Answer 3 waits for the host; the late retries read their own outcomes.
    let status = f
        .auth
        .link_propose(&f.session, add_answer(&approver, &second, &code), NOW)
        .await
        .unwrap();
    assert_eq!(status["state"], "waiting_host");
    for seq in [1, 2] {
        assert_eq!(
            f.auth.link_subject(&poll, seq, &sig, NOW).await.unwrap(),
            LinkSubjectReply::Stale,
            "answer {seq} while answer 3 waits"
        );
    }
    assert_eq!(
        f.auth.link_subject(&poll, 3, &sig, NOW).await.unwrap(),
        LinkSubjectReply::Committed
    );
    for seq in [1, 2] {
        assert_eq!(
            f.auth.link_subject(&poll, seq, &sig, NOW).await.unwrap(),
            LinkSubjectReply::Stale,
            "answer {seq} after answer 3 committed"
        );
    }
}

/// A second proof for an answer already with the keeper waits for its outcome in one of the
/// long-poll places every wait shares (#801). With none free it is told `stale` at once, which
/// sends the host back to `link-wait`, instead of waiting outside the cap. The bound below is
/// half of the wait it would otherwise take, a liveness check, not a speed claim.
#[tokio::test]
async fn a_second_proof_with_no_wait_place_free_reads_stale() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    f.auth.link_hold_ordering_for_test(&code, 1).await;
    let _all = f.auth.join_approval_waiters.try_acquire_many(128).unwrap();
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW),
    )
    .await
    .expect("the second proof waited without a place");
    assert_eq!(reply.unwrap(), LinkSubjectReply::Stale);
}

/// A request that ends while the keeper orders its change (#801): the proof came in a second
/// before the deadline, and the keeper answers past it. Until then the host's poll token still
/// finds the request, so its wait reads `pending` and a retried proof is told to keep waiting,
/// never refused. The host's long wait across the deadline then collects the commit the keeper
/// recorded.
#[tokio::test]
async fn a_change_ordered_across_the_deadline_is_still_collected() {
    let (mut f, approver) = keeper_fixture().await;
    let deadline = NOW + 600;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    f.auth.link_hold_ordering_for_test(&code, 1).await;
    let sig = subject_sig(&host, &approver);
    let past = deadline + 5;
    assert_eq!(
        f.auth.link_wait(&poll, 1, past, None).await.unwrap(),
        LinkWait::Pending
    );
    {
        // With no wait place free the retry is answered at once: keep waiting.
        let _all = f.auth.join_approval_waiters.try_acquire_many(128).unwrap();
        assert_eq!(
            f.auth.link_subject(&poll, 1, &sig, past).await.unwrap(),
            LinkSubjectReply::Stale
        );
    }
    let (waited, ordered) = tokio::join!(
        f.auth
            .link_wait(&poll, 1, past, Some(std::time::Duration::from_secs(5))),
        f.auth
            .link_finish_ordering_for_test(&code, 1, &sig, deadline - 1)
    );
    assert_eq!(ordered.unwrap(), LinkSubjectReply::Committed);
    assert!(
        matches!(waited, Ok(LinkWait::Committed { .. })),
        "{waited:?}"
    );
    assert_eq!(
        f.auth.link_subject(&poll, 1, &sig, past).await.unwrap(),
        LinkSubjectReply::Committed
    );
}

/// Once a request is decided its answer is let go: the checkpoint at its pin is no longer
/// served, whether the change committed or the request ended after its last re-sign.
#[tokio::test]
async fn a_decided_request_lets_its_answer_go() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    let answer = add_answer(&approver, &host, &code);
    let pin = answer.pin.clone();
    f.auth.link_propose(&f.session, answer, NOW).await.unwrap();
    assert!(f.auth.link_checkpoint(&poll, &pin, NOW).await.is_ok());
    f.auth
        .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
        .await
        .unwrap();
    assert!(matches!(
        f.auth.link_checkpoint(&poll, &pin, NOW).await,
        Err(Error::Denied)
    ));

    // Ended: the stale host's first answer is gone once its last re-sign was stale too.
    let (mut f, approver) = keeper_fixture().await;
    let (second, poll, code) = second_goes_stale(&mut f, &approver, NOW).await;
    let pin = add_answer(&approver, &second, &code).pin;
    for _ in 0..MAX_RESIGNS {
        f.auth
            .link_propose(&f.session, add_answer(&approver, &second, &code), NOW)
            .await
            .unwrap();
    }
    assert_eq!(
        f.auth.link_wait(&poll, 0, NOW, None).await.unwrap(),
        LinkWait::Ended
    );
    assert!(matches!(
        f.auth.link_checkpoint(&poll, &pin, NOW).await,
        Err(Error::Denied)
    ));
}

/// An answer for a request whose row is gone is refused, and a change that commits after the
/// row went away is not reported as approved: the host could never redeem it.
#[tokio::test]
async fn an_answer_for_a_request_that_is_gone_is_refused() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    // The row goes away after the answer was relayed: the commit is not an approval.
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    sqlx::query("DELETE FROM approvals WHERE token_hash=?")
        .bind(crate::auth::hash(&poll))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await,
        Err(Error::Denied)
    ));

    // The row is gone before the answer: nothing is relayed.
    let other = Host::new("build-02");
    let (poll, code) = start(&f, &other, true).await;
    tap(&mut f, &code).await.unwrap();
    sqlx::query("DELETE FROM approvals WHERE token_hash=?")
        .bind(crate::auth::hash(&poll))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.auth
            .link_propose(&f.session, add_answer(&approver, &other, &code), NOW)
            .await,
        Err(Error::Denied)
    ));
}

/// A host that redeems at once, before its approver's woken status read runs, does not turn
/// that read into a refusal: the approver reads "committed" once, then the relay is gone and
/// the host's own wait sees nothing more to collect.
#[tokio::test]
async fn a_redeemed_host_leaves_its_outcome_for_one_read() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    f.auth
        .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
        .await
        .unwrap();
    f.auth.link_forget(&poll, NOW).await;
    assert_eq!(
        f.auth.link_wait(&poll, 0, NOW, None).await.unwrap(),
        LinkWait::Ended
    );
    let read = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(read["state"], "committed");
    assert!(matches!(
        f.auth.link_status(&f.session, &code, NOW, None).await,
        Err(Error::Denied)
    ));
}

/// An answer nobody may send is refused before the keeper does any work: for a request no one
/// tapped, the head's checkpoint is neither encoded nor cached.
#[tokio::test]
async fn an_answer_nobody_may_send_costs_no_keeper_work() {
    let (f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (_, code) = start(&f, &host, true).await;
    let pin = approver.pin();
    assert!(matches!(
        f.auth
            .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
            .await,
        Err(Error::Denied)
    ));
    assert!(
        f.auth
            .join_keeper
            .get()
            .unwrap()
            .cached_checkpoint(&pin)
            .is_none()
    );
}

/// When the checkpoint at a host's answer was let go because the roster moved on past it,
/// the host is told to keep waiting (409, `LinkStale`), not that its request is over (401), and
/// the approver sees the answer go stale so it can sign again. That answer keeps its own
/// outcome: once the re-signed answer commits, a late proof for the evicted one reads `stale`,
/// never the other answer's commit, and a number never sent is refused (#801).
#[tokio::test]
async fn an_evicted_checkpoint_makes_the_answer_stale_not_the_request_over() {
    let (mut f, mut approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    let answer = add_answer(&approver, &host, &code);
    let pin = answer.pin.clone();
    // The host's proof for the first answer, made now and sent only after the second commits.
    let late = subject_sig(&host, &approver);
    f.auth.link_propose(&f.session, answer, NOW).await.unwrap();
    // Newer heads, each given an answer, push the old checkpoint out of the cache.
    for n in 0..crate::auth::join_link::CHECKPOINT_CACHE {
        let other = Host::new(&format!("other-{n}"));
        let add = Operation::AddMachine(record(&approver, &other));
        commit(&f, &mut approver, add, Some(&other.key)).await;
        let keeper = f.auth.join_keeper.get().unwrap();
        assert_eq!(
            keeper.checkpoint_at(&approver.pin(), None).await.unwrap(),
            crate::auth::join_keys::PinCheck::Head
        );
    }
    assert!(matches!(
        f.auth.link_checkpoint(&poll, &pin, NOW).await,
        Err(Error::LinkStale)
    ));
    let status = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "stale");
    assert_eq!(
        f.auth.link_wait(&poll, 1, NOW, None).await.unwrap(),
        LinkWait::Pending
    );
    // The approver signs again on the head it verified, and the host gets that answer.
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    assert!(matches!(
        f.auth.link_wait(&poll, 1, NOW, None).await.unwrap(),
        LinkWait::Proposal { seq: 2, .. }
    ));
    assert_eq!(
        f.auth
            .link_subject(&poll, 2, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    assert_eq!(
        f.auth.link_subject(&poll, 1, &late, NOW).await.unwrap(),
        LinkSubjectReply::Stale
    );
    assert_eq!(
        f.auth.link_subject(&poll, 3, &late, NOW).await.unwrap(),
        LinkSubjectReply::Refused
    );
}

/// A long poll that outlives its request answers as the request is when the wait ends: a
/// request that expired during the wait is over for the host and for the approver, not live
/// for one more poll.
#[tokio::test]
async fn a_wait_that_outlives_the_request_sees_it_over() {
    let (mut f, _approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (poll, code) = start(&f, &host, true).await;
    let last = NOW + 599;
    let wait = Some(std::time::Duration::from_millis(1_100));
    assert!(matches!(
        f.auth.link_wait(&poll, 0, last, wait).await,
        Err(Error::Denied)
    ));
    tap(&mut f, &code).await.unwrap();
    assert!(matches!(
        f.auth.link_status(&f.session, &code, last, wait).await,
        Err(Error::Denied)
    ));
}

/// The same person tapping again from another session (the first tab closed before it
/// answered) moves the relay to that session, so the new tab can answer and the old one can't.
/// Once an answer is out, another session's tap does not take the request over.
#[tokio::test]
async fn a_second_session_takes_over_only_before_an_answer() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (_, code) = start(&f, &host, true).await;
    tap(&mut f, &code).await.unwrap();
    let first = f.session.clone();
    let login = f.auth.login_start(&f.user, NOW).await.unwrap();
    let proof = f.software.login(&login, ORIGIN, true);
    let second = f
        .auth
        .login_finish(str_field(&login, "ceremony"), proof, "laptop", NOW)
        .await
        .unwrap();
    f.session.clone_from(&second);
    tap(&mut f, &code).await.unwrap();
    assert!(matches!(
        f.auth
            .link_propose(&first, add_answer(&approver, &host, &code), NOW)
            .await,
        Err(Error::Denied)
    ));
    let status = f
        .auth
        .link_propose(&second, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    assert_eq!(status["state"], "waiting_host");
    f.session = first;
    assert!(tap(&mut f, &code).await.is_err());
}

/// Inspect and tap to approve `code` with an explicit `own_device` flag.
async fn tap_with_own_device(f: &mut Fixture, code: &str, own_device: bool) -> Result<()> {
    f.auth.device_inspect(&f.session, code, NOW).await?;
    let start = f.auth.device_approve_start(&f.session, code, NOW).await?;
    let proof = f.software.login(&start, ORIGIN, true);
    f.auth
        .device_approve_finish_with(
            &f.session,
            code,
            str_field(&start, "ceremony"),
            proof,
            crate::auth::devices::ApproveTap {
                signing: crate::auth::devices::JoinSigning::Available,
                own_device,
            },
            NOW,
        )
        .await
}

/// Read the stored `server_settings.server_agent_host_id` column.
async fn server_agent_host_id(auth: &Auth) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT server_agent_host_id FROM server_settings WHERE id=1")
        .fetch_one(&auth.pool)
        .await
        .unwrap()
}

/// Complete a full `AddMachine` join for `host` with the given `own_device` flag and advance
/// `approver` to the committed change.
async fn join_host_with_own_device(
    f: &mut Fixture,
    approver: &mut Approver,
    host: &Host,
    own_device: bool,
) {
    let (poll, code) = start(f, host, true).await;
    tap_with_own_device(f, &code, own_device).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(approver, host, &code), NOW)
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(host, approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    let LinkWait::Committed { change } = f.auth.link_wait(&poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the host saw no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());
}

/// The server owner approving a join with `own_device: true` records `server_agent_host_id` on
/// commit, not before, and a later normal host join leaves that mark untouched (#901).
#[tokio::test]
async fn owner_join_with_own_device_records_server_agent_on_commit() {
    let (mut f, mut approver) = keeper_fixture().await;
    let first = Host::new("srv-01");
    let (poll, code) = start(&f, &first, true).await;
    tap_with_own_device(&mut f, &code, true).await.unwrap();
    assert_eq!(server_agent_host_id(&f.auth).await, None);
    f.auth
        .link_propose(&f.session, add_answer(&approver, &first, &code), NOW)
        .await
        .unwrap();
    assert_eq!(server_agent_host_id(&f.auth).await, None);
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&first, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    let LinkWait::Committed { change } = f.auth.link_wait(&poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the host saw no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());
    assert_eq!(
        server_agent_host_id(&f.auth).await,
        Some(first.id.as_bytes().to_vec())
    );

    let second = Host::new("worker-01");
    join_host_with_own_device(&mut f, &mut approver, &second, false).await;
    assert_eq!(
        server_agent_host_id(&f.auth).await,
        Some(first.id.as_bytes().to_vec())
    );
}

/// A non-owner approver (even an admin who can approve hosts) sending `own_device: true` has the
/// whole approval refused, not silently downgraded (#901).
#[tokio::test]
async fn non_owner_own_device_approval_is_refused() {
    let (mut f, _approver) = keeper_fixture().await;
    sqlx::query("UPDATE users SET owner=0, admin=1 WHERE id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let host = Host::new("srv-01");
    let (_, code) = start(&f, &host, true).await;
    assert!(matches!(
        tap_with_own_device(&mut f, &code, true).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        f.auth.link_status(&f.session, &code, NOW, None).await,
        Err(Error::Denied)
    ));
    assert_eq!(server_agent_host_id(&f.auth).await, None);
    tap_with_own_device(&mut f, &code, false).await.unwrap();
}

/// The server owner can move the `server_agent_host_id` mark to a new host through the same
/// passkey-approved join path, clearing the previous host (#901).
#[tokio::test]
async fn owner_can_move_server_agent_mark_to_a_new_host() {
    let (mut f, mut approver) = keeper_fixture().await;
    let first = Host::new("srv-01");
    let second = Host::new("srv-02");
    join_host_with_own_device(&mut f, &mut approver, &first, true).await;
    assert_eq!(
        server_agent_host_id(&f.auth).await,
        Some(first.id.as_bytes().to_vec())
    );
    join_host_with_own_device(&mut f, &mut approver, &second, true).await;
    assert_eq!(
        server_agent_host_id(&f.auth).await,
        Some(second.id.as_bytes().to_vec())
    );
}

/// The mesh revision, which every mesh reader keys its cached view on.
async fn mesh_revision(auth: &Auth) -> i64 {
    sqlx::query_scalar("SELECT revision FROM mesh_state WHERE singleton=1")
        .fetch_one(&auth.pool)
        .await
        .unwrap()
}

/// Moving the server agent mark tells the mesh at once and moves the mesh revision, so the old
/// server node gives up the role without waiting for the new host to connect (#1116). An
/// approval without the mark tells nothing.
#[tokio::test]
async fn moving_the_server_agent_mark_wakes_the_mesh_and_moves_its_revision() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (mut f, mut approver) = keeper_fixture().await;
    let told = std::sync::Arc::new(AtomicUsize::new(0));
    let counter = told.clone();
    f.auth.on_server_agent_mark(std::sync::Arc::new(move || {
        counter.fetch_add(1, Ordering::AcqRel);
    }));
    let unmarked = mesh_revision(&f.auth).await;
    join_host_with_own_device(&mut f, &mut approver, &Host::new("srv-01"), true).await;
    assert_eq!(told.load(Ordering::Acquire), 1);
    let first = mesh_revision(&f.auth).await;
    assert!(first > unmarked, "{unmarked} -> {first}");
    join_host_with_own_device(&mut f, &mut approver, &Host::new("worker-01"), false).await;
    assert_eq!(told.load(Ordering::Acquire), 1);
    let before_move = mesh_revision(&f.auth).await;
    join_host_with_own_device(&mut f, &mut approver, &Host::new("srv-02"), true).await;
    assert_eq!(told.load(Ordering::Acquire), 2);
    let moved = mesh_revision(&f.auth).await;
    assert!(moved > before_move, "{before_move} -> {moved}");
}

/// A same-session second tap replaces the relay's `own_device` flag, so a first Inbox tap
/// (false) followed by setup's tap (true) still records the host after commit (#901).
#[tokio::test]
async fn a_second_same_session_tap_uses_the_new_own_device_flag() {
    let (mut f, mut approver) = keeper_fixture().await;
    let host = Host::new("srv-01");
    let (poll, code) = start(&f, &host, true).await;
    tap_with_own_device(&mut f, &code, false).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .link_status(&f.session, &code, NOW, None)
            .await
            .unwrap()["state"],
        "waiting_host"
    );
    // A second tap from the same session, now asking to mark the server agent.
    tap_with_own_device(&mut f, &code, true).await.unwrap();
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    let LinkWait::Committed { change } = f.auth.link_wait(&poll, 1, NOW, None).await.unwrap()
    else {
        panic!("the host saw no commit");
    };
    approver.changes.push(B64.decode(change).unwrap());
    assert_eq!(
        server_agent_host_id(&f.auth).await,
        Some(host.id.as_bytes().to_vec())
    );
}

/// The owner approving, as the infraternal agent on this server, a host whose ID has a revoked
/// or someone else's `remote_hosts` row is refused before the roster changes: nothing is added
/// and the previous live mark stays (#901, #1106).
#[tokio::test]
async fn own_device_approval_of_a_revoked_or_foreign_host_is_refused() {
    let (mut f, mut approver) = keeper_fixture().await;
    let first = Host::new("srv-01");
    join_host_with_own_device(&mut f, &mut approver, &first, true).await;
    let old_mark = Some(first.id.as_bytes().to_vec());
    assert_eq!(server_agent_host_id(&f.auth).await, old_mark);
    sqlx::query("INSERT INTO users(id,owner,recovery_hash,username,display_name) VALUES ('other',0,'unused','other','Other')")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    for (case, id, owner, revoked_at) in [
        ("revoked", Uuid::new_v4(), f.user.clone(), Some(2_i64)),
        ("foreign", Uuid::new_v4(), "other".to_owned(), None),
    ] {
        let host = Host::with_id(id, "target");
        sqlx::query(
            "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,revoked_at) \
             VALUES(?,?,'rootless',1000,1,?)",
        )
        .bind(id.as_bytes().as_slice())
        .bind(&owner)
        .bind(revoked_at)
        .execute(&f.auth.pool)
        .await
        .unwrap();
        let (poll, code) = own_device_add(&mut f, &approver, &host).await;
        assert_eq!(
            f.auth
                .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
                .await
                .unwrap(),
            LinkSubjectReply::Refused,
            "{case}"
        );
        assert_unmarked_refusal(&f, &poll, &code, old_mark.clone()).await;
        assert_roster_untouched(&f, &approver).await;
    }
}

/// The server agent mark names the server's own infraternal agent, which runs only as a host,
/// so it never lands on a phone or tablet row (#1106, #1116): an own-device approval whose
/// host ID is the owner's live, approved phone is refused before the roster changes, and the
/// old mark stays.
#[tokio::test]
async fn own_device_approval_of_the_owners_phone_row_is_refused() {
    let (mut f, mut approver) = keeper_fixture().await;
    let first = Host::new("srv-01");
    join_host_with_own_device(&mut f, &mut approver, &first, true).await;
    let old_mark = Some(first.id.as_bytes().to_vec());
    let phone = Host::new("phone");
    sqlx::query(
        "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved) \
         VALUES(?,?,'device',NULL,1,1)",
    )
    .bind(phone.id.as_bytes().as_slice())
    .bind(&f.user)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    let (poll, code) = own_device_add(&mut f, &approver, &phone).await;
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&phone, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Refused
    );
    assert_unmarked_refusal(&f, &poll, &code, old_mark).await;
    assert_roster_untouched(&f, &approver).await;
}

/// Tap `host`'s join request as the owner with `own_device` set and answer it with an
/// `AddMachine` on the approver's view; the host's proof is left to the caller. Returns the
/// request's poll token and code.
async fn own_device_add(f: &mut Fixture, approver: &Approver, host: &Host) -> (String, String) {
    let (poll, code) = start(f, host, true).await;
    tap_with_own_device(f, &code, true).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(approver, host, &code), NOW)
        .await
        .unwrap();
    (poll, code)
}

/// Check that the owner's own-device approval of the request `code` was refused with nothing
/// half-done left behind (#1106): the request row is not approved, so the host can't collect a
/// certificate; the host's wait ends without a commit; the mark is still `mark`; and the
/// approver reads `ended` with `server_agent_unmarked`, never `committed`.
async fn assert_unmarked_refusal(f: &Fixture, poll: &str, code: &str, mark: Option<Vec<u8>>) {
    assert!(!f.auth.device_join_approved(poll, NOW).await.unwrap());
    assert_eq!(
        f.auth.link_wait(poll, 1, NOW, None).await.unwrap(),
        LinkWait::Ended
    );
    assert_eq!(server_agent_host_id(&f.auth).await, mark);
    let status = f
        .auth
        .link_status(&f.session, code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "ended");
    assert_eq!(status["reason"], "server_agent_unmarked");
    assert!(status.get("server_agent_marked").is_none());
}

/// Check that the keeper's head is still the approver's newest view: no change was ordered.
async fn assert_roster_untouched(f: &Fixture, approver: &Approver) {
    let keeper = f.auth.join_keeper.get().unwrap();
    assert_eq!(
        keeper.checkpoint_at(&approver.pin(), None).await.unwrap(),
        crate::auth::join_keys::PinCheck::Head
    );
}

/// Replace the key of `host`, already in the roster, through a join link the owner taps with
/// `own_device` set, and send the host's proof. Returns the request's poll token and code for
/// the caller's reads, and what the proof was told.
async fn replace_key(
    f: &mut Fixture,
    approver: &Approver,
    host: &Host,
) -> (String, String, LinkSubjectReply) {
    let again = reinstalled(host);
    let view = approver.view();
    let (poll, code) = start(f, &again, true).await;
    tap_with_own_device(f, &code, true).await.unwrap();
    let pin = Checkpoint::encode(&view).1;
    let operation = Operation::ReplaceMachineKey(again.offer.replacement());
    let proposal = join_link::propose_join(&view, operation.clone(), &approver.admin).unwrap();
    let tag = join_link::tag_approver(
        &again.secret,
        &join_link::offer_digest(&again.offer.to_bytes()),
        &pin,
        &approver.genesis_pin.digest,
        &proposal.id(),
        &origin_digest(),
    );
    let answer = LinkPropose {
        code: code.clone(),
        proposal: Some(B64.encode(proposal.to_bytes())),
        tag_approver: Some(B64.encode(tag)),
        tag_anchor: None,
        pin: B64.encode(pin.to_bytes()),
        genesis_digest: B64.encode(approver.genesis_pin.digest.0),
    };
    f.auth.link_propose(&f.session, answer, NOW).await.unwrap();
    let proof = prove_possession(&approver.genesis_pin.deployment, &operation, &again.key).unwrap();
    let reply = f
        .auth
        .link_subject(&poll, 1, &B64.encode(&proof.0[..]), NOW)
        .await
        .unwrap();
    (poll, code, reply)
}

/// A key replacement keeps the installation ID, so it never moves the server agent mark. The
/// owner approving one as the infraternal agent on this server, for a host the mark does not
/// name, is refused before the roster changes: the key stays and the mark stays (#901, #1106).
#[tokio::test]
async fn own_device_key_replacement_of_an_unmarked_host_is_refused() {
    let (mut f, mut approver) = keeper_fixture().await;
    let marked = Host::new("srv-01");
    join_host_with_own_device(&mut f, &mut approver, &marked, true).await;
    let old_mark = Some(marked.id.as_bytes().to_vec());
    let host = Host::new("build-01");
    join_host_with_own_device(&mut f, &mut approver, &host, false).await;
    enroll(&f, &host, false).await;

    let (poll, code, reply) = replace_key(&mut f, &approver, &host).await;
    assert_eq!(reply, LinkSubjectReply::Refused);
    assert_unmarked_refusal(&f, &poll, &code, old_mark).await;
    assert_roster_untouched(&f, &approver).await;
}

/// The host join review reports whether the signed-in session is the server owner, which the
/// browser uses to decide whether to show the infraternal-agent-on-your-server choice (#901).
#[tokio::test]
async fn host_review_reports_owner_status() {
    // Host review carries the session's owner status for the browser's owner-only choice.
    let (f, _approver) = keeper_fixture().await;
    let host = Host::new("build-01");
    let (_, code) = start(&f, &host, true).await;
    let review = f
        .auth
        .device_inspect(&f.session, code.as_str(), NOW)
        .await
        .unwrap();
    assert_eq!(review["owner"], true);
    sqlx::query("UPDATE users SET owner=0, admin=1 WHERE id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let other = Host::new("build-02");
    let (_, other_code) = start(&f, &other, true).await;
    let review = f
        .auth
        .device_inspect(&f.session, other_code.as_str(), NOW)
        .await
        .unwrap();
    assert_eq!(review["owner"], false);
}

/// An owner approval with the mark whose request row is no longer waiting for an approval (it
/// was approved some other way, so this one could never be recorded) is refused before the
/// roster changes, not ordered and then left without its mark (#1106).
#[tokio::test]
async fn own_device_approval_of_a_row_no_longer_waiting_is_refused() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("srv-01");
    let (poll, code) = own_device_add(&mut f, &approver, &host).await;
    sqlx::query("UPDATE approvals SET user_id=? WHERE code_hash=?")
        .bind(&f.user)
        .bind(crate::auth::hash(&code))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Refused
    );
    assert_eq!(server_agent_host_id(&f.auth).await, None);
    let status = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "ended");
    assert_eq!(status["reason"], "server_agent_unmarked");
    assert_roster_untouched(&f, &approver).await;
}

/// While a committed join that asked for the server agent mark is still writing its approval,
/// the approver reads `waiting_host`, never `committed` without the mark's outcome; once the
/// write is done the commit and `server_agent_marked` show together (#901).
#[tokio::test]
async fn committed_status_waits_for_the_server_agent_mark() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("srv-01");
    let (poll, code) = start(&f, &host, true).await;
    tap_with_own_device(&mut f, &code, true).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    let pause = std::sync::Arc::new(crate::auth::RecoveryPause::default());
    *f.auth.link_approve_pause.lock().await = Some(pause.clone());
    let signature = subject_sig(&host, &approver);
    // The host's proof and the approver's read run side by side: the read lands while the
    // proof is held before its approval write, then lets it go on.
    let (proved, held) = tokio::join!(f.auth.link_subject(&poll, 1, &signature, NOW), async {
        pause.verified.notified().await;
        let held = f.auth.link_status(&f.session, &code, NOW, None).await;
        let marked = server_agent_host_id(&f.auth).await;
        pause.resume.notify_one();
        (held, marked)
    });
    let (held, marked) = held;
    let held = held.unwrap();
    assert_eq!(held["state"], "waiting_host");
    assert!(held.get("server_agent_marked").is_none());
    assert_eq!(marked, None);
    assert_eq!(proved.unwrap(), LinkSubjectReply::Committed);
    let status = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "committed");
    assert_eq!(status["server_agent_marked"], true);
    assert_eq!(
        server_agent_host_id(&f.auth).await,
        Some(host.id.as_bytes().to_vec())
    );
}

/// Once a marked approval is committed, a tap from the approver's session changes nothing
/// (#1106): asking for the mark again or no longer is refused, and the approver still reads
/// `committed` with `server_agent_marked`, the mark that was written with the row.
#[tokio::test]
async fn a_tap_after_a_marked_commit_keeps_it_marked() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("srv-01");
    let (poll, code) = own_device_add(&mut f, &approver, &host).await;
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Committed
    );
    for own_device in [true, false] {
        assert!(
            tap_with_own_device(&mut f, &code, own_device)
                .await
                .is_err(),
            "own_device={own_device}"
        );
        let status = f
            .auth
            .link_status(&f.session, &code, NOW, None)
            .await
            .unwrap();
        assert_eq!(status["state"], "committed", "own_device={own_device}");
        assert_eq!(
            status["server_agent_marked"], true,
            "own_device={own_device}"
        );
    }
    assert_eq!(
        server_agent_host_id(&f.auth).await,
        Some(host.id.as_bytes().to_vec())
    );
}

/// An approval with the server agent mark approves its row before its relay records the
/// commit, and nothing may tell the host about it in between (#1106): the write wakes no one,
/// and a host that redeems in that moment anyway (its own poll found the row approved) leaves
/// the relay for the proof to record. The proof then reads `Committed` and the approver
/// `committed` with the mark, never a refusal for a device the roster and the server both added.
#[tokio::test]
async fn a_redeem_before_the_commit_is_recorded_keeps_the_marked_approval() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("srv-01");
    let (poll, code) = own_device_add(&mut f, &approver, &host).await;
    let host_wakes = f
        .auth
        .join_approval_changes
        .subscribe(&crate::auth::hash(&poll));
    let pause = std::sync::Arc::new(crate::auth::RecoveryPause::default());
    *f.auth.link_record_pause.lock().await = Some(pause.clone());
    let signature = subject_sig(&host, &approver);
    let (proved, woken_early) =
        tokio::join!(f.auth.link_subject(&poll, 1, &signature, NOW), async {
            pause.verified.notified().await;
            // The row and the mark are written; the relay still holds the reservation.
            assert!(f.auth.device_join_approved(&poll, NOW).await.unwrap());
            assert_eq!(
                server_agent_host_id(&f.auth).await,
                Some(host.id.as_bytes().to_vec())
            );
            let woken_early = host_wakes.has_changed().unwrap();
            f.auth.link_forget(&poll, NOW).await;
            pause.resume.notify_one();
            woken_early
        });
    assert!(
        !woken_early,
        "the approval write woke the host before the commit was recorded"
    );
    assert_eq!(proved.unwrap(), LinkSubjectReply::Committed);
    assert!(host_wakes.has_changed().unwrap());
    let status = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "committed");
    assert_eq!(status["server_agent_marked"], true);
}

/// A live host of the owner whose removal cleanup is still unconfirmed never receives the
/// server agent mark: the owner's approval of it as the infraternal agent on this server is
/// refused before the roster changes, and the old mark stays (#901, #1106).
#[tokio::test]
async fn own_device_approval_of_a_host_pending_removal_cleanup_is_refused() {
    let (mut f, mut approver) = keeper_fixture().await;
    let first = Host::new("srv-01");
    join_host_with_own_device(&mut f, &mut approver, &first, true).await;
    let old_mark = Some(first.id.as_bytes().to_vec());
    let host = Host::with_id(Uuid::new_v4(), "target");
    sqlx::query(
        "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) \
         VALUES(?,?,'rootless',1000,1)",
    )
    .bind(host.id.as_bytes().as_slice())
    .bind(&f.user)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    pending_cleanup(&f, &host).await;
    let (poll, code) = own_device_add(&mut f, &approver, &host).await;
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Refused
    );
    assert_unmarked_refusal(&f, &poll, &code, old_mark).await;
    assert_roster_untouched(&f, &approver).await;
}

/// Record an unconfirmed removal cleanup for `host`, as removing a device leaves one.
async fn pending_cleanup(f: &Fixture, host: &Host) {
    sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id,confirmed) VALUES(?,?,0)")
        .bind(host.id.as_bytes().as_slice())
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
}

/// Replacing the key of the host that already carries the server agent mark, with `own_device`
/// set (as setup does on a retry), keeps the mark and says it names this device: the page must
/// not tell the owner to remove a device that can't be removed (#901).
#[tokio::test]
async fn key_replacement_of_the_marked_host_reports_it_marked() {
    let (mut f, mut approver) = keeper_fixture().await;
    let marked = Host::new("srv-01");
    join_host_with_own_device(&mut f, &mut approver, &marked, true).await;
    let mark = Some(marked.id.as_bytes().to_vec());
    assert_eq!(server_agent_host_id(&f.auth).await, mark);
    enroll(&f, &marked, false).await;

    let (_, code, reply) = replace_key(&mut f, &approver, &marked).await;
    assert_eq!(reply, LinkSubjectReply::Committed);
    assert_eq!(server_agent_host_id(&f.auth).await, mark);
    let status = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["state"], "committed");
    assert_eq!(status["server_agent_marked"], true);
}

/// The failing write (#1106): the owner approves a new host as the infraternal agent on this
/// server, the keeper commits it, and then writing the mark fails. The approval row and the mark
/// roll back together, so nothing is added: the row stays unapproved (no certificate), the host
/// never sees the commit, and the approver reads the refusal instead of a device added without
/// its mark.
#[tokio::test]
async fn a_failed_mark_write_after_the_commit_adds_nothing() {
    let (mut f, approver) = keeper_fixture().await;
    sqlx::query(
        "CREATE TRIGGER fail_mark BEFORE UPDATE OF server_agent_host_id ON server_settings \
         BEGIN SELECT RAISE(ABORT,'the disk is full'); END",
    )
    .execute(&f.auth.pool)
    .await
    .unwrap();
    let host = Host::new("srv-01");
    let (poll, code) = own_device_add(&mut f, &approver, &host).await;
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Refused
    );
    assert_unmarked_refusal(&f, &poll, &code, None).await;
    // A retried proof for the same answer reads the same refusal, never a commit.
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Refused
    );
}

/// The write applies the mark's rules again inside its own transaction: a revoked row for the
/// host recorded after the check but before the write refuses the approval, and the row stays
/// unapproved with the mark unset (#1106). A new host has no row at the check, so only the
/// write can see this one.
#[tokio::test]
async fn a_host_revoked_before_the_write_refuses_the_mark() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("srv-01");
    let (poll, code) = own_device_add(&mut f, &approver, &host).await;
    let pause = std::sync::Arc::new(crate::auth::RecoveryPause::default());
    *f.auth.link_approve_pause.lock().await = Some(pause.clone());
    let signature = subject_sig(&host, &approver);
    let (proved, ()) = tokio::join!(f.auth.link_subject(&poll, 1, &signature, NOW), async {
        pause.verified.notified().await;
        sqlx::query(
            "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,revoked_at) \
             VALUES(?,?,'rootless',1000,1,2)",
        )
        .bind(host.id.as_bytes().as_slice())
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
        pause.resume.notify_one();
    });
    assert_eq!(proved.unwrap(), LinkSubjectReply::Refused);
    assert_unmarked_refusal(&f, &poll, &code, None).await;
}

/// The write refuses when it can't set the mark at all: with no server settings row the
/// update changes nothing, and the approval rolls back rather than adding the host unmarked
/// (#1106).
#[tokio::test]
async fn a_mark_update_that_changes_nothing_refuses_the_approval() {
    let (mut f, approver) = keeper_fixture().await;
    sqlx::query("DELETE FROM server_settings WHERE id=1")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let host = Host::new("srv-01");
    let (poll, code) = own_device_add(&mut f, &approver, &host).await;
    assert_eq!(
        f.auth
            .link_subject(&poll, 1, &subject_sig(&host, &approver), NOW)
            .await
            .unwrap(),
        LinkSubjectReply::Refused
    );
    assert!(!f.auth.device_join_approved(&poll, NOW).await.unwrap());
    let status = f
        .auth
        .link_status(&f.session, &code, NOW, None)
        .await
        .unwrap();
    assert_eq!(status["reason"], "server_agent_unmarked");
}

/// A key replacement with the mark asked for passes only while the mark names the host, and
/// the write checks that again: a mark moved to another host between the check and the write
/// refuses the approval, and the moved mark stays (#1106).
#[tokio::test]
async fn a_mark_moved_before_the_write_refuses_a_key_replacement() {
    let (mut f, mut approver) = keeper_fixture().await;
    let marked = Host::new("srv-01");
    join_host_with_own_device(&mut f, &mut approver, &marked, true).await;
    enroll(&f, &marked, false).await;
    let elsewhere = Uuid::new_v4();
    let pause = std::sync::Arc::new(crate::auth::RecoveryPause::default());
    *f.auth.link_approve_pause.lock().await = Some(pause.clone());
    let database = f.auth.pool.clone();
    let ((poll, code, reply), ()) = tokio::join!(replace_key(&mut f, &approver, &marked), async {
        pause.verified.notified().await;
        sqlx::query("UPDATE server_settings SET server_agent_host_id=? WHERE id=1")
            .bind(elsewhere.as_bytes().as_slice())
            .execute(&database)
            .await
            .unwrap();
        pause.resume.notify_one();
    });
    assert_eq!(reply, LinkSubjectReply::Refused);
    assert_unmarked_refusal(&f, &poll, &code, Some(elsewhere.as_bytes().to_vec())).await;
}

/// Once an answer is with the keeper, the mark it was checked for is settled: a tap from the
/// same session asking for the other choice is refused, and one asking the same is accepted,
/// so a commit is never shown for a choice it was not checked against (#1106).
#[tokio::test]
async fn a_tap_cannot_change_the_mark_once_the_answer_is_with_the_keeper() {
    let (mut f, approver) = keeper_fixture().await;
    let host = Host::new("srv-01");
    let (_, code) = start(&f, &host, true).await;
    tap_with_own_device(&mut f, &code, false).await.unwrap();
    f.auth
        .link_propose(&f.session, add_answer(&approver, &host, &code), NOW)
        .await
        .unwrap();
    f.auth.link_hold_ordering_for_test(&code, 1).await;
    assert!(matches!(
        tap_with_own_device(&mut f, &code, true).await,
        Err(Error::Denied)
    ));
    tap_with_own_device(&mut f, &code, false).await.unwrap();
}
