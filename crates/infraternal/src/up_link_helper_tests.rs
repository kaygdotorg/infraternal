//! The root helper as key holder, end to end in one test process (#801 L1): `up`'s wait loop
//! talks to [`serve`] on a real socket pair, the helper's key lives in a scratch pending-join
//! folder, and the fixture approver and server from `up_link_wait`'s tests answer. Then the
//! pending join settles into a scratch agent folder, or is taken back.

#[cfg(feature = "plugin-mesh")]
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use super::*;
use crate::up_link_wait::tests::{Answer, Deployment, Fixture, ORIGIN};
use crate::up_link_wait::{LinkEnd, Note, wait_for_join};
use infraternal_agent::host_roster::link::LinkTags;
use infraternal_roster::join_link::JoinSecret;
use infraternal_sign_in::join_link::LinkSubjectReply;

/// A helper thread serving one link request from the pending join `join`: it reads the start
/// frame, answers with its offer and serves until `up` finishes.
fn helper(
    join: std::path::PathBuf,
) -> (
    PipeHolder<tokio::net::unix::OwnedReadHalf, tokio::net::unix::OwnedWriteHalf>,
    std::thread::JoinHandle<io::Result<Served>>,
) {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        let mut input = theirs.try_clone().unwrap();
        let mut output = theirs;
        let (tag, payload) = read_frame(&mut input, MAX_FRAME_BYTES)?.unwrap();
        assert_eq!(tag, START);
        let start = parse_start(&payload)?;
        assert!(!start.rejoin && !start.abort);
        let holder = fresh_holder(&join, start.name, start.start_over)?;
        write_started(&mut output, &Started::Offer(holder.offer().clone()))?;
        serve(&mut input, &mut output, holder)
    });
    ours.set_nonblocking(true).unwrap();
    let (input, output) = tokio::net::UnixStream::from_std(ours).unwrap().into_split();
    (PipeHolder::new(input, output), thread)
}

/// Start a request through the helper and run `up`'s wait against a fixture approver that
/// sends `script`; the outcome, the notes, the offer and the pipe.
async fn join_through_helper(
    join: &Path,
    script: Vec<Answer>,
) -> (
    Result<(), LinkEnd>,
    Vec<Note>,
    HostOffer,
    PipeHolder<tokio::net::unix::OwnedReadHalf, tokio::net::unix::OwnedWriteHalf>,
    std::thread::JoinHandle<io::Result<Served>>,
) {
    let (mut pipe, thread) = helper(join.to_owned());
    let Started::Offer(offer) = pipe.start(false, false, false, "build-01").await.unwrap() else {
        panic!("a fresh pending join offers");
    };
    let tags = LinkTags::new(JoinSecret::random().unwrap(), &offer, ORIGIN);
    let mut fixture = Fixture::new(Deployment::new(), tags.secret(), &offer);
    fixture.script = script;
    let mut notes = Vec::new();
    let outcome = wait_for_join(
        &tags,
        &mut fixture,
        &mut pipe,
        Instant::now() + Duration::from_secs(600),
        Instant::now,
        |note| notes.push(note),
    )
    .await;
    (outcome, notes, offer, pipe, thread)
}

/// A private scratch folder for one test: mode 0700, under `INFRATERNAL_TEST_STATE_ROOT` (or
/// `~/.cache/infraternal-link-tests` without it), removed on drop. Local to these tests so
/// they build wherever link mode does, not only with the restart fixture's features.
struct Scratch(std::path::PathBuf);

impl Scratch {
    /// Make a fresh scratch folder.
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt as _;
        let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map_or_else(
            || {
                nix::unistd::User::from_uid(nix::unistd::geteuid())
                    .unwrap()
                    .expect("the test account has a home folder")
                    .dir
                    .join(".cache/infraternal-link-tests")
            },
            std::path::PathBuf::from,
        );
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = nix::unistd::mkdtemp(&root.join("l-XXXXXX")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    /// Remove this test's folder, on success and on unwinding.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The enrolment a test install binds the fresh mesh key to; tests have no enrolled identity.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "it stands in for Settle's enrolment source, whose fn type can fail"
)]
fn test_enrolment(_agent: &Path) -> io::Result<infraternal_plugin_mesh::node::Enrolment> {
    Ok(infraternal_plugin_mesh::node::Enrolment::new(
        b"coordinator",
        "host",
        b"agent key",
    ))
}

/// `settle` reading [`test_enrolment`] instead of the agent's enrolled identity.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn enrolled(settle: Settle, _root: &Path) -> Settle {
    settle.with_enrolment(test_enrolment)
}

/// `settle` moving the mesh key into the test's own Mac state folder ([`mac_mesh_state`]).
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn enrolled(settle: Settle, root: &Path) -> Settle {
    settle.with_mesh_state(&mac_mesh_state(root))
}

/// Without the mesh a settle reads no enrolment.
#[cfg(not(feature = "plugin-mesh"))]
const fn enrolled(settle: Settle, _root: &Path) -> Settle {
    settle
}

/// The Mac node's state folder of a test install in `root`, where its key must be at the
/// first start (`Settle::with_mesh_state`).
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn mac_mesh_state(root: &Path) -> std::path::PathBuf {
    root.join("state")
}

/// Whether the install put the mesh key where the agent's first start keeps it: on Linux,
/// bound to the enrolment beside the identity.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn mesh_key_ready(_root: &Path, agent: &Path) -> bool {
    std::fs::symlink_metadata(mesh_binding(agent)).is_ok()
}

/// [`mesh_key_ready`] on a Mac: the key moved into the node's state folder.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn mesh_key_ready(root: &Path, _agent: &Path) -> bool {
    std::fs::symlink_metadata(mac_mesh_state(root).join(MAC_KEY_FILE)).is_ok()
}

/// Whether the pending join in `join` holds its mesh key as before the install, ready for
/// the next one: on Linux, unbound.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn mesh_key_back_in_join(_root: &Path, join: &Path) -> bool {
    std::fs::symlink_metadata(mesh_binding(join)).is_err()
}

/// [`mesh_key_back_in_join`] on a Mac: the key is back from the node's state folder.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn mesh_key_back_in_join(root: &Path, join: &Path) -> bool {
    let pending = join
        .join(IDENTITY_FOLDER)
        .join(MESH_FOLDER)
        .join(MAC_KEY_FILE);
    std::fs::symlink_metadata(pending).is_ok()
        && std::fs::symlink_metadata(mac_mesh_state(root).join(MAC_KEY_FILE)).is_err()
}

/// The pending join's mesh key file, as the join made it.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn pending_mesh_key(join: &Path) -> std::path::PathBuf {
    join.join(IDENTITY_FOLDER)
        .join(MESH_FOLDER)
        .join("mesh-private-key")
}

/// [`pending_mesh_key`] on a Mac, in the Mac node's key format.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn pending_mesh_key(join: &Path) -> std::path::PathBuf {
    join.join(IDENTITY_FOLDER)
        .join(MESH_FOLDER)
        .join(MAC_KEY_FILE)
}

/// Where the settled mesh key is while the service may run: on Linux beside the identity in
/// the agent's folder `agent`.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn started_mesh_key(_root: &Path, agent: &Path) -> std::path::PathBuf {
    pending_mesh_key(agent)
}

/// [`started_mesh_key`] on a Mac: in the node's state folder of the test install in `root`.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn started_mesh_key(root: &Path, _agent: &Path) -> std::path::PathBuf {
    mac_mesh_state(root).join(MAC_KEY_FILE)
}

/// The Mac node's key file name in its state folder.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
const MAC_KEY_FILE: &str = infraternal_plugin_mesh::macos_key::KEY_FILE;

/// The pending join's (or agent's) mesh enrolment file, which only the install writes.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn mesh_binding(data: &Path) -> std::path::PathBuf {
    data.join(IDENTITY_FOLDER)
        .join(MESH_FOLDER)
        .join("mesh-enrolment.json")
}

/// A private scratch agent folder, as the enrollment leaves it.
fn agent_folder(root: &Path) -> std::path::PathBuf {
    let agent = root.join("agent");
    std::fs::create_dir(&agent).unwrap();
    std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o700)).unwrap();
    agent
}

/// The whole fresh join: the helper offers the key it made in the pending join (with the
/// installation ID stored beside it), signs the approved proposal, accepts the commit, and
/// on the install handoff the join settles into the agent's folder: pinned there, the pending
/// folder gone. The key never crossed the pipe; only the offer, the proof and the change did.
#[tokio::test]
async fn a_fresh_join_settles_into_the_agent_folder() {
    let root = Scratch::new();
    let join = root.0.join("join");
    let (outcome, notes, offer, pipe, thread) =
        join_through_helper(&join, vec![Answer::Propose]).await;
    outcome.unwrap();
    assert_eq!(notes, vec![Note::Signed(LinkSubjectReply::Committed)]);
    let installation = infraternal_agent::node_identity::stored_installation(&join)
        .unwrap()
        .unwrap();
    assert_eq!(offer.installation_id.0, installation.into_bytes());

    let (_input, output) = pipe.finish(INSTALL, b"handoff").await.unwrap();
    drop(output);
    let Served::Install(handoff, settle) = thread.join().unwrap().unwrap() else {
        panic!("the handoff ends the link loop");
    };
    assert_eq!(handoff.as_slice(), b"handoff");
    assert_eq!(settle.installation(), installation);

    let settle = enrolled(settle, &root.0);
    let agent = agent_folder(&root.0);
    settle.apply(&agent).unwrap();
    // Until the install commits, the pending folder holds only the settle marker.
    let left: Vec<_> = std::fs::read_dir(&join)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, vec![std::ffi::OsString::from(SETTLING)]);
    settle.finish().unwrap();
    assert!(
        std::fs::symlink_metadata(&join).is_err(),
        "the pending join was left behind"
    );
    // The offer named the WireGuard key the pending join made; the install bound it, the
    // rename kept its owner and mode, and the agent's first start keeps it: no second key.
    #[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
    {
        let named = offer
            .wireguard_key
            .expect("a fresh offer names its mesh key");
        let mesh = agent.join(IDENTITY_FOLDER).join(MESH_FOLDER);
        let euid = nix::unistd::geteuid().as_raw();
        let folder = std::fs::symlink_metadata(&mesh).unwrap();
        assert!(folder.is_dir() && folder.uid() == euid && folder.mode() & 0o7777 == 0o700);
        let key = std::fs::symlink_metadata(mesh.join("mesh-private-key")).unwrap();
        assert!(key.is_file() && key.uid() == euid && key.mode() & 0o7777 == 0o600);
        infraternal_plugin_mesh::node::Node::prepare_enrolled_restore(
            &mesh,
            test_enrolment(&agent).unwrap(),
        )
        .unwrap();
        let (store, _) = infraternal_plugin_mesh::node_state::Store::open(&mesh).unwrap();
        let (_, used) = infraternal_plugin_mesh::node::ensure_local_key(&store).unwrap();
        assert_eq!(
            used.0, named,
            "the first start uses the key the roster names"
        );
    }
    // On a Mac the key moved into the node's state folder, owner and mode kept, and nothing
    // of the mesh went into the agent's identity folder.
    #[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
    {
        let named = offer
            .wireguard_key
            .expect("a fresh offer names its mesh key");
        let state = mac_mesh_state(&root.0);
        let euid = nix::unistd::geteuid().as_raw();
        let key = std::fs::symlink_metadata(state.join(MAC_KEY_FILE)).unwrap();
        assert!(key.is_file() && key.uid() == euid && key.mode() & 0o7777 == 0o600);
        assert_eq!(
            infraternal_plugin_mesh::macos_key::public_key(&state)
                .unwrap()
                .map(|key| key.0),
            Some(named),
            "the first start uses the key the roster names"
        );
        assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER).join(MESH_FOLDER)).is_err());
    }
    let settled = IdentityHome {
        data: agent.clone(),
        installation,
    };
    assert!(host_roster::holds_anchor(&settled).unwrap());
    assert_eq!(
        infraternal_agent::node_identity::stored_installation(&agent).unwrap(),
        Some(installation)
    );
}

/// A failed activation after the join settled: the identity goes back to the pending join
/// with its pin taken back, so the installer's rollback cannot remove the key, and the next
/// run offers the same installation ID and key with no anchor in the way.
#[tokio::test]
async fn a_rolled_back_install_keeps_the_key_in_the_pending_join() {
    let root = Scratch::new();
    let join = root.0.join("join");
    let (outcome, _, offer, pipe, thread) = join_through_helper(&join, vec![Answer::Propose]).await;
    outcome.unwrap();
    drop(pipe.finish(INSTALL, b"handoff").await.unwrap());
    let Served::Install(_, settle) = thread.join().unwrap().unwrap() else {
        panic!("the handoff ends the link loop");
    };
    let settle = enrolled(settle, &root.0);
    let agent = agent_folder(&root.0);
    settle.apply(&agent).unwrap();
    assert_eq!(settle.undo(&agent).unwrap(), Undone::Kept);
    assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_err());
    // The binding went with the failed install (on a Mac, the key came back from the node's
    // state folder); the next install makes its own.
    #[cfg(feature = "plugin-mesh")]
    assert!(mesh_key_back_in_join(&root.0, &join));
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(
        again.offer(),
        &offer,
        "the second run offers other keys (the WireGuard key included)"
    );
    #[cfg(feature = "plugin-mesh")]
    assert!(offer.wireguard_key.is_some());
}

/// The install's order around the first start (JU5's condition on #801): the roster is pinned
/// in the agent's folder before the service first starts, so that start sees its anchor; a
/// failed start puts the key back in the pending join before the installer's rollback, with
/// no pin left there.
#[tokio::test]
async fn the_first_start_sees_the_anchor_and_a_failed_one_keeps_the_key() {
    for start_fails in [false, true] {
        let root = Scratch::new();
        let join = root.0.join("join");
        let (outcome, _, _, pipe, thread) = join_through_helper(&join, vec![Answer::Propose]).await;
        outcome.unwrap();
        drop(pipe.finish(INSTALL, b"handoff").await.unwrap());
        let Served::Install(_, settle) = thread.join().unwrap().unwrap() else {
            panic!("the handoff ends the link loop");
        };
        let settle = enrolled(settle, &root.0);
        let agent = agent_folder(&root.0);
        let settled = IdentityHome {
            data: agent.clone(),
            installation: settle.installation(),
        };
        let mut started = false;
        let result = activate_settled(
            Some(&settle),
            &agent,
            &mut (),
            |&mut ()| {
                started = true;
                assert!(
                    host_roster::holds_anchor(&settled).unwrap(),
                    "the service started before its anchor was pinned"
                );
                #[cfg(feature = "plugin-mesh")]
                assert!(
                    mesh_key_ready(&root.0, &agent),
                    "the service started before its mesh key was in place"
                );
                if start_fails {
                    Err(io::Error::other("the service did not start"))
                } else {
                    Ok(())
                }
            },
            |&mut ()| Ok(()),
            |&mut ()| panic!("the installer is held only after a refused undo"),
        );
        assert!(started);
        assert_eq!(result.is_err(), start_fails);
        let pending = IdentityHome {
            data: join.clone(),
            installation: settle.installation(),
        };
        if start_fails {
            assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_err());
            assert!(!host_roster::holds_anchor(&pending).unwrap());
            #[cfg(feature = "plugin-mesh")]
            assert!(mesh_key_back_in_join(&root.0, &join));
            assert_eq!(
                infraternal_agent::node_identity::stored_installation(&join).unwrap(),
                Some(settle.installation())
            );
        } else {
            assert!(std::fs::symlink_metadata(&join).is_err());
        }
    }
    // Without a link the start runs as before.
    let root = Scratch::new();
    let mut ran = false;
    activate_settled(
        None,
        &root.0,
        &mut (),
        |&mut ()| {
            ran = true;
            Ok(())
        },
        |&mut ()| Ok(()),
        |&mut ()| panic!("the installer is held only after a refused undo"),
    )
    .unwrap();
    assert!(ran);
}

/// One fresh join through the helper up to the install handoff, its settle reading the test
/// enrolment, and a scratch agent folder: what the failed-start tests start from.
#[cfg(feature = "plugin-mesh")]
async fn settled_join(
    root: &Scratch,
) -> (std::path::PathBuf, HostOffer, Settle, std::path::PathBuf) {
    let join = root.0.join("join");
    let (offer, settle) = through_the_handoff(&join).await;
    let agent = agent_folder(&root.0);
    (join, offer, settle, agent)
}

/// One fresh join in the pending join `join` through the helper up to the install handoff:
/// the offer, and the settle reading the test enrolment.
#[cfg(feature = "plugin-mesh")]
async fn through_the_handoff(join: &Path) -> (HostOffer, Settle) {
    let (outcome, _, offer, pipe, thread) = join_through_helper(join, vec![Answer::Propose]).await;
    outcome.unwrap();
    drop(pipe.finish(INSTALL, b"handoff").await.unwrap());
    let Served::Install(_, settle) = thread.join().unwrap().unwrap() else {
        panic!("the handoff ends the link loop");
    };
    // The test install's root is the pending join's parent (a Mac's state folder is there).
    let root = join.parent().expect("a pending join has a parent");
    (offer, enrolled(settle, root))
}

/// For the installer's own tests (`up::install`), whose agent folder the install makes: one
/// fresh join in the pending join `join` up to the install handoff, its settle reading the
/// test enrolment.
#[cfg(feature = "plugin-mesh")]
pub(crate) async fn settle_for_install(join: &Path) -> Settle {
    through_the_handoff(join).await.1
}

/// For the installer's own tests: make the folder at `path` read as on another device to the
/// join's checks in this test thread (`join_dir`'s seam).
#[cfg(feature = "plugin-mesh")]
pub(crate) fn mark_mounted(path: &Path) {
    super::join_dir::seem_mounted(path);
}

/// For the installer's own tests: undo every [`mark_mounted`] in this test thread.
#[cfg(feature = "plugin-mesh")]
pub(crate) fn clear_mounted() {
    super::join_dir::seem_unmounted();
}

/// For the installer's own tests: whether the pending join `join` still holds the settle
/// marker.
#[cfg(feature = "plugin-mesh")]
pub(crate) fn still_marked(join: &Path) -> bool {
    marked(join)
}

/// The agent's mesh store, as the first start opens it.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn agent_mesh(agent: &Path) -> infraternal_plugin_mesh::node_state::Store {
    let mesh = agent.join(IDENTITY_FOLDER).join(MESH_FOLDER);
    infraternal_plugin_mesh::node_state::Store::open(&mesh)
        .unwrap()
        .0
}

/// A first start that wrote mesh files but made no link, then failed: the undo resets the
/// mesh folder to its key, the re-run offers the same keys, and the same key binds again, so
/// the device recovers anchor-only with the record it already committed (#801 L1).
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn a_file_only_failed_start_recovers_with_the_same_key() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| {
            agent_mesh(&agent)
                .save(&infraternal_plugin_mesh::node_state::State {
                    enabled: true,
                    ..Default::default()
                })
                .unwrap();
            Err(io::Error::other("the service did not start"))
        },
        |&mut ()| Ok(()),
        |&mut ()| panic!("the installer is held only after a refused undo"),
    );
    assert_eq!(result.unwrap_err().to_string(), "the service did not start");
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer);
    let mesh = join.join(IDENTITY_FOLDER).join(MESH_FOLDER);
    infraternal_plugin_mesh::node::Node::bind_fresh_key(
        &mesh,
        test_enrolment(&agent).unwrap(),
        offer.wireguard_key.unwrap(),
    )
    .unwrap();
}

/// A first start that made a link, then failed: its key cannot be kept. The identity still
/// goes back to the pending join, `up` names both steps, and a re-run without
/// `--start-over` is refused before any link and retires nothing.
///
/// What `--start-over` then does to the made link is the mesh crate's kernel retirement
/// (`Retirement::execute`: delete the link, drop the filter through nft). That needs root,
/// which the helper has and this test does not, so the new-identity half of start-over is
/// [`starting_over_gives_a_new_installation_and_keys`] on a pending join without a link.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn a_failed_start_that_made_a_link_is_refused_until_start_over() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    let named = offer.wireguard_key.unwrap();
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| {
            agent_mesh(&agent)
                .record_interface(&infraternal_plugin_mesh::policy::model::PublicKey(named))
                .unwrap();
            Err(io::Error::other("the service did not start"))
        },
        |&mut ()| Ok(()),
        |&mut ()| panic!("the installer is held only after a refused undo"),
    );
    let error = result.unwrap_err();
    assert!(must_start_over(&error), "{error}");
    assert_eq!(error.to_string(), START_OVER_TEXT);
    assert_eq!(
        infraternal_agent::node_identity::stored_installation(&join).unwrap(),
        Some(settle.installation()),
        "the identity went back to the pending join"
    );
    let mesh = join.join(IDENTITY_FOLDER).join(MESH_FOLDER);
    let key = std::fs::read(mesh.join("mesh-private-key")).unwrap();

    let Err(error) = fresh_holder(&join, "build-01".to_owned(), false) else {
        panic!("a pending join that made a link must start over");
    };
    assert!(infraternal_plugin_mesh::node::needs_start_over(&error));
    assert_eq!(
        std::fs::read(mesh.join("mesh-private-key")).unwrap(),
        key,
        "nothing is retired without --start-over"
    );
}

/// `--start-over` on a pending join retires it and removes it, so the next offer has a new
/// installation ID, a new identity key and a new `WireGuard` key, and the old key is gone. The
/// pending join here holds what a failed first start without a link leaves behind (the reset
/// baseline), so no kernel state needs retiring. Linux-only: a Mac never starts over, its
/// failed start keeps the key (#876).
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn starting_over_gives_a_new_installation_and_keys() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| Err(io::Error::other("the service did not start")),
        |&mut ()| Ok(()),
        |&mut ()| panic!("the installer is held only after a refused undo"),
    );
    assert_eq!(result.unwrap_err().to_string(), "the service did not start");
    let mesh = join.join(IDENTITY_FOLDER).join(MESH_FOLDER);
    let old_key = std::fs::read(mesh.join("mesh-private-key")).unwrap();

    let fresh = fresh_holder(&join, "build-01".to_owned(), true).unwrap();
    assert_ne!(fresh.offer().installation_id, offer.installation_id);
    assert_ne!(fresh.offer().identity_key, offer.identity_key);
    assert_ne!(fresh.offer().wireguard_key, offer.wireguard_key);
    assert_ne!(
        std::fs::read(mesh.join("mesh-private-key")).unwrap(),
        old_key,
        "the old key was retired"
    );
}

/// [`recover_settle::recover_with`] over the test enrolment.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn recovered(join: &Path, agent: &Path, install: InstallState) -> io::Result<Recovered> {
    super::recover_settle::recover_with(join, agent, install, test_enrolment)
}

/// Whether the pending join still holds the settle marker.
fn marked(join: &Path) -> bool {
    std::fs::symlink_metadata(join.join(SETTLING)).is_ok()
}

/// Power lost after the settle pinned and bound the key, before the move into the agent's
/// folder: the next `up` takes the pin and the binding back, and offers the same keys.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn an_install_cut_off_before_the_move_recovers_the_same_keys() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    settle.mark().unwrap();
    host_roster::pin_link_join(&settle.join, &settle.accepted).unwrap();
    settle.bind_mesh_key(&agent).unwrap();
    assert_eq!(
        recovered(&join, &agent, InstallState::Unfinished).unwrap(),
        Recovered::Fresh
    );
    assert!(!marked(&join));
    assert!(!host_roster::holds_anchor(&settle.join).unwrap());
    assert!(std::fs::symlink_metadata(mesh_binding(&join)).is_err());
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer);
}

/// Power lost after the move into the agent's folder, before the service started or the
/// installer committed (#901): the device is not taken for a joined one. The
/// identity comes back from the agent's folder, unpinned and unbound, so the installer's
/// rollback cannot take it and the next approval is anchor-only with the same keys.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn an_install_cut_off_after_the_move_recovers_the_same_keys() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    assert_eq!(
        recovered(&join, &agent, InstallState::Unfinished).unwrap(),
        Recovered::Fresh
    );
    assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_err());
    assert!(!marked(&join));
    assert!(!host_roster::holds_anchor(&settle.join).unwrap());
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer);
    // A second run finds nothing left to recover.
    assert_eq!(
        recovered(&join, &agent, InstallState::Unfinished).unwrap(),
        Recovered::Nothing
    );
}

/// Power lost after the service first started, before the commit. A start that only wrote
/// mesh files recovers with the same keys; one that made a link cannot keep its key, so the
/// identity comes back and the device starts over, as after a failed start.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn an_install_cut_off_after_the_first_start_recovers_or_starts_over() {
    for made_link in [false, true] {
        let root = Scratch::new();
        let (join, offer, settle, agent) = settled_join(&root).await;
        settle.apply(&agent).unwrap();
        if made_link {
            agent_mesh(&agent)
                .record_interface(&infraternal_plugin_mesh::policy::model::PublicKey(
                    offer.wireguard_key.unwrap(),
                ))
                .unwrap();
        } else {
            agent_mesh(&agent)
                .save(&infraternal_plugin_mesh::node_state::State {
                    enabled: true,
                    ..Default::default()
                })
                .unwrap();
        }
        let outcome = recovered(&join, &agent, InstallState::Unfinished).unwrap();
        assert_eq!(
            outcome,
            if made_link {
                Recovered::StartOver
            } else {
                Recovered::Fresh
            }
        );
        assert_eq!(
            infraternal_agent::node_identity::stored_installation(&join).unwrap(),
            Some(settle.installation()),
            "the identity came back to the pending join"
        );
        assert!(!host_roster::holds_anchor(&settle.join).unwrap());
        match fresh_holder(&join, "build-01".to_owned(), false) {
            Ok(again) => {
                assert!(!made_link);
                assert_eq!(again.offer(), &offer);
            }
            Err(error) => {
                assert!(made_link);
                assert!(infraternal_plugin_mesh::node::needs_start_over(&error));
            }
        }
    }
}

/// Power lost after the installer committed, before the marker went: the device is
/// installed, the leftover pending folder goes, and the settled identity stays where it is.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn a_committed_install_only_loses_its_leftover_marker() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    assert_eq!(
        recovered(&join, &agent, InstallState::Committed).unwrap(),
        Recovered::Installed
    );
    assert!(std::fs::symlink_metadata(&join).is_err());
    let settled = IdentityHome {
        data: agent.clone(),
        installation: settle.installation(),
    };
    assert!(host_roster::holds_anchor(&settled).unwrap());
}

/// A file `up` didn't make in the pending join survives every way the folder is cleared
/// (#801 L1), one after the other on the same folder: a finished settle, recovery beside a
/// committed install, `uninstall --agent --system`'s clear, and the next join's `--start-over`. Each
/// removes only what it shows is its own (the marker it proved, the join's own identity) and
/// keeps the folder, named, for the rest. Along the way:
/// - a marker replaced after its proof, by a folder of files or by another file, stays, and
///   so does what the folder holds: the removal is of the file that was proven, as a file;
/// - a start-over finding a folder at the marker's name leaves it;
/// - a finish keeps a marker its settle didn't write;
/// - files at the identity folder's name that aren't an identity (no key the agent can read,
///   no mesh) stay whole through a start-over, a file named like the key included, and once
///   the next offer made its key there, the start-over after it removes the key, the mesh
///   folder and the copies the agent was still writing, and keeps those files, names that
///   only look like the agent's copies, and entries of another kind than the agent writes.
///
/// Linux only: recovery and the marker proof here go through the Linux enrolment
/// (`recovered`, `proven_settle_marker`). A Mac's recovery and uninstall clears have their
/// own tests, by its state folder (#876).
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn files_up_did_not_make_survive_every_clear_of_the_pending_join() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    let notes = join.join("notes");
    std::fs::write(&notes, b"mine").unwrap();
    let kept = |join: &Path| {
        assert_eq!(std::fs::read(join.join("notes")).unwrap(), b"mine");
    };
    let proven = |marker: MarkerProof| matches!(marker, MarkerProof::Proven(_));

    settle.apply(&agent).unwrap();
    let (marker, cleared) = settle.finish().unwrap();
    assert!(proven(marker), "{marker:?}");
    assert_eq!(cleared, Cleared::KeptUnknown);
    assert!(!marked(&join));
    kept(&join);
    // A finish keeps a marker that isn't the one its settle wrote.
    write_marker(&join, &[7; 32]);
    assert_eq!(
        settle.finish().unwrap(),
        (MarkerProof::Unproven, Cleared::KeptUnknown)
    );
    assert_eq!(std::fs::read(join.join(SETTLING)).unwrap(), [7; 32]);
    std::fs::remove_file(join.join(SETTLING)).unwrap();

    // Power lost after the commit, before the marker went.
    settle.mark().unwrap();
    assert_eq!(
        recovered(&join, &agent, InstallState::Committed).unwrap(),
        Recovered::Installed
    );
    assert!(!marked(&join), "recovery kept a marker it proves");
    kept(&join);

    // `uninstall --agent --system`, with a marker left again.
    settle.mark().unwrap();
    let marker = proven_settle_marker(&join, &agent).unwrap();
    assert!(proven(marker), "{marker:?}");
    assert_eq!(
        clear_pending_join(&join, marker).unwrap(),
        (marker, Cleared::KeptUnknown)
    );
    assert!(!marked(&join));
    kept(&join);
    assert_eq!(
        left_lines(&join, marker, Cleared::KeptUnknown),
        vec![format!(
            "Left {} because it holds files this install didn't make.",
            join.display()
        )]
    );

    // A proven marker replaced by a folder of files before the clear: the folder stays whole.
    settle.mark().unwrap();
    let marker = proven_settle_marker(&join, &agent).unwrap();
    assert!(proven(marker), "{marker:?}");
    std::fs::remove_file(join.join(SETTLING)).unwrap();
    std::fs::create_dir(join.join(SETTLING)).unwrap();
    std::fs::write(join.join(SETTLING).join("notes"), b"mine").unwrap();
    let (after, cleared) = clear_pending_join(&join, marker).unwrap();
    assert_eq!(
        (after, cleared),
        (MarkerProof::Unproven, Cleared::KeptUnknown)
    );
    kept(&join.join(SETTLING));
    assert_eq!(
        left_lines(&join, after, cleared)[0],
        format!(
            "Left {} because up can't tell it is this install's join marker.",
            join.join(SETTLING).display()
        )
    );
    // `--start-over` leaves a folder at the marker's name too.
    start_over(&join).unwrap();
    kept(&join.join(SETTLING));
    kept(&join);
    std::fs::remove_dir_all(join.join(SETTLING)).unwrap();

    // A proven marker replaced by another file with the same bytes: that file stays. The
    // replacement is made before the marker goes, so it can't reuse the marker's inode.
    settle.mark().unwrap();
    let marker = proven_settle_marker(&join, &agent).unwrap();
    let bytes = std::fs::read(join.join(SETTLING)).unwrap();
    std::fs::write(join.join("replacement"), &bytes).unwrap();
    std::fs::rename(join.join("replacement"), join.join(SETTLING)).unwrap();
    assert_eq!(
        clear_pending_join(&join, marker).unwrap(),
        (MarkerProof::Unproven, Cleared::KeptUnknown)
    );
    assert_eq!(std::fs::read(join.join(SETTLING)).unwrap(), bytes);
    std::fs::remove_file(join.join(SETTLING)).unwrap();

    // A marker recovery can't prove is this install's stays beside the committed install.
    write_marker(&join, &[7; 32]);
    assert_eq!(
        recovered(&join, &agent, InstallState::Committed).unwrap(),
        Recovered::Installed
    );
    assert!(marked(&join), "recovery removed a marker it can't prove");
    kept(&join);

    // Files at the identity folder's name that aren't an identity: a start-over keeps them
    // whole, and the next offer makes its key beside them.
    let identity = join.join(IDENTITY_FOLDER);
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&identity)
            .unwrap();
    }
    std::fs::write(identity.join("notes"), b"mine").unwrap();
    // Not even a file named like the agent's key makes it one: the agent can't read it.
    std::fs::write(identity.join("key"), b"mine").unwrap();
    start_over(&join).unwrap();
    kept(&identity);
    assert_eq!(std::fs::read(identity.join("key")).unwrap(), b"mine");
    std::fs::remove_file(identity.join("key")).unwrap();
    write_marker(&join, &[7; 32]);
    let holder = fresh_holder(&join, "build-01".to_owned(), true).unwrap();
    kept(&join);
    kept(&identity);
    assert!(!marked(&join));
    assert_eq!(
        infraternal_agent::node_identity::stored_installation(&join).unwrap(),
        Some(uuid::Uuid::from_bytes(holder.offer().installation_id.0))
    );
    assert!(identity.join("mesh").is_dir());
    drop(holder);

    // The next join's start-over retires that identity, with the copies the agent was still
    // writing under the names it gives them, and keeps the files beside it: names that only
    // look like the agent's copies, and entries of another kind than the agent writes at a
    // name it uses (a folder of notes where it writes a file, a file where it keeps a link).
    // The copies are named by the agent's own writers' helpers, so they are the names a
    // stopped write leaves.
    std::fs::write(
        infraternal_agent::node_identity::uuid_temporary(&identity.join("roster-anchor")),
        b"half",
    )
    .unwrap();
    std::fs::write(
        infraternal_agent::node_identity::uuid_temporary(&identity.join("key")),
        b"half",
    )
    .unwrap();
    std::os::unix::fs::symlink(
        "set-1",
        infraternal_agent::node_identity::pid_temporary(&identity.join("roster-current")),
    )
    .unwrap();
    let theirs = [
        "notes.1234.new",
        "key.personal.new",
        "key.00000000000000000000000000000000.new",
        "roster-anchor.backup.new",
        "roster-anchor.1234.new",
        "roster-current",
    ];
    for name in theirs {
        std::fs::write(identity.join(name), b"mine").unwrap();
    }
    std::os::unix::fs::symlink("elsewhere", identity.join("roster-current.abc.new")).unwrap();
    std::os::unix::fs::symlink("elsewhere", identity.join("roster-current.4294967296.new"))
        .unwrap();
    std::fs::create_dir(identity.join("rotation-pending")).unwrap();
    std::fs::write(identity.join("rotation-pending").join("notes"), b"mine").unwrap();
    start_over(&join).unwrap();
    kept(&join);
    kept(&identity);
    kept(&identity.join("rotation-pending"));
    for name in theirs {
        assert_eq!(
            std::fs::read(identity.join(name)).unwrap(),
            b"mine",
            "{name}"
        );
    }
    let mut left: Vec<_> = std::fs::read_dir(&identity)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    let mut expected: Vec<_> = theirs
        .iter()
        .chain(&[
            "notes",
            "roster-current.abc.new",
            "roster-current.4294967296.new",
            "rotation-pending",
        ])
        .map(|name| (*name).to_owned())
        .collect();
    expected.sort();
    assert_eq!(left, expected);
    assert_eq!(
        infraternal_agent::node_identity::stored_installation(&join).unwrap(),
        None
    );

    // With nothing else there, the identity folder and the pending join go too. A mesh
    // folder alone shows it is an identity: a run can stop after it made the mesh key and
    // before the identity key.
    for name in theirs.iter().chain(&[
        "notes",
        "roster-current.abc.new",
        "roster-current.4294967296.new",
    ]) {
        std::fs::remove_file(identity.join(name)).unwrap();
    }
    std::fs::remove_dir_all(identity.join("rotation-pending")).unwrap();
    let holder = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    drop(holder);
    std::fs::remove_file(identity.join("key")).unwrap();
    std::fs::remove_file(&notes).unwrap();
    start_over(&join).unwrap();
    assert!(std::fs::symlink_metadata(&join).is_err());
}

/// The pending join is cleared only inside a folder no other account can change (#801 L1):
/// one reached through a link, or one group or others can write, is refused by every clear
/// before anything is removed, and the pending join stays as it was. In a folder of the
/// account's own that only it can write, the same empty pending join goes.
#[test]
fn the_pending_join_is_cleared_only_in_a_folder_no_other_account_can_change() {
    let root = Scratch::new();
    let real = root.0.join("state");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
    let join = real.join("join");
    open_join_folder(&join).unwrap();
    let linked = root.0.join("linked");
    std::os::unix::fs::symlink(&real, &linked).unwrap();
    let through_link = linked.join("join");
    assert!(start_over(&through_link).is_err());
    assert!(clear_pending_join(&through_link, MarkerProof::Absent).is_err());
    assert!(join.is_dir());
    for mode in [0o775, 0o757] {
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(mode)).unwrap();
        let refused = start_over(&join).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
        assert!(
            refused.to_string().starts_with(&format!(
                "another account can change {}, the folder the pending join is in.",
                real.display()
            )),
            "{refused}"
        );
        assert!(clear_pending_join(&join, MarkerProof::Absent).is_err());
        assert!(join.is_dir(), "{mode:o}");
    }
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
    start_over(&join).unwrap();
    assert!(std::fs::symlink_metadata(&join).is_err());
}

/// The shared removal of a pending-join file after it was read (#801 L1, the Mac install
/// journal's way out of the join, #876): the read goes through the held folder and says
/// which file it was, and the removal takes that file and nothing else. A file put at the
/// name since, even with the same bytes, stays; so does a folder; a link or a folder at the
/// name is refused by the read; and nothing there is `Absent`.
#[test]
fn the_shared_file_unlink_removes_only_the_file_it_read() {
    use super::join_dir::{JoinDir, Unlinked};
    let root = Scratch::new();
    let join = root.0.join("join");
    open_join_folder(&join).unwrap();
    let dir = JoinDir::open(&join).unwrap().unwrap();
    let name = "journal";
    assert!(dir.open_file(name).unwrap().is_none());
    std::fs::write(join.join(name), b"entry").unwrap();
    let (_, read) = dir.open_file(name).unwrap().unwrap();
    // Replaced after the read by another file with the same bytes: it stays.
    std::fs::write(join.join("replacement"), b"entry").unwrap();
    std::fs::rename(join.join("replacement"), join.join(name)).unwrap();
    assert_eq!(dir.unlink_file(name, read).unwrap(), Unlinked::Kept);
    assert_eq!(std::fs::read(join.join(name)).unwrap(), b"entry");
    // The file that was read goes.
    let (_, read) = dir.open_file(name).unwrap().unwrap();
    assert_eq!(dir.unlink_file(name, read).unwrap(), Unlinked::Removed);
    assert!(std::fs::symlink_metadata(join.join(name)).is_err());
    assert_eq!(dir.unlink_file(name, read).unwrap(), Unlinked::Absent);
    // A folder at the name is never removed, and a link or a folder is never read.
    std::fs::create_dir(join.join(name)).unwrap();
    assert!(dir.open_file(name).is_err());
    assert_eq!(dir.unlink_file(name, read).unwrap(), Unlinked::Kept);
    assert!(join.join(name).is_dir());
    std::fs::remove_dir(join.join(name)).unwrap();
    std::fs::write(root.0.join("elsewhere"), b"entry").unwrap();
    std::os::unix::fs::symlink(root.0.join("elsewhere"), join.join(name)).unwrap();
    assert!(dir.open_file(name).is_err());
    assert_eq!(std::fs::read(root.0.join("elsewhere")).unwrap(), b"entry");
}

/// The agent's own folders go whole when a proven identity is retired (#801 L1), and that
/// never reaches outside them: a link inside `mesh/` or `roster/` to a folder or a file
/// elsewhere is refused by the check before a start-over, and one made after that check is
/// unlinked itself by the removal, and what it points to stays, whole.
#[test]
fn retiring_the_agent_folders_never_follows_a_link_out_of_them() {
    use super::join_dir::JoinDir;
    use std::os::unix::fs::symlink;
    let root = Scratch::new();
    let join = root.0.join("join");
    open_join_folder(&join).unwrap();
    let outside = root.0.join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("notes"), b"mine").unwrap();
    let identity = join.join(IDENTITY_FOLDER);
    std::fs::create_dir_all(identity.join("mesh").join("state")).unwrap();
    std::fs::create_dir(identity.join("roster")).unwrap();
    symlink(
        &outside,
        identity.join("mesh").join("state").join("to-folder"),
    )
    .unwrap();
    symlink(
        outside.join("notes"),
        identity.join("mesh").join("state").join("to-file"),
    )
    .unwrap();
    symlink(&outside, identity.join("roster").join("to-folder")).unwrap();
    let dir = JoinDir::open(&join).unwrap().unwrap();
    // A mesh folder alone shows it is an identity.
    let found = dir.identity(|| false).unwrap().unwrap();
    assert!(found.proven);
    // The check before a start-over refuses a link anywhere in these folders; the removal
    // itself, for a link made after that check, unlinks it and never follows it.
    let refused = dir.check_agent_folders(found).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
    assert!(
        refused.to_string().ends_with(
            "so up changed nothing in it; report this before you run infraternal up again"
        ),
        "{refused}"
    );
    dir.retire_identity(found).unwrap();
    assert_eq!(dir.close().unwrap(), Cleared::Removed);
    assert!(std::fs::symlink_metadata(&join).is_err());
    assert_eq!(std::fs::read(outside.join("notes")).unwrap(), b"mine");
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
}

/// Every file in the folder `folder`, by name, with its bytes: what a refused start-over
/// must leave as it was.
#[cfg(feature = "plugin-mesh")]
fn files_in(folder: &Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), std::fs::read(entry.path()).unwrap())
        })
        .collect();
    files.sort();
    files
}

/// A start-over checks every agent folder that goes whole before it removes anything (#801
/// L1): when the identity folder, the mesh folder, the roster store, a set folder deep inside it or the sets
/// folder is on another device (something mounted there; the test marks it so through
/// `join_dir`'s test seam), `up --start-over` stops with the device named and the pending
/// join is exactly as it was: the mesh key and the rest of the mesh folder, the settle
/// marker, the installation ID. Once nothing reads as mounted, the same start-over clears it.
#[cfg(feature = "plugin-mesh")]
#[test]
fn a_mounted_agent_folder_stops_the_start_over_before_anything_is_removed() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    let root = Scratch::new();
    let join = root.0.join("join");
    let holder = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    let installation = Some(uuid::Uuid::from_bytes(holder.offer().installation_id.0));
    drop(holder);
    let identity = join.join(IDENTITY_FOLDER);
    let mesh = identity.join("mesh");
    let set = identity.join("roster").join("sets").join("set-1");
    std::fs::create_dir_all(&set).unwrap();
    std::fs::write(set.join("roster"), b"signed").unwrap();
    std::fs::create_dir(identity.join("roster-sets")).unwrap();
    write_marker(&join, &[7; 32]);
    let mesh_files = files_in(&mesh);
    assert!(!mesh_files.is_empty(), "the offer made no mesh key");
    for (folder, name) in [
        (identity.clone(), IDENTITY_FOLDER),
        (mesh.clone(), "mesh"),
        (identity.join("roster"), "roster"),
        (set.clone(), "set-1"),
        (identity.join("roster-sets"), "roster-sets"),
    ] {
        seem_mounted(&folder);
        let refused = start_over(&join).unwrap_err();
        seem_unmounted();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{name}");
        assert_eq!(
            refused.to_string(),
            format!(
                "{name} is on another device (something is mounted there), so up removed nothing in it; report this before you run infraternal up again"
            )
        );
        assert_eq!(
            files_in(&mesh),
            mesh_files,
            "{name}: the mesh folder changed"
        );
        assert!(marked(&join), "{name}: the marker went");
        assert_eq!(
            infraternal_agent::node_identity::stored_installation(&join).unwrap(),
            installation,
            "{name}"
        );
        assert_eq!(
            std::fs::read(set.join("roster")).unwrap(),
            b"signed",
            "{name}"
        );
    }
    start_over(&join).unwrap();
    assert!(std::fs::symlink_metadata(&join).is_err());
}

/// A start-over leaves an identity it can't show is infraternal's whole, and so never checks
/// or touches what is in it (#801 L1): a file at the identity folder's name, and a folder there
/// with no key the agent can read and no mesh folder, even when a folder in it reads as on
/// another device (marked so through `join_dir`'s test seam). The start-over goes through, the
/// marker goes, and the identity stays as it was, named as something this install didn't make.
#[test]
fn a_start_over_leaves_an_unproven_identity_whole_and_unchecked() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    for as_folder in [false, true] {
        let root = Scratch::new();
        let join = root.0.join("join");
        open_join_folder(&join).unwrap();
        let identity = join.join(IDENTITY_FOLDER);
        let roster = identity.join("roster");
        if as_folder {
            std::fs::create_dir_all(&roster).unwrap();
            std::fs::write(roster.join("notes"), b"mine").unwrap();
            seem_mounted(&roster);
        } else {
            std::fs::write(&identity, b"mine").unwrap();
        }
        write_marker(&join, &[7; 32]);
        let cleared = start_over(&join);
        seem_unmounted();
        cleared.unwrap();
        assert!(!marked(&join), "as folder {as_folder}");
        if as_folder {
            assert_eq!(std::fs::read(roster.join("notes")).unwrap(), b"mine");
        } else {
            assert_eq!(std::fs::read(&identity).unwrap(), b"mine");
        }
    }
}

/// A fresh offer checks the pending identity's folders before it makes any key in them (#801
/// L1): with no settle marker and the identity folder or its empty mesh folder on another
/// device (marked so through `join_dir`'s test seam), the offer is refused with the folder
/// named, and neither the identity key nor the mesh key is written into it. With nothing
/// marked, the same offer goes through and makes the mesh key.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[test]
fn a_mounted_pending_identity_gets_no_fresh_key() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    use std::os::unix::fs::DirBuilderExt as _;
    for name in [IDENTITY_FOLDER, MESH_FOLDER] {
        let root = Scratch::new();
        let join = root.0.join("join");
        open_join_folder(&join).unwrap();
        let identity = join.join(IDENTITY_FOLDER);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(identity.join(MESH_FOLDER))
            .unwrap();
        let mounted = if name == MESH_FOLDER {
            identity.join(MESH_FOLDER)
        } else {
            identity.clone()
        };
        seem_mounted(&mounted);
        let offered = fresh_holder(&join, "build-01".to_owned(), false);
        seem_unmounted();
        let Err(refused) = offered else {
            panic!("{name}: the offer made its keys in a mounted folder");
        };
        assert_eq!(
            refused.to_string(),
            format!(
                "{name} is on another device (something is mounted there), so up removed nothing in it; report this before you run infraternal up again"
            )
        );
        assert_eq!(
            tree_of(&identity),
            [(std::path::PathBuf::from(MESH_FOLDER), None)],
            "{name}"
        );
        fresh_holder(&join, "build-01".to_owned(), false).unwrap();
        assert!(
            identity
                .join(MESH_FOLDER)
                .join("mesh-private-key")
                .is_file(),
            "{name}"
        );
    }
}

/// The same check on a Mac (#876), whose offer makes its mesh key through its own arm
/// (`macos_key::ensure_join_key`, with no device check of its own): with the identity folder
/// or its empty mesh folder on another device, the offer is refused before either key is
/// written, and with nothing marked the same offer makes the key under its Mac name.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[test]
fn a_mounted_pending_identity_gets_no_fresh_key_on_a_mac() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    use std::os::unix::fs::DirBuilderExt as _;
    for name in [IDENTITY_FOLDER, MESH_FOLDER] {
        let root = Scratch::new();
        let join = root.0.join("join");
        open_join_folder(&join).unwrap();
        let identity = join.join(IDENTITY_FOLDER);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(identity.join(MESH_FOLDER))
            .unwrap();
        let mounted = if name == MESH_FOLDER {
            identity.join(MESH_FOLDER)
        } else {
            identity.clone()
        };
        seem_mounted(&mounted);
        let offered = fresh_holder(&join, "build-01".to_owned(), false);
        seem_unmounted();
        let Err(refused) = offered else {
            panic!("{name}: the offer made its keys in a mounted folder");
        };
        assert_eq!(
            refused.to_string(),
            format!(
                "{name} is on another device (something is mounted there), so up removed nothing in it; report this before you run infraternal up again"
            )
        );
        assert_eq!(
            tree_of(&identity),
            [(std::path::PathBuf::from(MESH_FOLDER), None)],
            "{name}"
        );
        fresh_holder(&join, "build-01".to_owned(), false).unwrap();
        assert!(
            identity.join(MESH_FOLDER).join(MAC_KEY_FILE).is_file(),
            "{name}"
        );
    }
}

/// The removal itself keeps the same-device rule (#801 L1), for anything that changed after
/// the check before it: retiring an identity whose roster store holds a folder on another
/// device (marked so through the test seam) stops there, and what that folder holds stays.
#[test]
fn the_agent_folders_are_removed_only_on_the_pending_joins_device() {
    use super::join_dir::{JoinDir, seem_mounted, seem_unmounted};
    let root = Scratch::new();
    let join = root.0.join("join");
    open_join_folder(&join).unwrap();
    let identity = join.join(IDENTITY_FOLDER);
    let set = identity.join("roster").join("sets").join("set-1");
    std::fs::create_dir_all(&set).unwrap();
    std::fs::create_dir(identity.join("mesh")).unwrap();
    std::fs::write(set.join("roster"), b"signed").unwrap();
    let dir = JoinDir::open(&join).unwrap().unwrap();
    let found = dir.identity(|| false).unwrap().unwrap();
    seem_mounted(&set);
    let refused = dir.retire_identity(found).unwrap_err();
    seem_unmounted();
    assert!(
        refused
            .to_string()
            .starts_with("set-1 is on another device"),
        "{refused}"
    );
    assert_eq!(std::fs::read(set.join("roster")).unwrap(), b"signed");
}

/// Every file and folder under `folder`, by path relative to it, with each file's bytes:
/// what a refused recovery or undo must leave as it was. A link is listed, never followed.
#[cfg(feature = "plugin-mesh")]
fn tree_of(folder: &Path) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    let mut found = Vec::new();
    let mut pending = vec![folder.to_owned()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
            let relative = path.strip_prefix(folder).unwrap().to_owned();
            if kind.is_dir() {
                pending.push(path);
                found.push((relative, None));
            } else if kind.is_file() {
                found.push((relative, Some(std::fs::read(&path).unwrap())));
            } else {
                found.push((relative, None));
            }
        }
    }
    found.sort();
    found
}

/// A settle cut off after its pin (a crash before the commit) leaves a marker that matches
/// the identity, so the next `up`, `--start-over` included, recovers it before anything else
/// (#801 L1). When a folder in that identity is on another device (the roster store, or a
/// folder deep in it; marked so through `join_dir`'s test seam), recovery stops before it
/// changes anything, wherever the identity is: still in the pending join (cut off before the
/// move) or already in the agent's folder (after it). The identity's whole tree, the mounted
/// folder's contents and the mesh key among it, the marker, the pin and the installation ID
/// all stay. With nothing marked, the same recovery takes the settle back.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn a_mounted_agent_folder_stops_recovery_before_anything_changes() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    for moved in [false, true] {
        let root = Scratch::new();
        let (join, _, settle, agent) = settled_join(&root).await;
        if moved {
            settle.apply(&agent).unwrap();
        } else {
            settle.mark().unwrap();
            host_roster::pin_link_join(&settle.join, &settle.accepted).unwrap();
            settle.bind_mesh_key(&agent).unwrap();
        }
        let identity = (if moved { &agent } else { &join }).join(IDENTITY_FOLDER);
        let nested = identity.join("roster").join("mounted");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(nested.join("notes"), b"theirs").unwrap();
        let before = tree_of(&identity);
        for (folder, name) in [
            (identity.join("roster"), "roster"),
            (nested.clone(), "mounted"),
        ] {
            seem_mounted(&folder);
            let refused = recovered(&join, &agent, InstallState::Unfinished).unwrap_err();
            seem_unmounted();
            assert_eq!(
                refused.to_string(),
                format!(
                    "{name} is on another device (something is mounted there), so up removed nothing in it; report this before you run infraternal up again"
                ),
                "moved {moved}"
            );
            assert_eq!(tree_of(&identity), before, "moved {moved}, {name}");
            assert!(marked(&join), "moved {moved}, {name}: the marker went");
            assert_eq!(
                infraternal_agent::node_identity::stored_installation(identity.parent().unwrap())
                    .unwrap(),
                Some(settle.installation()),
                "moved {moved}, {name}"
            );
        }
        std::fs::remove_dir_all(&nested).unwrap();
        assert_eq!(
            recovered(&join, &agent, InstallState::Unfinished).unwrap(),
            Recovered::Fresh,
            "moved {moved}"
        );
        assert!(!marked(&join));
    }
}

/// The settle checks the pending identity before it writes its marker (#801 L1): with the
/// roster store on another device (the test seam), or a link to an outside set inside
/// `roster-sets`, the settle is refused before the marker, the pin or the move, and the
/// service is never started. The pending identity stays as it was, nothing reaches the
/// agent's folder, and the outside set stays.
#[cfg(feature = "plugin-mesh")]
#[tokio::test]
async fn a_refused_pending_identity_stops_the_settle_before_its_marker() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    const SET: &str = "0123456789abcdef0123456789abcdef";
    for linked in [false, true] {
        let root = Scratch::new();
        let (join, _, settle, agent) = settled_join(&root).await;
        let identity = join.join(IDENTITY_FOLDER);
        let outside = root.0.join("outside");
        std::fs::create_dir_all(outside.join("roster")).unwrap();
        std::fs::write(outside.join("roster-anchor"), b"their anchor").unwrap();
        let (name, sets) = if linked {
            std::fs::create_dir_all(identity.join("roster-sets")).unwrap();
            std::os::unix::fs::symlink(&outside, identity.join("roster-sets").join(SET)).unwrap();
            (
                "is a link where up expects this device's own folders, so up changed nothing in it",
                true,
            )
        } else {
            std::fs::create_dir_all(identity.join("roster")).unwrap();
            seem_mounted(&identity.join("roster"));
            (
                "is on another device (something is mounted there), so up removed nothing in it",
                false,
            )
        };
        let before = tree_of(&identity);
        let outside_before = tree_of(&outside);
        let mut started = false;
        let result = activate_settled(
            Some(&settle),
            &agent,
            &mut (),
            |&mut ()| {
                started = true;
                Ok(())
            },
            |&mut ()| panic!("nothing started, so nothing is stopped"),
            |&mut ()| panic!("the installer is held only after a refused undo"),
        );
        seem_unmounted();
        let refused = result.unwrap_err();
        assert!(left_unchanged(&refused), "linked {linked}");
        assert_eq!(
            refused.to_string(),
            format!(
                "{} {name}; report this before you run infraternal up again",
                if sets { SET } else { "roster" }
            )
        );
        assert!(!started, "linked {linked}: the service started");
        assert!(!marked(&join), "linked {linked}: the marker was written");
        assert_eq!(tree_of(&identity), before, "linked {linked}");
        assert_eq!(tree_of(&outside), outside_before, "linked {linked}");
        assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_err());
        assert_eq!(
            infraternal_agent::node_identity::stored_installation(&join).unwrap(),
            Some(settle.installation())
        );
    }
}

/// A link where the identity or one of the agent's folders belongs (#801 L1), pointing at a
/// copy outside: at the identity's own name, at the mesh folder's, or as a roster set inside
/// `roster-sets`. Recovery and the undo, with the identity moved into the agent's folder,
/// and a start-over of the pending join all stop before anything changes: the key, the mesh
/// files and the roster behind the link stay byte for byte, and so does the marker. With
/// the link gone and the folder back, the same undo takes the settle back.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn a_link_in_the_identity_stops_recovery_the_undo_and_a_start_over() {
    const SET: &str = "0123456789abcdef0123456789abcdef";
    for at in ["node-identity", "mesh", SET] {
        let root = Scratch::new();
        let (join, _, settle, agent) = settled_join(&root).await;
        settle.apply(&agent).unwrap();
        let identity = agent.join(IDENTITY_FOLDER);
        let outside = root.0.join("outside");
        std::fs::create_dir(&outside).unwrap();
        let (linked, moved) = match at {
            "node-identity" => (identity.clone(), outside.join(IDENTITY_FOLDER)),
            "mesh" => (identity.join(MESH_FOLDER), outside.join(MESH_FOLDER)),
            _ => {
                let set = outside.join(SET);
                std::fs::create_dir_all(set.join("roster")).unwrap();
                std::fs::write(set.join("roster-anchor"), b"their anchor").unwrap();
                std::fs::create_dir(identity.join("roster-sets")).unwrap();
                (identity.join("roster-sets").join(SET), set)
            }
        };
        if at != SET {
            std::fs::rename(&linked, &moved).unwrap();
        }
        std::os::unix::fs::symlink(&moved, &linked).unwrap();
        let before = tree_of(&outside);
        let text = format!(
            "{at} is a link where up expects this device's own folders, so up changed nothing in it; report this before you run infraternal up again"
        );
        let refused = recovered(&join, &agent, InstallState::Unfinished).unwrap_err();
        assert_eq!(refused.to_string(), text, "recovery, {at}");
        let refused = settle.undo(&agent).unwrap_err();
        assert_eq!(refused.to_string(), text, "undo, {at}");
        assert_eq!(tree_of(&outside), before, "{at}");
        assert!(marked(&join), "{at}: the marker went");
        std::fs::remove_file(&linked).unwrap();
        if at == SET {
            std::fs::remove_dir(identity.join("roster-sets")).unwrap();
        } else {
            std::fs::rename(&moved, &linked).unwrap();
        }
        assert_eq!(settle.undo(&agent).unwrap(), Undone::Kept, "{at}");
        assert!(!marked(&join), "{at}");
        // Back in the pending join, the same link stops a start-over before the mesh crate's
        // retirement or any removal, the identity's own name included: the settle marker
        // beside it stays.
        let pending = join.join(IDENTITY_FOLDER);
        let linked = if at == "node-identity" {
            pending.clone()
        } else {
            pending.join(linked.strip_prefix(&identity).unwrap())
        };
        if at == SET {
            std::fs::create_dir(pending.join("roster-sets")).unwrap();
        } else {
            std::fs::rename(&linked, &moved).unwrap();
        }
        std::os::unix::fs::symlink(moved.as_path(), linked.as_path()).unwrap();
        write_marker(&join, &settle.offer);
        let before = tree_of(&outside);
        let pending_before = tree_of(&join);
        let refused = start_over(&join).unwrap_err();
        assert_eq!(refused.to_string(), text, "start over, {at}");
        assert_eq!(tree_of(&outside), before, "start over, {at}");
        assert_eq!(tree_of(&join), pending_before, "start over, {at}");
        assert!(marked(&join), "start over, {at}: the marker went");
    }
}

/// Put something other than a plain file at `at` (#801 L1 tests): the file that is there
/// moves to `copy`, outside the identity, and `at` becomes a folder (`as_folder`) or a link
/// to `copy`; with nothing there, `copy` is a new file someone else wrote. Says whether a
/// file was there, for [`take_away`].
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn put_in_the_way(at: &Path, copy: &Path, as_folder: bool) -> bool {
    std::fs::create_dir_all(at.parent().unwrap()).unwrap();
    let had = std::fs::symlink_metadata(at).is_ok();
    if had {
        std::fs::rename(at, copy).unwrap();
    } else {
        std::fs::write(copy, b"someone else's file").unwrap();
    }
    if as_folder {
        std::fs::create_dir(at).unwrap();
    } else {
        std::os::unix::fs::symlink(copy, at).unwrap();
    }
    had
}

/// Undo [`put_in_the_way`]: remove the folder or the link at `at`, and move the file that was
/// there back from `copy`.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
fn take_away(at: &Path, copy: &Path, as_folder: bool, had: bool) {
    if as_folder {
        std::fs::remove_dir(at).unwrap();
    } else {
        std::fs::remove_file(at).unwrap();
    }
    if had {
        std::fs::rename(copy, at).unwrap();
    }
}

/// A key, the anchor or another file the agent keeps in the identity that is not a plain file
/// (#801 L1): a link to a copy outside at the identity key, the anchor, a set's anchor, the
/// genesis deployment file, the mesh key by its Linux or its Mac name, or another mesh file;
/// or a folder where the identity key, a set's anchor, the Mac mesh key or another mesh file
/// belongs (the mesh crate keeps only plain files there). With the identity moved
/// into the agent's folder, recovery and the undo refuse before anything changes, the undo as
/// [`Unchanged`] (so a failed start holds the installer instead of its rollback taking the
/// identity); back in the pending join, so does a start-over. The copy outside, the identity
/// and the marker stay as they were, and once the entry is taken away the same undo takes
/// the settle back.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn a_key_that_is_not_a_plain_file_stops_recovery_the_undo_and_a_start_over() {
    for (leaf, as_folder) in [
        ("key", false),
        ("key", true),
        ("roster-anchor", false),
        (
            "roster-sets/0123456789abcdef0123456789abcdef/roster-anchor",
            false,
        ),
        (
            "roster-sets/0123456789abcdef0123456789abcdef/roster-anchor",
            true,
        ),
        ("genesis-deployment", false),
        ("mesh/mesh-private-key", false),
        ("mesh/mesh-wireguard.key", false),
        ("mesh/mesh-wireguard.key", true),
        ("mesh/mesh-public.json", false),
        ("mesh/mesh-public.json", true),
    ] {
        let case = format!("{leaf}, folder {as_folder}");
        let root = Scratch::new();
        let (join, _, settle, agent) = settled_join(&root).await;
        settle.apply(&agent).unwrap();
        let identity = agent.join(IDENTITY_FOLDER);
        let outside = root.0.join("outside");
        std::fs::create_dir(&outside).unwrap();
        let copy = outside.join("copy");
        let at = identity.join(leaf);
        let had = put_in_the_way(&at, &copy, as_folder);
        let name = at.file_name().unwrap().to_str().unwrap().to_owned();
        let text = format!(
            "{name} is a link or not a plain file where up expects one of this device's own files, so up changed nothing in it; report this before you run infraternal up again"
        );
        let outside_before = tree_of(&outside);
        let before = tree_of(&identity);
        let refused = recovered(&join, &agent, InstallState::Unfinished).unwrap_err();
        assert_eq!(refused.to_string(), text, "recovery, {case}");
        let refused = settle.undo(&agent).unwrap_err();
        assert!(left_unchanged(&refused), "undo, {case}");
        assert_eq!(refused.to_string(), text, "undo, {case}");
        assert_eq!(tree_of(&outside), outside_before, "{case}");
        assert_eq!(tree_of(&identity), before, "{case}");
        assert!(marked(&join), "{case}: the marker went");
        take_away(&at, &copy, as_folder, had);
        assert_eq!(settle.undo(&agent).unwrap(), Undone::Kept, "{case}");
        assert!(!marked(&join), "{case}");
        // Back in the pending join, the same entry stops a start-over before the mesh crate's
        // retirement or any removal.
        let at = join.join(IDENTITY_FOLDER).join(leaf);
        put_in_the_way(&at, &copy, as_folder);
        write_marker(&join, &settle.offer);
        // The undo took the anchor back, so the copy may be new: look at it again.
        let outside_before = tree_of(&outside);
        let pending_before = tree_of(&join);
        let refused = start_over(&join).unwrap_err();
        assert_eq!(refused.to_string(), text, "start over, {case}");
        assert_eq!(tree_of(&join), pending_before, "start over, {case}");
        assert_eq!(tree_of(&outside), outside_before, "start over, {case}");
    }
}

/// A file the agent, the mesh crate or the roster store opens by path (#801 L1), on another
/// device (a file mounted over it; marked so through `join_dir`'s test seam): the identity
/// key, the anchor, the mesh key or a file of the roster store; or a link to a copy outside
/// in place of a roster store file. With the identity moved into the agent's folder,
/// recovery and the undo refuse before anything changes, the undo as [`Unchanged`], and
/// the marker stays. With nothing marked and the file back, the same undo takes the settle
/// back.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn a_mounted_file_or_a_link_in_the_store_stops_recovery_and_the_undo() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    for (leaf, linked) in [
        ("key", false),
        ("roster-anchor", false),
        ("mesh/mesh-private-key", false),
        ("roster", false),
        ("roster", true),
    ] {
        let case = format!("{leaf}, linked {linked}");
        let root = Scratch::new();
        let (join, _, settle, agent) = settled_join(&root).await;
        settle.apply(&agent).unwrap();
        let identity = agent.join(IDENTITY_FOLDER);
        let mut at = identity.join(leaf);
        if leaf == "roster" {
            // The first file of the roster store the pin wrote.
            at = std::fs::read_dir(&at)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.is_file())
                .min()
                .unwrap();
        }
        let name = at.file_name().unwrap().to_str().unwrap().to_owned();
        let copy = root.0.join("copy");
        let text = if linked {
            std::fs::rename(&at, &copy).unwrap();
            std::os::unix::fs::symlink(&copy, &at).unwrap();
            format!(
                "{name} is a link or not a plain file where up expects one of this device's own files, so up changed nothing in it; report this before you run infraternal up again"
            )
        } else {
            seem_mounted(&at);
            format!(
                "{name} is on another device (something is mounted there), so up removed nothing in it; report this before you run infraternal up again"
            )
        };
        let before = tree_of(&identity);
        let recovery = recovered(&join, &agent, InstallState::Unfinished);
        let undo = settle.undo(&agent);
        seem_unmounted();
        assert_eq!(recovery.unwrap_err().to_string(), text, "recovery, {case}");
        let refused = undo.unwrap_err();
        assert!(left_unchanged(&refused), "undo, {case}");
        assert_eq!(refused.to_string(), text, "undo, {case}");
        assert_eq!(tree_of(&identity), before, "{case}");
        assert!(marked(&join), "{case}: the marker went");
        if linked {
            std::fs::remove_file(&at).unwrap();
            std::fs::rename(&copy, &at).unwrap();
        }
        assert_eq!(settle.undo(&agent).unwrap(), Undone::Kept, "{case}");
        assert!(!marked(&join), "{case}");
    }
}

/// A failed start whose undo refuses (#801 L1; the roster store in the agent's folder on
/// another device through the test seam) holds the installer: `hold` is called once, after
/// `quiesce`, and the error says everything was kept. The identity stays in the agent's
/// folder, whole, with its mesh key, and the marker stays for the next `up`.
#[cfg(feature = "plugin-mesh")]
#[tokio::test]
async fn a_refused_undo_holds_the_installer() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    let identity = agent.join(IDENTITY_FOLDER);
    let mut before = Vec::new();
    let mut steps = Vec::new();
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut steps,
        |steps| {
            steps.push("start");
            seem_mounted(&identity.join("roster"));
            before = tree_of(&identity);
            Err(io::Error::other("the service did not start"))
        },
        |steps| {
            steps.push("quiesce");
            Ok(())
        },
        |steps| steps.push("hold"),
    );
    seem_unmounted();
    let error = result.unwrap_err();
    assert!(kept_for_next_up(&error), "{error}");
    assert!(
        error.to_string().starts_with("roster is on another device"),
        "{error}"
    );
    assert_eq!(steps, ["start", "quiesce", "hold"]);
    assert_eq!(tree_of(&identity), before);
    // The mesh key stays where the settle put it: in the identity's mesh folder on Linux, in
    // the node's state folder on a Mac (#876).
    #[cfg(target_os = "linux")]
    assert!(
        identity
            .join(MESH_FOLDER)
            .join("mesh-private-key")
            .is_file()
    );
    #[cfg(target_os = "macos")]
    assert!(key_in_state(&root.0), "the key left the state folder");
    assert!(marked(&join));
}

/// The undo's first look, for where the identity is (#801 L1): when it fails for any reason
/// other than nothing being there (an I/O error, made through the test seam), the undo
/// refuses as [`Unchanged`] and never takes it to mean the identity is back in the pending
/// join. Through `activate_settled` the installer is then held, and the identity, its mesh
/// key and the marker stay in the agent's folder.
#[cfg(feature = "plugin-mesh")]
#[tokio::test]
async fn a_failed_look_for_the_identity_holds_the_installer() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    let settle = settle.failing_undo_at(UndoStep::Lookup);
    let identity = agent.join(IDENTITY_FOLDER);
    let mut before = Vec::new();
    let mut held = false;
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut held,
        |_installer| {
            before = tree_of(&identity);
            Err(io::Error::other("the service did not start"))
        },
        |_installer| Ok(()),
        |installer| *installer = true,
    );
    let error = result.unwrap_err();
    assert!(kept_for_next_up(&error), "{error}");
    assert_eq!(error.to_string(), "the test stopped the undo here");
    assert!(held, "the installer was not held");
    assert_ne!(
        before,
        Vec::new(),
        "the identity was not in the agent's folder"
    );
    assert_eq!(tree_of(&identity), before);
    assert!(marked(&join));
}

/// Recovery that cannot read the identity it would take back (#801 L1; the test seam fails
/// the read as a transient I/O error would): the run stops with an error that says to run up
/// again, never [`Recovered::StartOver`] (a start-over would retire the approved identity),
/// and the identity and the marker stay as they were. Once the read works, the same recovery
/// takes the settle back.
#[cfg(feature = "plugin-mesh")]
#[tokio::test]
async fn a_failed_read_of_the_identity_never_asks_to_start_over() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let identity = agent.join(IDENTITY_FOLDER);
    let before = tree_of(&identity);
    // The same recovery on each platform: a Mac's reads the identity's offer through the same
    // seam ([`super::recover_settle::recover_mac`], #876).
    #[cfg(target_os = "linux")]
    let recover = || recovered(&join, &agent, InstallState::Unfinished);
    #[cfg(target_os = "macos")]
    let recover = || {
        recovered_mac(
            &root.0,
            &join,
            &agent,
            InstallState::Unfinished,
            Some(settle.offer),
        )
        .0
    };
    super::recover_settle::fail_offer_reads(true);
    let result = recover();
    super::recover_settle::fail_offer_reads(false);
    let error = result.unwrap_err();
    assert_eq!(
        error.to_string(),
        "up could not read this device's identity to recover its join (other error); run infraternal up again, and report this if it happens again"
    );
    assert_eq!(tree_of(&identity), before);
    // A Mac's recovery reads the offer before the key leaves the node's state folder (#876).
    #[cfg(target_os = "macos")]
    assert!(key_in_state(&root.0), "the failed read moved the key");
    assert!(marked(&join));
    assert_eq!(recover().unwrap(), Recovered::Fresh);
}

/// The mesh key in the identity recovery would take back cannot be opened (#801 L1): a real
/// `EACCES` from the system, which a later run may not see. The run stops with an error that
/// says to run up again, never [`Recovered::StartOver`]. A key that breaks a key rule (mode
/// 0644) is one no later run will accept, so recovery asks to start over, with nothing
/// changed. Once the key is right again, the same recovery takes the settle back. The test
/// user must be one the mode binds (not root), as the runner's rows are.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn only_a_mesh_key_that_breaks_a_rule_asks_to_start_over() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let key = agent
        .join(IDENTITY_FOLDER)
        .join(MESH_FOLDER)
        .join("mesh-private-key");
    let set_mode = |mode| {
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set_mode(0o000);
    assert!(
        std::fs::File::open(&key).is_err(),
        "the test user can open a 0000 file; run it as a user the mode binds"
    );
    let error = recovered(&join, &agent, InstallState::Unfinished).unwrap_err();
    assert_eq!(
        error.to_string(),
        "up could not read this device's identity to recover its join (permission denied); run infraternal up again, and report this if it happens again"
    );
    assert!(marked(&join));
    set_mode(0o644);
    let before = tree_of(&agent.join(IDENTITY_FOLDER));
    assert_eq!(
        recovered(&join, &agent, InstallState::Unfinished).unwrap(),
        Recovered::StartOver
    );
    assert_eq!(tree_of(&agent.join(IDENTITY_FOLDER)), before);
    assert!(marked(&join));
    set_mode(0o600);
    assert_eq!(
        recovered(&join, &agent, InstallState::Unfinished).unwrap(),
        Recovered::Fresh
    );
}

/// The installation's own key in the identity recovery would take back cannot be opened
/// (#801 L1): a real `EACCES` from the system. Recovery stops with the same fixed text as a
/// failed read of the offer, naming only the kind and saying to run up again, never the
/// system's own text or [`Recovered::StartOver`]. Once the key can be read, the same recovery
/// takes the settle back. The test user must be one the mode binds (not root), as the
/// runner's rows are.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn an_installation_key_that_cannot_be_opened_says_to_run_up_again() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let key = agent.join(IDENTITY_FOLDER).join("key");
    let mode = std::fs::symlink_metadata(&key).unwrap().mode() & 0o777;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(
        std::fs::File::open(&key).is_err(),
        "the test user can open a 0000 file; run it as a user the mode binds"
    );
    let error = recovered(&join, &agent, InstallState::Unfinished).unwrap_err();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
    assert_eq!(
        error.to_string(),
        "up could not read this device's identity to recover its join (permission denied); run infraternal up again, and report this if it happens again"
    );
    assert!(marked(&join));
    assert_eq!(
        recovered(&join, &agent, InstallState::Unfinished).unwrap(),
        Recovered::Fresh
    );
}

/// Only a refusal that carries its own type means no offer can be made from an identity
/// (#801 L1). An error kind alone never does: not a real `EACCES`, not a machine ID the
/// mesh enrolment could not read (both `PermissionDenied`), not a bare `InvalidData`. An
/// offer that breaks a record rule does.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[test]
fn only_a_typed_refusal_means_no_usable_offer() {
    use super::recover_settle::no_usable_offer;
    use infraternal_plugin_mesh::node::MachineBindingError;
    use std::io::{Error, ErrorKind};
    let transient = [
        Error::from_raw_os_error(nix::libc::EACCES),
        Error::new(ErrorKind::PermissionDenied, MachineBindingError::MissingId),
        Error::from(ErrorKind::PermissionDenied),
        Error::from(ErrorKind::InvalidData),
        Error::new(ErrorKind::InvalidInput, "a field rule, as text"),
    ];
    for error in transient {
        assert!(!no_usable_offer(&error), "{error:?}");
    }
    let refused = Error::new(
        ErrorKind::InvalidInput,
        infraternal_roster::join_link::OfferError::Invalid("a field rule"),
    );
    assert!(no_usable_offer(&refused), "{refused:?}");
}

/// The undo's look for the mesh folder in the agent's folder fails (#801 L1; the test seam
/// fails it as a transient I/O error would): only "nothing there" means no mesh folder to
/// reset, so the undo refuses with nothing changed ([`Unchanged`]) instead of moving the
/// identity back still bound to the failed install's enrolment. The identity, its mesh
/// folder and the marker stay in the agent's folder. Linux only: a Mac's identity keeps no
/// mesh folder in the agent's folder to reset (its key is in the node's state folder, #876).
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn a_failed_look_for_the_mesh_folder_changes_nothing() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    let settle = settle.failing_undo_at(UndoStep::MeshLookup);
    settle.apply(&agent).unwrap();
    let identity = agent.join(IDENTITY_FOLDER);
    let before = tree_of(&identity);
    let refused = settle.undo(&agent).unwrap_err();
    assert!(left_unchanged(&refused), "{refused}");
    assert_eq!(refused.to_string(), "the test stopped the undo here");
    assert!(settle.may_leave_keys_for_rollback());
    assert_eq!(tree_of(&identity), before);
    assert!(identity.join(MESH_FOLDER).is_dir());
    assert!(marked(&join));
}

/// The undo after a failed start (#801 L1) checks the identity's agent folders before it
/// resets the mesh folder or takes back the pin: with the roster store in the agent's folder
/// on another device (marked so through the test seam), the undo fails with nothing changed,
/// so the marker stays for recovery. With nothing marked, the same undo brings it all back.
#[cfg(feature = "plugin-mesh")]
#[tokio::test]
async fn a_mounted_agent_folder_stops_the_undo_before_anything_changes() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let identity = agent.join(IDENTITY_FOLDER);
    let before = tree_of(&identity);
    seem_mounted(&identity.join("roster"));
    let refused = settle.undo(&agent).unwrap_err();
    seem_unmounted();
    assert!(
        refused
            .to_string()
            .starts_with("roster is on another device"),
        "{refused}"
    );
    assert_eq!(tree_of(&identity), before);
    assert!(marked(&join));
    assert!(
        host_roster::holds_anchor(&IdentityHome {
            data: agent.clone(),
            installation: settle.installation(),
        })
        .unwrap()
    );
    assert_eq!(settle.undo(&agent).unwrap(), Undone::Kept);
    assert!(!marked(&join));
    assert!(std::fs::symlink_metadata(&identity).is_err());
}

/// An undo that fails before it moved anything (#801 L1), with a plain error (not a
/// refusal the checks before it typed [`Unchanged`]): the identity is still in the agent's
/// folder, so `activate_settled` holds the installer as for a refusal, and nothing the
/// rollback would remove goes: the identity, its mesh key and the marker all stay.
#[cfg(feature = "plugin-mesh")]
#[tokio::test]
async fn a_failed_undo_holds_the_installer_while_the_identity_is_in_the_agent_folder() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    let settle = settle.failing_undo_at(UndoStep::Reset);
    let identity = agent.join(IDENTITY_FOLDER);
    let mut before = Vec::new();
    let mut held = false;
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut held,
        |_installer| {
            before = tree_of(&identity);
            Err(io::Error::other("the service did not start"))
        },
        |_installer| Ok(()),
        |installer| *installer = true,
    );
    let error = result.unwrap_err();
    assert!(kept_for_next_up(&error), "{error}");
    assert!(!left_unchanged(&error), "{error}");
    assert_eq!(error.to_string(), "the test stopped the undo here");
    assert!(held, "the installer was not held");
    assert!(settle.may_leave_keys_for_rollback());
    assert_ne!(
        before,
        Vec::new(),
        "the identity was not in the agent's folder"
    );
    assert_eq!(tree_of(&identity), before);
    assert!(marked(&join));
}

/// An undo that failed before it moved anything (#901), after which the agent's folder went
/// anyway (the installer is held then, but a run killed at that moment or a person can still
/// remove the folder), the identity with it: the marker stays, and the next run is told to
/// start over, never offered fresh keys while the record is live. Only `--start-over` clears
/// it. This is the failed undo, not [`Undone::StartOver`].
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn a_failed_undo_makes_the_next_run_start_over() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    let settle = settle.failing_undo_at(UndoStep::Reset);
    settle.apply(&agent).unwrap();
    assert_eq!(
        settle.undo(&agent).unwrap_err().to_string(),
        "the test stopped the undo here"
    );
    assert!(marked(&join), "a failed undo left no record");
    std::fs::remove_dir_all(&agent).unwrap();
    assert_eq!(
        recovered(&join, &agent, InstallState::Absent).unwrap(),
        Recovered::StartOver
    );
    assert!(marked(&join), "the refusal must repeat until --start-over");
    assert!(fresh_holder(&join, "build-01".to_owned(), false).is_err());
    let fresh = fresh_holder(&join, "build-01".to_owned(), true).unwrap();
    assert_ne!(fresh.offer().installation_id, offer.installation_id);
}

/// A start that failed after the service came up (#901): the service is
/// stopped and shown stopped before the undo moves anything. When that fails, nothing is
/// undone: the identity and its mesh key stay in the agent's folder, the pin and the marker
/// stay, and the next run recovers once the service is stopped.
#[cfg(feature = "plugin-mesh")]
#[tokio::test]
async fn a_service_left_running_after_a_failed_start_keeps_every_key_in_place() {
    let root = Scratch::new();
    let (join, _offer, settle, agent) = settled_join(&root).await;
    let key = std::fs::read(pending_mesh_key(&join)).unwrap();
    let mut quiesced = 0;
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut quiesced,
        |_| Err(io::Error::other("the service did not start")),
        |count| {
            *count += 1;
            Err(io::Error::other(
                "infraternal-agent.service is still running",
            ))
        },
        |_counter| panic!("the installer is held only after a refused undo"),
    );
    assert_eq!(
        result.unwrap_err().to_string(),
        "infraternal-agent.service is still running"
    );
    assert_eq!(quiesced, 1);
    assert!(marked(&join), "the marker went while the service may run");
    // The pin moved with the identity into the agent's folder, where it stays.
    assert!(
        host_roster::holds_anchor(&IdentityHome {
            data: agent.clone(),
            installation: settle.installation(),
        })
        .unwrap()
    );
    assert!(!join.join(IDENTITY_FOLDER).exists());
    assert_eq!(
        std::fs::read(started_mesh_key(&root.0, &agent)).unwrap(),
        key,
        "the mesh key changed under a running service"
    );
}

/// The stop comes before the undo: when it is shown stopped, the identity is still in the
/// agent's folder at that moment, and the undo then takes it back as before.
#[cfg(feature = "plugin-mesh")]
#[tokio::test]
async fn the_service_is_stopped_before_the_undo_moves_anything() {
    let root = Scratch::new();
    let (join, _offer, settle, agent) = settled_join(&root).await;
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| Err(io::Error::other("the service did not start")),
        |&mut ()| {
            assert!(
                agent.join(IDENTITY_FOLDER).exists(),
                "the undo ran before the service was stopped"
            );
            Ok(())
        },
        |&mut ()| panic!("the installer is held only after a refused undo"),
    );
    assert_eq!(result.unwrap_err().to_string(), "the service did not start");
    assert!(join.join(IDENTITY_FOLDER).exists());
    assert!(!agent.join(IDENTITY_FOLDER).exists());
    assert!(!marked(&join));
}

/// An undo that moved the identity back and failed before it took the pin back: the next run
/// finishes the undo (taking back the pin again harms nothing) and offers the same keys, and a
/// run after that finds nothing to do.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn an_undo_cut_off_after_the_move_back_is_finished_next_time() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    let settle = settle.failing_undo_at(UndoStep::Unpin);
    activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| Err(io::Error::other("the service did not start")),
        |&mut ()| Ok(()),
        |&mut ()| panic!("the installer is held only after a refused undo"),
    )
    .unwrap_err();
    assert!(!settle.may_leave_keys_for_rollback());
    assert!(marked(&join));
    assert!(host_roster::holds_anchor(&settle.join).unwrap());
    std::fs::remove_dir_all(&agent).unwrap();
    for _ in 0..2 {
        host_roster::pin_link_join(&settle.join, &settle.accepted).ok();
        write_marker(&join, &settle.offer);
        assert_eq!(
            recovered(&join, &agent, InstallState::Absent).unwrap(),
            Recovered::Fresh
        );
    }
    assert!(!marked(&join));
    assert!(!host_roster::holds_anchor(&settle.join).unwrap());
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer);
}

/// A marker beside an agent folder that holds the identity but no install records (JU5's fixture; #901).
/// When the identity is this settle's own, it is orphaned:
/// recovery moves nothing by itself and the fresh path is not taken; once the folder is set
/// aside into the pending join, the join starts over and the retired folder is kept. When the
/// identity is not this settle's, the folder is someone else's: an error that moves nothing.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn an_identity_in_an_unrecorded_agent_folder_is_retired_only_when_it_is_ours() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    assert_eq!(
        recovered(&join, &agent, InstallState::Absent).unwrap(),
        Recovered::Orphaned
    );
    assert!(marked(&join));
    assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_ok());
    assert!(fresh_holder(&join, "build-01".to_owned(), false).is_err());

    let ours = std::fs::read(join.join(SETTLING)).unwrap();
    write_marker(&join, &[7; 32]);
    let error = recovered(&join, &agent, InstallState::Absent).unwrap_err();
    assert!(foreign_agent_folder(&error), "{error}");
    assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_ok());
    assert!(marked(&join));

    write_marker(&join, &ours);
    // What `up::install::set_aside` leaves (its checks and moves are tested with `up`'s
    // entry): the whole folder kept in the pending join as `retired-1/agent`.
    std::fs::create_dir(join.join("retired-1")).unwrap();
    std::fs::rename(&agent, join.join("retired-1/agent")).unwrap();
    assert!(std::fs::symlink_metadata(join.join("retired-1/agent").join(IDENTITY_FOLDER)).is_ok());
    assert_eq!(
        recovered(&join, &agent, InstallState::Absent).unwrap(),
        Recovered::StartOver
    );
    let fresh = fresh_holder(&join, "build-01".to_owned(), true).unwrap();
    assert!(std::fs::symlink_metadata(join.join("retired-1/agent").join(IDENTITY_FOLDER)).is_ok());
    assert_ne!(
        fresh.offer().installation_id.0,
        settle.installation().into_bytes(),
        "the start-over reused the retired identity"
    );
}

/// The marker's digest is rebuilt from the identity on disk alone, whatever name the run gave
/// the device: r7 on build-std found the marker holding the named offer's digest, so every
/// recovery that should have taken the identity back started over instead.
#[cfg(feature = "plugin-mesh")]
#[tokio::test]
async fn a_marker_is_rebuilt_from_the_identity_alone() {
    let root = Scratch::new();
    let (join, offer, settle, _agent) = settled_join(&root).await;
    assert_ne!(
        offer.name, "device",
        "the fixture must name the device otherwise"
    );
    settle.mark().unwrap();
    let rebuilt = host_roster::own_offer(&settle.join, "another-name".to_owned()).unwrap();
    // The digest, then the installation ID, which key rotation never changes (#801 L1).
    let marker = std::fs::read(join.join(SETTLING)).unwrap();
    assert_eq!(marker[..32], settle_digest(&rebuilt));
    assert_eq!(marker[32..], *settle.installation().as_bytes());
    assert_ne!(settle_digest(&offer), offer.digest());
}

/// An identity in both folders: nothing can tell which one joined, so nothing changes and the
/// error names both folders. An identity whose keys are not the marker's is never taken back.
#[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
#[tokio::test]
async fn an_identity_in_both_folders_or_with_other_keys_is_not_taken_back() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    std::fs::create_dir(join.join(IDENTITY_FOLDER)).unwrap();
    let error = recovered(&join, &agent, InstallState::Unfinished).unwrap_err();
    let text = error.to_string();
    assert!(text.contains(&agent.display().to_string()), "{text}");
    assert!(text.contains(&join.display().to_string()), "{text}");
    assert!(marked(&join));
    assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_ok());

    std::fs::remove_dir(join.join(IDENTITY_FOLDER)).unwrap();
    write_marker(&join, &[7; 32]);
    assert_eq!(
        recovered(&join, &agent, InstallState::Unfinished).unwrap(),
        Recovered::StartOver
    );
    assert!(
        std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_ok(),
        "an identity with other keys moved"
    );
}

/// Without a marker there is nothing to recover, whatever the install's state.
#[cfg(target_os = "linux")]
#[test]
fn no_marker_means_nothing_to_recover() {
    let root = Scratch::new();
    let join = root.0.join("join");
    let agent = agent_folder(&root.0);
    for install in [
        InstallState::Absent,
        InstallState::Unfinished,
        InstallState::Committed,
    ] {
        assert_eq!(
            super::recover_settle::recover_with(
                &join,
                &agent,
                install,
                #[cfg(feature = "plugin-mesh")]
                test_enrolment
            )
            .unwrap(),
            Recovered::Nothing
        );
    }
}

/// A marker that is no file `up` wrote (a FIFO, one others may read, one
/// with a second link) is an error that keeps it and changes nothing, never "start over",
/// and a FIFO is refused at once instead of hanging recovery. Contents that are no digest
/// are the bad-digest case, which starts over.
#[test]
#[cfg(target_os = "linux")]
fn a_marker_up_did_not_write_is_an_error_not_a_start_over() {
    let root = Scratch::new();
    let join = root.0.join("join");
    let agent = agent_folder(&root.0);
    open_join_folder(&join).unwrap();
    let marker = join.join(SETTLING);
    let recover = || {
        super::recover_settle::recover_with(
            &join,
            &agent,
            InstallState::Absent,
            #[cfg(feature = "plugin-mesh")]
            test_enrolment,
        )
    };
    nix::unistd::mkfifo(&marker, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    assert!(recover().is_err(), "a FIFO marker read as a digest");
    assert!(marked(&join));
    std::fs::remove_file(&marker).unwrap();

    write_marker(&join, &[7; 32]);
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(recover().is_err(), "a marker others may read was trusted");
    assert!(marked(&join));
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();

    let second = root.0.join("second-link");
    std::fs::hard_link(&marker, &second).unwrap();
    assert!(
        recover().is_err(),
        "a marker with a second link was trusted"
    );
    assert!(marked(&join));
    std::fs::remove_file(&second).unwrap();

    write_marker(&join, b"short");
    assert_eq!(recover().unwrap(), Recovered::StartOver);
    assert!(marked(&join), "the marker goes only with --start-over");
}

/// Under the pending join's lock, a start-over removes a marked join only
/// when the recovery under that same lock said the join must start over. A marker that
/// recovery did not leave for it is refused and kept, never removed with the join.
#[test]
fn a_start_over_removes_a_marked_join_only_after_its_own_recovery() {
    let root = Scratch::new();
    let join = root.0.join("join");
    open_join_folder(&join).unwrap();
    write_marker(&join, &[7; 32]);
    let lock = lock_join(&root.0).unwrap();
    for recovered in [Recovered::Nothing, Recovered::Fresh, Recovered::Installed] {
        assert!(
            fresh_holder_locked(&join, "build-01".to_owned(), true, &lock, recovered).is_err(),
            "{recovered:?}"
        );
        assert!(marked(&join), "{recovered:?}: the marker went");
    }
    fresh_holder_locked(
        &join,
        "build-01".to_owned(),
        true,
        &lock,
        Recovered::StartOver,
    )
    .unwrap();
    assert!(!marked(&join));
}

/// A Mac's failed first start (#876): whatever it wrote stays in the node's state folder for
/// the installer's rollback, the key goes back to the pending join, and the re-run offers the
/// same keys; a Mac never has to start over, since its utun closed with the failed start.
/// `--start-over` still retires the pending join, and the next offer has new keys.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_failed_start_keeps_its_key_and_starts_over_only_on_request() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    let state = mac_mesh_state(&root.0);
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| {
            std::fs::write(state.join("mesh-public.json"), b"{}").unwrap();
            Err(io::Error::other("the service did not start"))
        },
        |&mut ()| Ok(()),
        |&mut ()| panic!("the installer is held only after a refused undo"),
    );
    assert_eq!(result.unwrap_err().to_string(), "the service did not start");
    assert!(mesh_key_back_in_join(&root.0, &join));
    assert!(
        state.join("mesh-public.json").exists(),
        "the failed start's state is the rollback's"
    );
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer, "the re-run offers the same keys");

    let fresh = fresh_holder(&join, "build-01".to_owned(), true).unwrap();
    assert_ne!(fresh.offer().installation_id, offer.installation_id);
    assert_ne!(fresh.offer().wireguard_key, offer.wireguard_key);
}

/// [`recover_settle::recover_mac`] over the test's own state folder: the install as
/// `install`, its journal's offer `journal_offer`, and the number of times it asked for the
/// unfinished install's leftovers to be removed.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn recovered_mac(
    root: &Path,
    join: &Path,
    agent: &Path,
    install: InstallState,
    journal_offer: Option<[u8; 32]>,
) -> (io::Result<Recovered>, usize) {
    let mut removals = 0;
    let result = super::recover_settle::recover_mac(
        join,
        agent,
        &mac_mesh_state(root),
        install,
        journal_offer,
        &mut || {
            removals += 1;
            Ok(())
        },
    );
    (result, removals)
}

/// Whether the Mac node's state folder of the test install holds a key.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn key_in_state(root: &Path) -> bool {
    std::fs::symlink_metadata(mac_mesh_state(root).join(MAC_KEY_FILE)).is_ok()
}

/// A Mac cut off after the settle pinned and moved the key into the node's state folder,
/// before the identity moved: the key comes back first, the pin is taken back, the half
/// install is removed, and the next offer has the same keys.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_install_cut_off_before_the_move_recovers_the_same_keys() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    settle.mark().unwrap();
    host_roster::pin_link_join(&settle.join, &settle.accepted).unwrap();
    settle.bind_mesh_key(&agent).unwrap();
    assert!(key_in_state(&root.0));
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Unfinished,
        Some(settle.offer),
    );
    assert_eq!(outcome.unwrap(), Recovered::Fresh);
    assert_eq!(removals, 1, "the half install was not removed");
    assert!(!marked(&join));
    assert!(!host_roster::holds_anchor(&settle.join).unwrap());
    assert!(mesh_key_back_in_join(&root.0, &join));
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer);
}

/// A Mac cut off after the move into the agent's folder (#901): the key comes
/// back beside the identity, the identity back to the pending join, and the half install is
/// removed once both are safe; a second run finds nothing to do.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_install_cut_off_after_the_move_recovers_the_same_keys() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Unfinished,
        Some(settle.offer),
    );
    assert_eq!(outcome.unwrap(), Recovered::Fresh);
    assert_eq!(removals, 1);
    assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_err());
    assert!(!marked(&join));
    assert!(!host_roster::holds_anchor(&settle.join).unwrap());
    assert!(mesh_key_back_in_join(&root.0, &join));
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer);
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Unfinished,
        Some(settle.offer),
    );
    assert_eq!(outcome.unwrap(), Recovered::Nothing);
    assert_eq!(removals, 0);
}

/// A Mac's recovery checks the identity's agent folders before it changes anything (#876,
/// #801 L1). The settle is cut off with an unfinished install, either before the identity
/// moved (the key already in the node's state folder) or after it moved into the agent's
/// folder. When a folder in the identity is on another device (the roster store, or a
/// folder deep in it, marked so through `join_dir`'s test seam), the recovery is refused
/// and nothing has changed:
/// - the half install was never asked to go;
/// - the identity's whole tree is as it was, the pin and the mounted folder's contents
///   among it;
/// - the state folder and its key are as they were;
/// - the marker stays.
/// With nothing marked, the same recovery takes the settle back.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_mounted_agent_folder_stops_a_macs_recovery_before_anything_changes() {
    use super::join_dir::{seem_mounted, seem_unmounted};
    for moved in [false, true] {
        let root = Scratch::new();
        let (join, _, settle, agent) = settled_join(&root).await;
        if moved {
            settle.apply(&agent).unwrap();
        } else {
            settle.mark().unwrap();
            host_roster::pin_link_join(&settle.join, &settle.accepted).unwrap();
            settle.bind_mesh_key(&agent).unwrap();
        }
        let identity = (if moved { &agent } else { &join }).join(IDENTITY_FOLDER);
        let nested = identity.join("roster").join("mounted");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(nested.join("notes"), b"theirs").unwrap();
        let state = mac_mesh_state(&root.0);
        let (before, state_before) = (tree_of(&identity), tree_of(&state));
        assert!(
            key_in_state(&root.0),
            "moved {moved}: the settle moved no key"
        );
        for (folder, name) in [
            (identity.join("roster"), "roster"),
            (nested.clone(), "mounted"),
        ] {
            seem_mounted(&folder);
            let (refused, removals) = recovered_mac(
                &root.0,
                &join,
                &agent,
                InstallState::Unfinished,
                Some(settle.offer),
            );
            seem_unmounted();
            assert_eq!(
                refused.unwrap_err().to_string(),
                format!(
                    "{name} is on another device (something is mounted there), so up removed nothing in it; report this before you run infraternal up again"
                ),
                "moved {moved}"
            );
            assert_eq!(removals, 0, "moved {moved}, {name}: the half install went");
            assert_eq!(tree_of(&identity), before, "moved {moved}, {name}");
            assert_eq!(tree_of(&state), state_before, "moved {moved}, {name}");
            assert!(marked(&join), "moved {moved}, {name}: the marker went");
        }
        std::fs::remove_dir_all(&nested).unwrap();
        let (outcome, removals) = recovered_mac(
            &root.0,
            &join,
            &agent,
            InstallState::Unfinished,
            Some(settle.offer),
        );
        assert_eq!(outcome.unwrap(), Recovered::Fresh, "moved {moved}");
        assert_eq!(removals, 1, "moved {moved}");
        assert!(!marked(&join));
    }
}

/// The words the identity check refuses a link at the identity folder with (#801 L1 r31).
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
const LINKED_IDENTITY: &str = "node-identity is a link where up expects this device's own folders, so up changed nothing in it; report this before you run infraternal up again";

/// Put the identity folder in `data` out of the way to `outside` and leave a link to it at
/// its name: what a link planted where the identity belongs looks like.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
fn link_identity(data: &Path, outside: &Path) {
    std::fs::rename(data.join(IDENTITY_FOLDER), outside).unwrap();
    std::os::unix::fs::symlink(outside, data.join(IDENTITY_FOLDER)).unwrap();
}

/// A Mac's recovery reaches the key through the identity folder: it brings the key back
/// from the node's state folder into `node-identity/mesh` (`macos_key::return_join_key`)
/// and takes back the pin through `node-identity` (#876, #801 L1). A link at
/// `node-identity`, before or after the settle moved the identity into the agent's folder,
/// is refused before either: the key stays in the state folder, what the link names is as
/// it was, the half install was never asked to go, and the marker stays. With the identity
/// put back, the same recovery takes the settle back.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_linked_identity_stops_a_macs_recovery_before_the_key_moves() {
    for moved in [false, true] {
        let root = Scratch::new();
        let (join, _, settle, agent) = settled_join(&root).await;
        if moved {
            settle.apply(&agent).unwrap();
        } else {
            settle.mark().unwrap();
            host_roster::pin_link_join(&settle.join, &settle.accepted).unwrap();
            settle.bind_mesh_key(&agent).unwrap();
        }
        let data = if moved { &agent } else { &join };
        let outside = root.0.join("outside");
        link_identity(data, &outside);
        let state = mac_mesh_state(&root.0);
        let (before, state_before) = (tree_of(&outside), tree_of(&state));
        assert!(
            key_in_state(&root.0),
            "moved {moved}: the settle moved no key"
        );
        let (refused, removals) = recovered_mac(
            &root.0,
            &join,
            &agent,
            InstallState::Unfinished,
            Some(settle.offer),
        );
        assert_eq!(
            refused.unwrap_err().to_string(),
            LINKED_IDENTITY,
            "moved {moved}"
        );
        assert_eq!(removals, 0, "moved {moved}: the half install went");
        assert_eq!(tree_of(&outside), before, "moved {moved}");
        assert_eq!(
            tree_of(&state),
            state_before,
            "moved {moved}: the key moved"
        );
        assert!(marked(&join), "moved {moved}: the marker went");
        std::fs::remove_file(data.join(IDENTITY_FOLDER)).unwrap();
        std::fs::rename(&outside, data.join(IDENTITY_FOLDER)).unwrap();
        let (outcome, removals) = recovered_mac(
            &root.0,
            &join,
            &agent,
            InstallState::Unfinished,
            Some(settle.offer),
        );
        assert_eq!(outcome.unwrap(), Recovered::Fresh, "moved {moved}");
        assert_eq!(removals, 1, "moved {moved}");
        assert!(!marked(&join));
    }
}

/// A Mac's failed first start whose identity in the agent's folder became a link: the undo
/// refuses before it changes anything (`Settle::undo`'s identity check), so the key is
/// never brought back through the link (`return_mesh_key`), the installer is held
/// (`activate_settled`'s hold, which both Mac installers wire to their rollback), and the
/// error says the keys were kept for the next `up` (#876, #801 L1). The key stays in the
/// node's state folder, what the link names is as it was, and the marker stays.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_linked_identity_stops_a_macs_undo_and_holds_the_install() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    let outside = root.0.join("outside");
    let state = mac_mesh_state(&root.0);
    let mut before = None;
    let mut held = false;
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| {
            link_identity(&agent, &outside);
            before = Some((tree_of(&outside), tree_of(&state)));
            Err(io::Error::other("the service did not start"))
        },
        |&mut ()| Ok(()),
        |&mut ()| held = true,
    );
    let error = result.unwrap_err();
    assert!(super::kept_for_next_up(&error), "{error}");
    assert!(held, "the installer was not held");
    let (outside_before, state_before) = before.unwrap();
    assert_eq!(tree_of(&outside), outside_before);
    assert_eq!(tree_of(&state), state_before, "the key moved");
    assert!(key_in_state(&root.0));
    assert!(marked(&join), "the marker went");
}

/// A Mac cut off after the first start, before the commit: what the start wrote stays in the
/// state folder for the leftover removal, the key comes back, and the keys are kept (a Mac's
/// utun closed with the start, so it never has to start over).
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_install_cut_off_after_the_first_start_recovers_the_same_keys() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let state = mac_mesh_state(&root.0);
    std::fs::write(state.join("mesh-public.json"), b"{}").unwrap();
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Unfinished,
        Some(settle.offer),
    );
    assert_eq!(outcome.unwrap(), Recovered::Fresh);
    assert_eq!(removals, 1);
    assert!(mesh_key_back_in_join(&root.0, &join));
    assert!(state.join("mesh-public.json").exists());
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer);
}

/// A Mac cut off after the commit: the device is installed; only the pending folder goes, and
/// the key stays where the running node keeps it.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_committed_install_only_loses_its_leftover_marker() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Committed,
        Some(settle.offer),
    );
    assert_eq!(outcome.unwrap(), Recovered::Installed);
    assert_eq!(removals, 0);
    assert!(std::fs::symlink_metadata(&join).is_err());
    assert!(key_in_state(&root.0));
    let settled = IdentityHome {
        data: agent.clone(),
        installation: settle.installation(),
    };
    assert!(host_roster::holds_anchor(&settled).unwrap());
}

/// A Mac cut off after the commit keeps a marker it can't prove is this install's, and
/// anything else in the pending join, as Linux recovery does (#876, #801 L1); a committed
/// journal goes, and what stays is named.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_committed_install_keeps_a_marker_it_cannot_prove() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    let mut journal = mac_install::Writer::begin(&join, settle.offer, &[]).unwrap();
    settle.apply(&agent).unwrap();
    journal.committed().unwrap();
    write_marker(&join, &[7; 32]);
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Committed,
        Some(settle.offer),
    );
    assert_eq!(outcome.unwrap(), Recovered::Installed);
    assert_eq!(removals, 0);
    assert!(marked(&join), "recovery removed a marker it can't prove");
    assert!(
        std::fs::symlink_metadata(join.join(mac_install::JOURNAL)).is_err(),
        "recovery kept a committed journal"
    );
    assert!(key_in_state(&root.0));
}

/// A Mac's undo that failed before it moved anything (F2), while the key the settle moved is
/// still in the node's state folder: the undo's error is no refusal ([`super::left_unchanged`]),
/// yet the installer is held (`Settle::may_leave_keys_for_rollback`, #876), so its rollback keeps the
/// state folder and the key. The next run recovers the join with the same keys.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_failed_undo_holds_the_install_and_keeps_the_keys() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    let settle = settle.failing_undo_at(UndoStep::Reset);
    let mut held = false;
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| Err(io::Error::other("the service did not start")),
        |&mut ()| Ok(()),
        |&mut ()| held = true,
    );
    let error = result.unwrap_err();
    assert!(super::kept_for_next_up(&error), "{error}");
    assert!(held, "the installer was not held");
    assert!(key_in_state(&root.0), "the key left the state folder");
    assert!(marked(&join));
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Unfinished,
        Some(settle.offer),
    );
    assert_eq!(outcome.unwrap(), Recovered::Fresh);
    assert_eq!(removals, 1);
    assert!(!marked(&join));
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer);
}

/// A Mac's undo returns `Ok` only once the key is back beside the identity: a failed start
/// that removed the adopted key leaves nothing to give back, so the undo fails, the moved
/// flag stays set, and the installer is held instead of left to remove the state folder.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_undo_that_cannot_give_the_key_back_holds_the_installer() {
    let root = Scratch::new();
    let (join, _offer, settle, agent) = settled_join(&root).await;
    let key = mac_mesh_state(&root.0).join(MAC_KEY_FILE);
    let mut held = false;
    let result = activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| {
            std::fs::remove_file(&key)?;
            Err(io::Error::other("the service did not start"))
        },
        |&mut ()| Ok(()),
        |&mut ()| held = true,
    );
    let error = result.unwrap_err();
    assert!(super::kept_for_next_up(&error), "{error}");
    assert!(held, "the installer was not held");
    assert!(
        settle.may_leave_keys_for_rollback(),
        "the undo cleared the hold"
    );
    assert!(mac_mesh_state(&root.0).exists(), "the state folder went");
    assert!(marked(&join));
}

/// A Mac join whose key went with the agent's and the state folder anyway (a rollback cut
/// off by a crash, or one run by hand): the marker stays and the next run must start over.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_mac_join_whose_key_went_with_the_rollback_starts_over() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    assert!(marked(&join));
    std::fs::remove_dir_all(&agent).unwrap();
    std::fs::remove_dir_all(mac_mesh_state(&root.0)).unwrap();
    let (outcome, removals) = recovered_mac(&root.0, &join, &agent, InstallState::Absent, None);
    assert_eq!(outcome.unwrap(), Recovered::StartOver);
    assert_eq!(removals, 0);
    assert!(marked(&join), "the refusal must repeat until --start-over");
    assert!(fresh_holder(&join, "build-01".to_owned(), false).is_err());
    let fresh = fresh_holder(&join, "build-01".to_owned(), true).unwrap();
    assert_ne!(fresh.offer().installation_id, offer.installation_id);
}

/// A Mac's undo that brought the identity and the key back and failed before the unpin: the
/// next run finishes it, twice over harmlessly, with the same keys.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_undo_cut_off_after_the_move_back_is_finished_next_time() {
    let root = Scratch::new();
    let (join, offer, settle, agent) = settled_join(&root).await;
    let settle = settle.failing_undo_at(UndoStep::Unpin);
    activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| Err(io::Error::other("the service did not start")),
        |&mut ()| Ok(()),
        |&mut ()| panic!("the installer is held only after a refused undo"),
    )
    .unwrap_err();
    assert!(marked(&join));
    assert!(host_roster::holds_anchor(&settle.join).unwrap());
    assert!(mesh_key_back_in_join(&root.0, &join));
    std::fs::remove_dir_all(&agent).unwrap();
    for _ in 0..2 {
        host_roster::pin_link_join(&settle.join, &settle.accepted).ok();
        write_marker(&join, &settle.offer);
        let (outcome, _) = recovered_mac(&root.0, &join, &agent, InstallState::Absent, None);
        assert_eq!(outcome.unwrap(), Recovered::Fresh);
    }
    assert!(!marked(&join));
    assert!(!host_roster::holds_anchor(&settle.join).unwrap());
    let again = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer);
}

/// A Mac marker beside an agent folder no unfinished install owns (#901 on the Mac).
/// This settle's own identity is orphaned and an identity that is not this settle's is
/// a foreign agent folder; either way recovery itself moves nothing and the key stays in the
/// node's state folder. Setting this join's own folder aside on `--start-over` is the flow's
/// step after the proofs (`up::macos::set_aside`); a foreign one gets printed commands
/// (`up::macos::manual`). Both have their own tests.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_unrecorded_agent_folder_is_orphaned_only_when_it_is_ours() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let (outcome, removals) = recovered_mac(&root.0, &join, &agent, InstallState::Absent, None);
    assert_eq!(outcome.unwrap(), Recovered::Orphaned);
    assert_eq!(removals, 0);
    assert!(marked(&join));
    assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_ok());
    assert!(key_in_state(&root.0), "the key moved before the start-over");

    write_marker(&join, &[7; 32]);
    let (outcome, _) = recovered_mac(&root.0, &join, &agent, InstallState::Absent, None);
    assert!(super::foreign_agent_folder(&outcome.unwrap_err()));
    assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_ok());
    assert!(key_in_state(&root.0), "a foreign folder's key moved");
}

/// A Mac's `uninstall --agent --system` proves the pending join's marker as Linux's does (#876, as
/// `proven_settle_marker`, #801 L1): this settle's own marker by its installation ID, also
/// once its keys rotated and the digest is stale, while another installation's ID is
/// unproven; an older digest-only marker by the digest, with the key read from the node's
/// state folder where the settle moved it; another identity's digest is unproven and stays;
/// no marker is absent.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_uninstall_proves_the_marker_with_the_key_in_the_state_folder() {
    use super::MarkerProof::{Absent, Proven, Unproven};
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let state = mac_mesh_state(&root.0);
    let proof = || super::proven_mac_settle_marker(&join, &agent, &state).unwrap();
    // Proven names the marker file the proof read, which is the one at the name now.
    let marker = || {
        let metadata = std::fs::symlink_metadata(join.join(SETTLING)).unwrap();
        Proven(super::FileId::of(&metadata))
    };
    assert_eq!(proof(), marker());
    // Keys rotated since the settle: a stale digest with this identity's installation ID is
    // still this install's; the same digest with another ID is not.
    let with_id = |installation: uuid::Uuid| [[9; 32].as_slice(), installation.as_bytes()].concat();
    write_marker(&join, &with_id(settle.installation()));
    assert_eq!(proof(), marker(), "a rotated device's own marker");
    write_marker(&join, &with_id(uuid::Uuid::from_bytes([3; 16])));
    assert_eq!(proof(), Unproven, "another installation's marker");
    write_marker(&join, &settle.offer);
    assert_eq!(proof(), marker(), "a digest-only marker of this settle");
    write_marker(&join, &[7; 32]);
    assert_eq!(proof(), Unproven);
    assert!(marked(&join));
    std::fs::remove_file(join.join(SETTLING)).unwrap();
    assert_eq!(proof(), Absent);
}

/// An identity in both folders changes nothing, the key included; an identity whose keys are
/// not the marker's is never taken back, and nothing is removed for it.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_identity_in_both_folders_or_with_other_keys_is_not_taken_back() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    std::fs::create_dir(join.join(IDENTITY_FOLDER)).unwrap();
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Unfinished,
        Some(settle.offer),
    );
    let text = outcome.unwrap_err().to_string();
    assert!(text.contains(&agent.display().to_string()), "{text}");
    assert!(text.contains(&join.display().to_string()), "{text}");
    assert_eq!(removals, 0);
    assert!(marked(&join));
    assert!(key_in_state(&root.0), "the key moved");

    std::fs::remove_dir(join.join(IDENTITY_FOLDER)).unwrap();
    write_marker(&join, &[7; 32]);
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Unfinished,
        Some([7; 32]),
    );
    assert_eq!(outcome.unwrap(), Recovered::StartOver);
    assert_eq!(
        removals, 0,
        "a half install was removed for keys that are not the marker's"
    );
    assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_ok());
}

/// A journal of another join, or none beside an unfinished install's marker, changes nothing.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_journal_of_another_join_changes_nothing() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    for journal_offer in [Some([9; 32]), None] {
        let (outcome, removals) = recovered_mac(
            &root.0,
            &join,
            &agent,
            InstallState::Unfinished,
            journal_offer,
        );
        assert!(outcome.is_err());
        assert_eq!(removals, 0);
        assert!(marked(&join));
        assert!(key_in_state(&root.0));
        assert!(std::fs::symlink_metadata(agent.join(IDENTITY_FOLDER)).is_ok());
    }
}

/// The key can't go back (the identity's mesh folder already holds one): nothing is removed
/// and the marker stays.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_key_that_cant_go_back_removes_nothing() {
    use std::os::unix::fs::DirBuilderExt as _;
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    settle.apply(&agent).unwrap();
    let mesh = agent.join(IDENTITY_FOLDER).join(MESH_FOLDER);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&mesh)
        .unwrap();
    std::fs::write(mesh.join(MAC_KEY_FILE), [1; 32]).unwrap();
    std::fs::set_permissions(
        mesh.join(MAC_KEY_FILE),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let (outcome, removals) = recovered_mac(
        &root.0,
        &join,
        &agent,
        InstallState::Unfinished,
        Some(settle.offer),
    );
    assert!(outcome.is_err());
    assert_eq!(removals, 0);
    assert!(marked(&join));
    assert!(key_in_state(&root.0));
}

/// Without a marker there is nothing to recover on a Mac either, and nothing is removed.
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[test]
fn a_mac_without_a_marker_has_nothing_to_recover() {
    let root = Scratch::new();
    let join = root.0.join("join");
    let agent = agent_folder(&root.0);
    for install in [
        InstallState::Absent,
        InstallState::Unfinished,
        InstallState::Committed,
    ] {
        let (outcome, removals) = recovered_mac(&root.0, &join, &agent, install, None);
        assert_eq!(outcome.unwrap(), Recovered::Nothing);
        assert_eq!(removals, 0);
    }
}

/// Until a Mac's install commits, its pending join holds the settle marker and the install
/// journal, nothing else, and finishing removes both. As in `up`, the journal records the
/// commit before the finish: a finish keeps a journal that doesn't (#876).
#[cfg(all(feature = "plugin-mesh", target_os = "macos"))]
#[tokio::test]
async fn a_macs_pending_join_holds_only_the_marker_and_journal_until_finish() {
    let root = Scratch::new();
    let (join, _, settle, agent) = settled_join(&root).await;
    let mut journal = mac_install::Writer::begin(&join, settle.offer, &[]).unwrap();
    settle.apply(&agent).unwrap();
    let mut left: Vec<_> = std::fs::read_dir(&join)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(
        left,
        vec![
            std::ffi::OsString::from(mac_install::JOURNAL),
            std::ffi::OsString::from(SETTLING),
        ]
    );
    // Before the commit, a finish removes the marker it wrote and keeps the journal, the
    // only record of what the install made, and the folder with it.
    let (marker, cleared) = settle.finish().unwrap();
    assert!(matches!(marker, MarkerProof::Proven(_)), "{marker:?}");
    assert_eq!(cleared, Cleared::KeptUnknown);
    let left: Vec<_> = std::fs::read_dir(&join)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, vec![std::ffi::OsString::from(mac_install::JOURNAL)]);
    // Once the journal records the commit, as `up` writes it before finishing, both go.
    journal.committed().unwrap();
    assert_eq!(
        settle.finish().unwrap(),
        (MarkerProof::Absent, Cleared::Removed)
    );
    assert!(std::fs::symlink_metadata(&join).is_err());
}

/// Starting over on a device with no pending join changes nothing and joins fresh.
#[tokio::test]
async fn starting_over_with_nothing_pending_joins_fresh() {
    let root = Scratch::new();
    let join = root.0.join("join");
    start_over(&join).unwrap();
    assert!(std::fs::symlink_metadata(&join).is_err());
    let holder = fresh_holder(&join, "build-01".to_owned(), true).unwrap();
    assert_eq!(
        infraternal_agent::node_identity::stored_installation(&join).unwrap(),
        Some(uuid::Uuid::from_bytes(holder.offer().installation_id.0))
    );
}

/// Before anything is accepted the helper refuses to install or pin, and a proposal for
/// another host (correctly tagged, so `up` passes it on) is refused by the helper's own offer
/// check and told to `up` in words; nothing is signed.
#[tokio::test]
async fn the_helper_checks_the_offer_and_never_installs_unaccepted() {
    let root = Scratch::new();
    let join = root.0.join("join");
    let (outcome, notes, _, pipe, thread) =
        join_through_helper(&join, vec![Answer::ProposeOtherHost]).await;
    assert!(matches!(outcome, Err(LinkEnd::Ended)), "{outcome:?}");
    assert_eq!(
        notes,
        vec![Note::Refused(
            "the answer is not for this device's request".to_owned()
        )]
    );
    drop(pipe.finish(INSTALL, b"handoff").await.unwrap());
    let served = thread.join().unwrap();
    assert_eq!(served.err().unwrap().kind(), io::ErrorKind::InvalidData);
}

/// A second run reuses the pending join's installation ID; a pending join that is a link, or
/// that others may read, is refused and left as it is.
#[test]
fn the_pending_join_folder_is_reused_and_never_fixed() {
    let root = Scratch::new();
    let join = root.0.join("join");
    let first = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    let second = fresh_holder(&join, "build-01".to_owned(), false).unwrap();
    assert_eq!(first.offer(), second.offer());

    let open = root.0.join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        open_join_folder(&open).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        std::fs::metadata(&open).unwrap().permissions().mode() & 0o777,
        0o750,
        "a refused folder was changed"
    );
    let link = root.0.join("link");
    std::os::unix::fs::symlink(&join, &link).unwrap();
    assert_eq!(
        open_join_folder(&link).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

/// Frames are bounded before anything is allocated, cut-short frames and trailing field bytes
/// are refused, and a clean close before a frame is not an error.
#[test]
fn frames_are_bounded_and_exact() {
    let mut wire = Vec::new();
    write_frame(&mut wire, SIGN, b"abc").unwrap();
    let (tag, payload) = read_frame(&mut wire.as_slice(), 3).unwrap().unwrap();
    assert_eq!((tag, payload.as_slice()), (SIGN, &b"abc"[..]));
    assert_eq!(
        read_frame(&mut wire.as_slice(), 2).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        read_frame(&mut &wire[..wire.len() - 1], 3)
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert!(read_frame(&mut &[][..], 3).unwrap().is_none());
    let mut huge = Vec::from(SIGN);
    huge.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        read_frame(&mut huge.as_slice(), MAX_FRAME_BYTES)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let two = fields(&[b"a", b"bc"]).unwrap();
    assert_eq!(split(&two, [1, 2]).unwrap(), [&b"a"[..], &b"bc"[..]]);
    assert!(split(&two, [1, 1]).is_err(), "a field over its limit");
    let mut trailing = two.to_vec();
    trailing.push(0);
    assert!(split(&trailing, [1, 2]).is_err(), "trailing bytes");
    assert_eq!(
        parse_start(&start_payload(true, true, false, "a")).unwrap(),
        Start {
            rejoin: true,
            abort: true,
            start_over: false,
            name: "a".to_owned(),
        }
    );
    assert!(
        parse_start(&start_payload(false, false, true, "a"))
            .unwrap()
            .start_over
    );
    // D545: `up` never sets aside a foreign install, so the bit that asked for it once is
    // refused, alone and with a start-over.
    assert!(parse_start(&[8, b'a']).is_err(), "the old set-aside bit");
    assert!(
        parse_start(&[4 | 8, b'a']).is_err(),
        "the old set-aside bit with --start-over"
    );
    assert!(
        parse_start(&start_payload(false, true, false, "a")).is_err(),
        "--abort without --rejoin"
    );
    assert!(
        parse_start(&start_payload(true, false, true, "a")).is_err(),
        "--start-over with --rejoin"
    );
    assert!(parse_start(&[16, b'a']).is_err(), "an unknown flag");
}

/// The set aside runs in this helper, so a refusal it reaches goes to `up`
/// by name, one byte each, and `up` prints that refusal's own next step; the install
/// preflight's refusal has a byte apart from all of them.
#[test]
fn a_refusal_reaches_up_by_name() {
    use crate::up_link::LinkRefusal;
    for refusal in [
        LinkRefusal::NoTerminal,
        LinkRefusal::RelayedSession,
        LinkRefusal::AlreadyInRoster,
        LinkRefusal::StartOver,
        LinkRefusal::ForeignAgentFolder,
        LinkRefusal::AgentRunning,
        LinkRefusal::AgentInstalled,
        LinkRefusal::UnknownAgentUnit,
        LinkRefusal::InstalledStartOver,
    ] {
        let code = refusal.code();
        assert_ne!(code, 0);
        assert_ne!(code, PREFLIGHT_REFUSED);
        assert_ne!(code, LOCAL_STATE);
        assert_eq!(LinkRefusal::from_code(code), Some(refusal));
    }
    assert_eq!(LinkRefusal::from_code(0), None);
    assert_eq!(LinkRefusal::from_code(PREFLIGHT_REFUSED), None);
    assert_eq!(LinkRefusal::from_code(LOCAL_STATE), None);
    let code = LinkRefusal::AgentRunning.code();
    let mut wire = Vec::new();
    write_started(&mut wire, &Started::Refused(code)).unwrap();
    let (tag, payload) = read_frame(&mut wire.as_slice(), 1).unwrap().unwrap();
    assert!(matches!(
        parse_started(tag, &payload).unwrap(),
        Started::Refused(sent) if sent == code
    ));
}

/// A Mac's pending join sits beside its install's base folder, never inside it (#876). On a
/// Mac that base folder existing means "a system install is here": `up` would refresh instead
/// of joining, and user mode would refuse, after any join that failed and kept its key.
#[cfg(target_os = "macos")]
#[test]
fn a_macs_pending_join_is_not_inside_its_install_base() {
    use infraternal_plugin_mesh::macos_service::MACHINE_BASE;
    let join = std::path::Path::new(JOIN_DATA);
    assert!(
        !join.starts_with(MACHINE_BASE),
        "the pending join is inside the install base"
    );
    assert_eq!(
        join.parent(),
        std::path::Path::new(MACHINE_BASE).parent(),
        "the pending join is a sibling of the install base"
    );
}
