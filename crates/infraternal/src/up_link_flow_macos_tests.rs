//! A Mac in user mode holds its join key on a thread of `up` (#876): these tests run that
//! thread against the fixture approver and server from `up_link_wait`'s tests, with the
//! pending join and the agent's folder in a scratch folder. They need no root and no
//! launchd, so they cover the key holder and the settle order, not the `LaunchAgent` itself.

use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::up_link_helper::{INSTALL, activate_settled, fresh_holder};
use crate::up_link_wait::tests::{Answer, Deployment, Fixture, ORIGIN};
use infraternal_agent::host_roster::link::LinkTags;
use infraternal_roster::join_link::JoinSecret;

/// A private scratch folder for one test, removed when it drops. It lives under the gate's
/// state root when one is set, else under the account's own cache, never in a shared folder.
struct Scratch(std::path::PathBuf);

impl Scratch {
    /// Make a fresh private folder.
    fn new() -> Self {
        let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map_or_else(
            || {
                nix::unistd::User::from_uid(nix::unistd::Uid::effective())
                    .unwrap()
                    .expect("test account has a home directory")
                    .dir
                    .join(".cache/infraternal-link-tests")
            },
            std::path::PathBuf::from,
        );
        std::fs::create_dir_all(&root).unwrap();
        let folder = nix::unistd::mkdtemp(&root.join("l-XXXXXX")).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(folder)
    }
}

impl Drop for Scratch {
    /// Remove only this test's folder, also after a failed assertion.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A thread key holder over a fresh pending join `join`, with a scratch file standing in for
/// the controlling terminal (nothing is shown in these tests).
fn thread_link(root: &Path, join: &Path) -> Link {
    let terminal = std::fs::File::create(root.join("terminal")).unwrap();
    Link::in_process(
        fresh_holder(join, "mac-01".to_owned(), false).unwrap(),
        terminal,
    )
    .unwrap()
}

/// A private scratch agent folder, as the enrollment leaves it.
fn agent_folder(root: &Path) -> std::path::PathBuf {
    let agent = root.join("agent");
    std::fs::create_dir(&agent).unwrap();
    std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o700)).unwrap();
    agent
}

/// The whole user-mode fresh join with the key on a thread: the thread signs the approved
/// proposal and accepts the commit, hands back the settle step on `INSTALL`, and the roster
/// is pinned in the agent's folder before the agent's first start, the pending join gone.
/// The `WireGuard` key the join made, which its offer named, is in the node's state folder
/// by then, so the first start uses the key the roster lists.
#[tokio::test]
async fn a_user_mode_join_keeps_the_key_on_a_thread_and_pins_before_the_first_start() {
    let root = Scratch::new();
    let join = user_join_folder(&root.0.join("infraternal"));
    let mut link = thread_link(&root.0, &join);
    let tags = LinkTags::new(JoinSecret::random().unwrap(), &link.offer, ORIGIN);
    let mut fixture = Fixture::new(Deployment::new(), tags.secret(), &link.offer);
    fixture.script = vec![Answer::Propose];
    crate::up_link_wait::wait_for_join(
        &tags,
        &mut fixture,
        &mut link.pipe,
        Instant::now() + Duration::from_secs(600),
        Instant::now,
        |_| {},
    )
    .await
    .unwrap();
    let installation = link.host_id();
    let made =
        infraternal_plugin_mesh::macos_key::public_key(&join.join("node-identity").join("mesh"))
            .unwrap()
            .expect("the pending join made its WireGuard key before the offer");
    let Served::Install(_, settle) = link.served(INSTALL).await.unwrap() else {
        panic!("INSTALL ends the thread with the settle step");
    };
    assert_eq!(settle.installation(), installation);
    let state = root.0.join("state");
    let settle = settle.with_mesh_state(&state);
    let agent = agent_folder(&root.0);
    let settled = IdentityHome {
        data: agent.clone(),
        installation,
    };
    let mut started = false;
    activate_settled(
        Some(&settle),
        &agent,
        &mut (),
        |&mut ()| {
            started = true;
            assert!(
                host_roster::holds_anchor(&settled).unwrap(),
                "the agent started before its anchor was pinned"
            );
            assert_eq!(
                infraternal_plugin_mesh::macos_key::public_key(&state).unwrap(),
                Some(made),
                "the agent started without the key its roster record names"
            );
            Ok(())
        },
        |&mut ()| Ok(()),
        |&mut ()| panic!("the installer is held only after a refused undo"),
    )
    .unwrap();
    assert!(started);
    assert!(
        std::fs::symlink_metadata(&join).is_err(),
        "the pending join was left behind"
    );
}

/// A thread asked to install before anything was accepted refuses, and the pending join keeps
/// its key and installation ID with nothing pinned, so the next `up` offers the same ones.
#[tokio::test]
async fn a_thread_key_holder_installs_nothing_unaccepted() {
    let root = Scratch::new();
    let join = user_join_folder(&root.0.join("infraternal"));
    let link = thread_link(&root.0, &join);
    let offer = link.offer.clone();
    assert!(link.served(INSTALL).await.is_err());
    let pending = IdentityHome {
        data: join.clone(),
        installation: uuid::Uuid::from_bytes(offer.installation_id.0),
    };
    assert!(!host_roster::holds_anchor(&pending).unwrap());
    let again = fresh_holder(&join, "mac-01".to_owned(), false).unwrap();
    assert_eq!(again.offer(), &offer, "the second run offers other keys");
}

/// A user-mode pending join sits beside the user install's base folder, never inside it: that
/// folder existing means "this account has a user install" to `up`'s preflight.
#[test]
fn a_user_pending_join_sits_beside_the_user_install() {
    let base = Path::new("/Users/someone/Library/Application Support/infraternal");
    let join = user_join_folder(base);
    assert!(!join.starts_with(base));
    assert_eq!(join.parent(), base.parent());
    assert_eq!(
        join.file_name(),
        Some(std::ffi::OsStr::new("infraternal-join"))
    );
}

/// On a Mac the install journal alone sends `up` to the settle check (#876): a crash before
/// the marker, or after an undo that finished, leaves only the journal and the half install
/// it lists. With neither, nothing is checked.
#[test]
fn a_macs_install_journal_alone_sends_up_to_the_settle_check() {
    let root = Scratch::new();
    assert!(!settle_marker_seen(&root.0));
    let join = rooted(&root.0, JOIN_DATA);
    std::fs::create_dir_all(&join).unwrap();
    assert!(!settle_marker_seen(&root.0));
    std::fs::write(join.join(pipe::mac_install::JOURNAL), b"").unwrap();
    assert!(settle_marker_seen(&root.0));
    std::fs::remove_file(join.join(pipe::mac_install::JOURNAL)).unwrap();
    std::fs::write(join.join(SETTLING), [7; 32]).unwrap();
    assert!(settle_marker_seen(&root.0));
}
