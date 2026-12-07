//! Tests for the one-time retirement of a kernel `WireGuard` link left by an earlier version
//! (#260, J1932).
//!
//! Each privileged test builds the state an earlier version left behind: a real kernel link
//! named `infraternal0`, its owner marker as the link alias, and a private key set through
//! generic netlink. The tests then check what retirement does with it, directly and through
//! [`Node::restore`](crate::node::Node::restore).
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

use super::{find, mismatch_notice, retire};
use crate::{
    netlink::{Socket, attribute},
    node::Node,
    policy::model::PublicKey,
    wireguard::Key,
};
use nix::sys::socket::SockProtocol;
use std::{cell::RefCell, io, path::PathBuf, process::Command};

/// Run `ip` with `args` and require success.
fn ip(args: &[&str]) {
    let status = Command::new("ip").args(args).status().expect("run ip");
    assert!(status.success(), "ip {args:?} failed");
}

/// The marker an earlier version wrote on a kernel link it created for `owner` (D340).
fn marker(owner: PublicKey) -> String {
    use std::fmt::Write as _;
    let mut marker = String::from("infraternal.mesh.v2:");
    for byte in owner.0 {
        let _ = write!(marker, "{byte:02x}");
    }
    marker
}

/// Create the kernel link an earlier version left: `infraternal0`, marked for `owner`, holding
/// `key`. Returns its interface index.
fn kernel_link(owner: PublicKey, key: &Key) -> u32 {
    ip(&["link", "add", "infraternal0", "type", "wireguard"]);
    ip(&[
        "link",
        "set",
        "dev",
        "infraternal0",
        "alias",
        &marker(owner),
    ]);
    let ifindex = find().unwrap().expect("the marked kernel link").ifindex;
    // WG_CMD_SET_DEVICE, version 1, then WGDEVICE_A_IFINDEX and WGDEVICE_A_PRIVATE_KEY.
    let mut payload = vec![1, 1, 0, 0];
    payload.extend(8_u16.to_ne_bytes());
    payload.extend(1_u16.to_ne_bytes());
    payload.extend(ifindex.to_ne_bytes());
    attribute(&mut payload, 3, &key.0).unwrap();
    let mut socket = Socket::open(SockProtocol::NetlinkGeneric).unwrap();
    let family = socket.family("wireguard").unwrap();
    socket.request(family, 4, &payload).unwrap();
    ifindex
}

/// Whether any link named `infraternal0` exists.
fn link_exists() -> bool {
    Command::new("ip")
        .args(["link", "show", "dev", "infraternal0"])
        .output()
        .expect("run ip")
        .status
        .success()
}

/// A private, mode-0700 state directory removed when the test ends.
struct StateDir(PathBuf);
impl StateDir {
    /// Create a fresh directory named for this process and the current time.
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "infraternal-kernel-retire-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The notice names the link, says nothing was changed, and gives the exact removal command.
#[test]
fn mismatch_notice_names_the_link_and_the_removal_command() {
    let notice = mismatch_notice(7);
    assert!(notice.contains("infraternal0 (index 7)"), "{notice}");
    assert!(notice.contains("holds a different key"), "{notice}");
    assert!(notice.contains("Nothing was changed"), "{notice}");
    assert!(
        notice.ends_with("sudo ip link delete dev infraternal0"),
        "{notice}"
    );
}

/// Main path: our marker and our key. The key is handed over and the link is deleted.
#[test]
#[ignore = "Run as root in a disposable network namespace with CAP_NET_ADMIN and the wireguard module."]
fn retire_carries_our_key_and_deletes_the_link() {
    let (key, public) = Key::generate().unwrap();
    kernel_link(public, &key);
    let saved = RefCell::new(None);
    let retired = retire(&[public], true, |private, carried| {
        *saved.borrow_mut() = Some((private.to_vec(), carried));
        Ok(())
    })
    .unwrap();
    assert!(retired);
    assert!(!link_exists(), "the kernel link is gone");
    let (private, carried) = saved.into_inner().expect("the key was handed over");
    assert_eq!(carried, public);
    assert_eq!(private.as_slice(), &key.0[..]);
}

/// A marker that names another installation's key: the link is left alone.
#[test]
#[ignore = "Run as root in a disposable network namespace with CAP_NET_ADMIN and the wireguard module."]
fn retire_leaves_a_link_marked_for_another_key() {
    let (other_key, other) = Key::generate().unwrap();
    let (_, ours) = Key::generate().unwrap();
    let ifindex = kernel_link(other, &other_key);
    let retired = retire(&[ours], true, |_, _| panic!("no key may be handed over")).unwrap();
    assert!(!retired);
    assert_eq!(find().unwrap().map(|link| link.ifindex), Some(ifindex));
}

/// Our marker on a link that holds another key: refused, nothing saved, the link kept.
#[test]
#[ignore = "Run as root in a disposable network namespace with CAP_NET_ADMIN and the wireguard module."]
fn retire_refuses_our_marker_on_a_link_with_another_key() {
    let (_, ours) = Key::generate().unwrap();
    let (other_key, _) = Key::generate().unwrap();
    let ifindex = kernel_link(ours, &other_key);
    let error = retire(&[ours], true, |_, _| panic!("no key may be handed over")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(find().unwrap().map(|link| link.ifindex), Some(ifindex));
}

/// Through restore: the node comes up on `GotaTun` with the kernel link's public key.
#[test]
#[ignore = "Run as root in a disposable network namespace with CAP_NET_ADMIN and the wireguard module."]
fn restore_moves_a_kernel_node_to_gotatun_with_the_same_key() {
    let state = StateDir::new();
    let (key, public) = Key::generate().unwrap();
    {
        let (store, _) = crate::node_state::Store::open(&state.0).unwrap();
        store.record_interface(&public).unwrap();
    }
    kernel_link(public, &key);
    let mut node = Node::restore(&state.0).unwrap();
    assert!(find().unwrap().is_none(), "the kernel link is gone");
    let identity = node.up().unwrap();
    assert_eq!(identity.public_key, public);
    let (store, _) = crate::node_state::Store::open(&state.0).unwrap();
    assert_eq!(store.recorded_engine().unwrap(), Some(true));
    node.down().unwrap();
}

/// A crash after the key file was written but before the link was deleted: the next start
/// finishes the move, keeps the key file and comes up with the same key.
#[test]
#[ignore = "Run as root in a disposable network namespace with CAP_NET_ADMIN and the wireguard module."]
fn a_second_start_after_a_crash_finishes_the_move() {
    let state = StateDir::new();
    let (key, public) = Key::generate().unwrap();
    {
        let (store, _) = crate::node_state::Store::open(&state.0).unwrap();
        store.record_interface(&public).unwrap();
        store.write_private_key(&key.0).unwrap();
    }
    kernel_link(public, &key);
    let mut node = Node::restore(&state.0).unwrap();
    assert!(find().unwrap().is_none(), "the kernel link is gone");
    let (store, _) = crate::node_state::Store::open(&state.0).unwrap();
    let saved = store
        .read_private_key()
        .unwrap()
        .expect("the key file is kept");
    assert_eq!(saved.as_slice(), &key.0[..]);
    assert_eq!(node.up().unwrap().public_key, public);
    node.down().unwrap();
}

/// A disabled node: the link is deleted, but no key file is written.
#[test]
#[ignore = "Run as root in a disposable network namespace with CAP_NET_ADMIN and the wireguard module."]
fn restore_of_a_disabled_kernel_node_deletes_the_link_and_writes_no_key() {
    let state = StateDir::new();
    let (key, public) = Key::generate().unwrap();
    {
        let (store, mut saved) = crate::node_state::Store::open(&state.0).unwrap();
        saved.enabled = false;
        store.save(&saved).unwrap();
        store.record_interface(&public).unwrap();
    }
    kernel_link(public, &key);
    let node = Node::restore(&state.0).unwrap();
    assert!(!node.enabled());
    assert!(!link_exists(), "the kernel link is gone");
    let (store, _) = crate::node_state::Store::open(&state.0).unwrap();
    assert!(store.read_private_key().unwrap().is_none(), "no key file");
}
