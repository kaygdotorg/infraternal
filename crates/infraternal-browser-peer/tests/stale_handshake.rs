//! A stale `WireGuard` handshake response must not end a tunnel (#974).
//!
//! The initiator of a link (a browser tab, an app, or the test stand-in browser) starts a new
//! handshake at the rekey limit and retries it every few seconds until a response arrives. On a
//! busy device the response can queue behind seconds of terminal output, so a link may see the
//! answer to an initiation it already replaced, or the same answer twice. That response answers
//! nothing still pending. `WireGuard` drops such a packet; the tunnel keeps its sessions and the
//! next valid packet works. These tests deliver a duplicate response, which takes the same path
//! as a late one, and check that the tunnel neither reports an error nor stops carrying data.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_browser_peer::{
    BrowserPeer, LocalKey, PeerEvent,
    pq::{
        self, Binding,
        providers::{
            CompositeNodeProver, MlKem1024Initiator, MlKem1024Responder, PinnedNodeVerifier,
        },
    },
};

/// The browser's and the node's tunnel addresses.
const BROWSER_IP: [u8; 4] = [10, 254, 1, 2];
/// See [`BROWSER_IP`].
const NODE_IP: [u8; 4] = [10, 254, 0, 1];

/// Two peers after a completed handshake, and the handshake response the browser already used.
struct Linked {
    /// The initiator: the browser side of the link.
    browser: BrowserPeer,
    /// The responder: the device side of the link.
    node: BrowserPeer,
    /// The node's handshake response, already consumed by `browser`.
    response: Vec<u8>,
}

/// Run the post-quantum exchange and the `WireGuard` handshake between a fresh browser and node.
fn linked() -> Linked {
    let browser_key = LocalKey::generate_native().expect("browser key");
    let node_key = LocalKey::generate_native().expect("node key");
    let binding = Binding {
        browser_wg: browser_key.public_key_array(),
        node_wg: node_key.public_key_array(),
        target_host_id: [3; 16],
        pair_token: [4; 16],
    };
    let identity = infraternal_sig::SecretKey::generate().expect("identity");
    let pin = PinnedNodeVerifier::new([3; 16], &identity.public_key().to_bytes()).expect("pin");
    let kem = MlKem1024Initiator::generate().expect("kem");
    let hello = pq::initiator_hello(&kem).expect("hello");
    let prover = CompositeNodeProver { key: &identity };
    let (reply, node_psk) =
        pq::responder_reply(&binding, &hello, &MlKem1024Responder, &prover).expect("reply");
    let browser_psk = pq::initiator_finish(&binding, &kem, &reply, &pin).expect("finish");

    let mut browser = browser_key
        .connect(
            &node_key.public_key_array(),
            &BROWSER_IP,
            &NODE_IP,
            &browser_psk,
        )
        .expect("browser peer");
    let mut node = node_key
        .connect(
            &browser_key.public_key_array(),
            &NODE_IP,
            &BROWSER_IP,
            &node_psk,
        )
        .expect("node peer");
    let init = browser.initiate_native().expect("initiation");
    let answered = node
        .receive_datagram_events(&init)
        .expect("node takes the initiation");
    let [PeerEvent::SendToRelay(response)] = answered.as_slice() else {
        panic!("expected exactly one handshake response");
    };
    let response = response.clone();
    for event in browser
        .receive_datagram_events(&response)
        .expect("browser takes the response")
    {
        if let PeerEvent::SendToRelay(keepalive) = event {
            node.receive_datagram_events(&keepalive)
                .expect("node takes the keepalive");
        }
    }
    Linked {
        browser,
        node,
        response,
    }
}

/// Send `message` from `from` to `to` and return what `to` delivers.
fn carry(from: &mut BrowserPeer, to: &mut BrowserPeer, message: &[u8]) -> Vec<PeerEvent> {
    from.send_message_frames(message)
        .expect("encrypt")
        .iter()
        .flat_map(|frame| to.receive_datagram_events(frame).expect("decrypt"))
        .collect()
}

/// A response that answers no pending initiation is dropped: no error, nothing to send, and the
/// tunnel still carries messages both ways.
#[test]
fn a_stale_handshake_response_is_dropped_and_the_tunnel_keeps_working() {
    let Linked {
        mut browser,
        mut node,
        response,
    } = linked();
    assert_eq!(browser.receive_datagram_events(&response), Ok(Vec::new()));
    assert_eq!(
        carry(&mut browser, &mut node, b"keystroke"),
        vec![PeerEvent::Message(b"keystroke".to_vec())]
    );
    assert_eq!(
        carry(&mut node, &mut browser, b"output"),
        vec![PeerEvent::Message(b"output".to_vec())]
    );
}

/// Dropping stale responses does not weaken anything else: a data packet that fails to decrypt
/// still ends the tunnel's call with an error.
#[test]
fn a_corrupt_data_packet_is_still_refused() {
    let Linked {
        mut browser,
        mut node,
        ..
    } = linked();
    let mut frame = browser
        .send_message_frames(b"keystroke")
        .expect("encrypt")
        .remove(0);
    let last = frame.len() - 1;
    frame[last] ^= 1;
    assert!(node.receive_datagram_events(&frame).is_err());
}
