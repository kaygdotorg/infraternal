//! The browser peer's Rust core, linked into the apps' client library (#899, U8-1).
//!
//! The iPhone and Mac apps will open terminals over the mesh with the same core as the browser
//! tab: the post-quantum exchange, the relay framing and the `WireGuard` tunnel of
//! `infraternal-browser-peer` (docs/design/apps-mesh-terminals.md §3.1). This module links that
//! core into client-ffi for every Apple target the apps ship. It exports nothing to Swift yet;
//! U8-2 adds the `MeshTerminal` object on top of it. Like the rest of client-ffi it does no I/O:
//! Swift moves relay bytes and timer ticks, and every key stays in Rust.

pub use infraternal_browser_peer as browser_peer;

/// The whole native path through client-ffi's build: relay admission and link, the
/// post-quantum exchange in datagram frames, the `WireGuard` handshake and one message each way.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::browser_peer::{
        LocalKey, PeerEvent,
        pq::{self, Binding, Initiator, PqAssembler, providers},
        relay::{self, ConnectionSecret, RelayEvent, RelayReader},
    };

    /// The relay's side of one link: wrap each payload in a datagram frame for `link_id`.
    fn from_relay(link_id: u32, payloads: &[Vec<u8>]) -> Vec<u8> {
        payloads
            .iter()
            .flat_map(|payload| relay::datagram_frame(link_id, payload).unwrap())
            .collect()
    }

    /// Unwrap every datagram the app sent in `frames` (the relay's view of the app's stream).
    fn to_node(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut reader = RelayReader::new();
        reader.push(&[relay::HANDSHAKE_ADMITTED]).unwrap();
        frames
            .iter()
            .flat_map(|frame| reader.push(frame).unwrap())
            .map(|event| match event {
                RelayEvent::Datagram { payload, .. } => payload,
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    /// An app opens a link, proves the node, builds the tunnel and exchanges a message.
    #[test]
    fn the_app_reaches_a_device_through_the_linked_core() {
        let (token, link_id) = ([9_u8; 16], 77_u32);
        let app_key = LocalKey::generate_native().unwrap();
        let node_key = LocalKey::generate_native().unwrap();
        let identity = infraternal_sig::SecretKey::generate().unwrap();

        // Admission and link, with the secret committed in the lease and revealed once.
        let secret = ConnectionSecret::generate().unwrap();
        let commitment = secret.commitment();
        let admission = relay::admission_message(&[1, 2, 3], secret).unwrap();
        assert_eq!(admission[0], relay::HANDSHAKE_LEASE);
        assert_ne!(commitment, [0; 32]);
        let mut reader = RelayReader::new();
        let mut relay_stream = vec![relay::HANDSHAKE_ADMITTED];
        relay_stream.extend_from_slice(&[relay::FRAME_CONTROL, 0, 21, relay::CONTROL_LINKED]);
        relay_stream.extend_from_slice(&token);
        relay_stream.extend_from_slice(&link_id.to_be_bytes());
        assert_eq!(
            reader.push(&relay_stream).unwrap(),
            vec![RelayEvent::Admitted, RelayEvent::Linked { token, link_id }]
        );

        // The post-quantum exchange, pinned to the node's roster key.
        let binding = Binding {
            browser_wg: app_key.public_key_array(),
            node_wg: node_key.public_key_array(),
            target_host_id: [3; 16],
            pair_token: token,
        };
        let mut initiator =
            Initiator::new([3; 16], &identity.public_key().to_bytes(), binding).unwrap();
        let hello_frames: Vec<Vec<u8>> = initiator
            .hello_fragments()
            .unwrap()
            .iter()
            .map(|fragment| relay::datagram_frame(link_id, fragment).unwrap())
            .collect();
        let mut assembler = PqAssembler::new(pq::PQ_KIND_HELLO);
        let hello = to_node(&hello_frames)
            .iter()
            .find_map(|fragment| assembler.push(fragment).unwrap())
            .unwrap();
        let prover = providers::CompositeNodeProver { key: &identity };
        let (reply, node_psk) =
            pq::responder_reply(&binding, &hello, &providers::MlKem1024Responder, &prover).unwrap();
        let reply = from_relay(link_id, &pq::fragment(pq::PQ_KIND_REPLY, &reply).unwrap());
        let mut done = false;
        for event in reader.push(&reply).unwrap() {
            let RelayEvent::Datagram { payload, .. } = event else {
                panic!("expected a datagram");
            };
            done = initiator.receive(&payload).unwrap();
        }
        assert!(done);
        assert!(initiator.transcript().is_some());

        // The WireGuard tunnel, keyed by the exchange only.
        let (app_ip, node_ip) = ([10, 254, 1, 2], [10, 254, 0, 1]);
        let mut app = app_key
            .connect_verified(&initiator, &app_ip, &node_ip)
            .unwrap();
        let mut node = node_key
            .connect(&app_key.public_key_array(), &node_ip, &app_ip, &node_psk)
            .unwrap();
        let init =
            to_node(&[relay::datagram_frame(link_id, &app.initiate_native().unwrap()).unwrap()]);
        let answered = node.receive_datagram_events(&init[0]).unwrap();
        let [PeerEvent::SendToRelay(response)] = answered.as_slice() else {
            panic!("expected one handshake response");
        };
        for event in reader
            .push(&from_relay(link_id, std::slice::from_ref(response)))
            .unwrap()
        {
            let RelayEvent::Datagram { payload, .. } = event else {
                panic!("expected a datagram");
            };
            for out in app.receive_datagram_events(&payload).unwrap() {
                if let PeerEvent::SendToRelay(keepalive) = out {
                    node.receive_datagram_events(&keepalive).unwrap();
                }
            }
        }
        let sent = app.send_message_frames(b"ls\n").unwrap();
        let got: Vec<PeerEvent> = sent
            .iter()
            .flat_map(|frame| node.receive_datagram_events(frame).unwrap())
            .collect();
        assert_eq!(got, vec![PeerEvent::Message(b"ls\n".to_vec())]);
        let echoed = from_relay(link_id, &node.send_message_frames(b"ok").unwrap());
        let mut got = Vec::new();
        for event in reader.push(&echoed).unwrap() {
            let RelayEvent::Datagram { payload, .. } = event else {
                panic!("expected a datagram");
            };
            got.extend(app.receive_datagram_events(&payload).unwrap());
        }
        assert_eq!(got, vec![PeerEvent::Message(b"ok".to_vec())]);
    }
}
