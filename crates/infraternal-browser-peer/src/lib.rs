//! Browser mesh peer packet core built on the pinned `GotaTun` `WireGuard` engine (D163, #580).
//!
//! This crate drives `gotatun::noise::Tunn` with no native TUN device or socket runtime so the
//! same packet core runs in WebAssembly inside a browser tab, while the shared UDP segment
//! framing ([`encode_segments`] and [`SegmentReassembler`]) is reused directly by the node-side
//! mesh tunnel handler over its existing `GotaTun` device.
//!
//! ## Wire layout inside the `WireGuard` tunnel
//!
//! Every decrypted tunnel payload is a valid IPv4/UDP packet addressed between the assigned mesh
//! addresses (`local_ipv4` and `remote_ipv4`) on [`TUNNEL_PORT`]. Carrying a real IPv4 header lets
//! `Packet::try_into_ipvx` trim `WireGuard` transport padding accurately and keeps the tunnel ready
//! for a future browser IP stack.
//!
//! Inside each UDP payload sits an 8-byte segment header so arbitrarily sized `infraternal-protocol`
//! leg-A mux messages (up to [`MAX_MESSAGE_BYTES`]) traverse the conservative relay datagram MTU
//! cleanly:
//!
//! - byte `0`: flags (`0x01` = first segment, `0x02` = last segment)
//! - byte `1`: reserved (must be `0`)
//! - bytes `2..6`: big-endian 32-bit segment sequence number
//! - bytes `6..8`: big-endian 16-bit segment payload length (`<= MAX_SEGMENT_PAYLOAD`)
//! - bytes `8..`: segment payload bytes
//!
//! ## Key handling
//!
//! [`LocalKey`] keeps the per-session X25519 private key inside Rust/WASM memory and exposes only
//! its 32-byte public key. Private key bytes are never logged or exported across the WASM
//! boundary.
//!
//! ## Post-quantum protection (D434)
//!
//! A tunnel is only ever built with a preshared key from the post-quantum exchange in [`pq`]:
//! [`LocalKey::connect`] takes a [`pq::PresharedSecret`], so there is no X25519-only tunnel. The
//! preshared key stays in Rust/WASM memory too; JavaScript never sees it.

#![forbid(unsafe_code)]

/// The first roster anchor for the tab and the extension (#897): the link, the check of an
/// approver's tagged answer, and the extension's open of the sealed pairing payload.
pub mod first_anchor;
/// The join-link page's check of a host's request (D498): it verifies the offer against the
/// link's secret, names "which operation" the tab's roster allows, wipes the secret right after
/// the check, and gives no answer itself: the tab's answer (D533) is signed in the roster signer
/// module.
pub mod join;
/// The post-quantum exchange that runs before the first WireGuard handshake: an ML-KEM-1024
/// key exchange plus a composite node identity proof, which together yield the WireGuard
/// preshared key (D434).
pub mod pq;
/// The browser relay's framing for the side that opens a link: admission, `Link`, notices and
/// datagram frames, with no I/O. The native apps use it through client-ffi (U8).
pub mod relay;
/// The tab's roster pin: node identity keys come only from the passkey-signed roster (D449).
pub mod roster;
/// Wiping the WebAssembly stack after work that handled a join link's secret (#801, g4r5 review).
#[cfg(target_arch = "wasm32")]
mod stack_wipe;

use std::sync::Arc;

use bytes::BytesMut;
use gotatun::{
    noise::{
        PresharedKey, Tunn, TunnResult, errors::WireGuardError, index_table::IndexTable,
        rate_limiter::RateLimiter,
    },
    packet::{Packet, WgKind},
    x25519::{PublicKey, StaticSecret},
};
use thiserror::Error;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

/// UDP port carried inside the IPv4 tunnel packets for browser-peer leg-A framing.
pub const TUNNEL_PORT: u16 = 51_821;

/// Conservative inner MTU that fits `WireGuard` and relay framing inside `SEND_DATAGRAM_MAX` (1152 B).
pub const TUNNEL_MTU: u16 = 1_100;

/// IPv4 header length with no options.
const IPV4_HEADER_LEN: usize = 20;

/// UDP header length.
const UDP_HEADER_LEN: usize = 8;

/// Segment framing header length inside the UDP payload.
const SEGMENT_HEADER_LEN: usize = 8;

/// Maximum application payload carried in a single `WireGuard` packet.
pub const MAX_SEGMENT_PAYLOAD: usize = 1_024;

/// Maximum reassembled leg-A message size accepted from a peer (4 MiB, matching the protocol limit).
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Segment flag marking the first chunk of a message.
const FLAG_FIRST: u8 = 0x01;

/// Segment flag marking the final chunk of a message.
const FLAG_LAST: u8 = 0x02;

/// Output tag in the flat WASM receive buffer for an outbound `WireGuard` datagram.
pub const WASM_TAG_NETWORK: u8 = 0;

/// Output tag in the flat WASM receive buffer for a complete decrypted application message.
pub const WASM_TAG_MESSAGE: u8 = 1;

/// Errors returned by [`LocalKey`] and [`BrowserPeer`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PeerError {
    /// A public key slice was not 32 bytes long.
    #[error("public key must be 32 bytes")]
    InvalidKeyLength,
    /// An IPv4 address slice was not 4 bytes long.
    #[error("IPv4 address must be 4 bytes")]
    InvalidIpv4Length,
    /// An outbound or inbound message exceeded [`MAX_MESSAGE_BYTES`].
    #[error("message exceeds maximum size of {MAX_MESSAGE_BYTES} bytes")]
    MessageTooLarge,
    /// The `WireGuard` handshake has not established a session yet, or refused the packet.
    #[error("WireGuard tunnel rejected packet: {0}")]
    Tunnel(String),
    /// An inbound datagram was not a valid `WireGuard` packet.
    #[error("malformed WireGuard datagram")]
    MalformedDatagram,
    /// A decrypted IPv4/UDP segment failed structural or address validation.
    #[error("malformed tunnel segment")]
    MalformedSegment,
    /// The platform has no working random source, so no key can be generated safely.
    #[error("no random source for key generation")]
    RandomUnavailable,
    /// The post-quantum exchange has not completed, so there is no preshared key to build a
    /// tunnel with (D434: no tunnel without one).
    #[error("post-quantum handshake has not completed")]
    HandshakeIncomplete,
}

/// Output produced by [`BrowserPeer::receive_datagram_events`].
#[derive(Debug, PartialEq, Eq)]
pub enum PeerEvent {
    /// An encrypted `WireGuard` control or data datagram that must be sent to the relay.
    SendToRelay(Vec<u8>),
    /// A complete, reassembled application message decrypted from the peer.
    Message(Vec<u8>),
}

/// Per-session X25519 key pair held inside the packet core with no private-key export.
///
/// The private key lives only in memory for the current session and is cleared on drop by
/// `StaticSecret`. Call [`LocalKey::public_bytes`] to obtain the 32-byte public key for lease
/// requests and peer configuration.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct LocalKey {
    secret: StaticSecret,
}

impl LocalKey {
    /// Generate a fresh X25519 key pair from the platform's cryptographic random source.
    ///
    /// # Errors
    /// Returns [`PeerError::RandomUnavailable`] if the platform has no random source (no Web
    /// Crypto in a browser, no OS source natively).
    pub fn generate_native() -> Result<Self, PeerError> {
        let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| PeerError::RandomUnavailable)?;
        // `mem::take` moves the bytes out and leaves zeros behind, so the `Zeroizing` buffer holds no
        // second copy of the key; `*seed` would copy the array and leave the original until drop.
        Ok(Self {
            secret: StaticSecret::from(core::mem::take(&mut *seed)),
        })
    }

    /// Return the 32-byte X25519 public key corresponding to this local key.
    #[must_use]
    pub fn public_key_array(&self) -> [u8; 32] {
        PublicKey::from(&self.secret).to_bytes()
    }

    /// Create a [`BrowserPeer`] tunnel bound to `remote_public_key`, the assigned mesh IPv4 pair,
    /// and the post-quantum preshared key `psk` (D434: the only way to build a tunnel).
    ///
    /// # Errors
    /// Returns [`PeerError::InvalidKeyLength`] if `remote_public_key` is not 32 bytes or
    /// [`PeerError::InvalidIpv4Length`] if either IPv4 slice is not 4 bytes.
    pub fn connect(
        &self,
        remote_public_key: &[u8],
        local_ipv4: &[u8],
        remote_ipv4: &[u8],
        psk: &pq::PresharedSecret,
    ) -> Result<BrowserPeer, PeerError> {
        let remote_bytes: [u8; 32] = remote_public_key
            .try_into()
            .map_err(|_| PeerError::InvalidKeyLength)?;
        let local_ip: [u8; 4] = local_ipv4
            .try_into()
            .map_err(|_| PeerError::InvalidIpv4Length)?;
        let remote_ip: [u8; 4] = remote_ipv4
            .try_into()
            .map_err(|_| PeerError::InvalidIpv4Length)?;

        let private = self.secret.clone();
        let local_public = PublicKey::from(&private);
        let remote = PublicKey::from(remote_bytes);
        let limiter = Arc::new(RateLimiter::new(&local_public, u64::MAX));
        let tunnel = Tunn::new(
            private,
            remote,
            Some(PresharedKey::copy_from(psk.as_bytes())),
            None,
            IndexTable::from_os_rng(),
            limiter,
        );
        Ok(BrowserPeer {
            tunnel,
            local_ip,
            remote_ip,
            next_send_seq: 0,
            reassembly: Reassembler::new(),
        })
    }

    /// Create a [`BrowserPeer`] for the node of a completed post-quantum `initiator`.
    ///
    /// The node key and the preshared key both come from the exchange, so a caller cannot pair a
    /// verified exchange with a different node key. This is the native twin of the WebAssembly
    /// `LocalKey::peer` and the only constructor the apps use (U8).
    ///
    /// # Errors
    /// Returns [`PeerError::HandshakeIncomplete`] if the exchange has not completed, or
    /// [`PeerError::InvalidIpv4Length`] if either IPv4 slice is not 4 bytes.
    pub fn connect_verified(
        &self,
        initiator: &pq::Initiator,
        local_ipv4: &[u8],
        remote_ipv4: &[u8],
    ) -> Result<BrowserPeer, PeerError> {
        let (node_wg, psk) = initiator
            .completed()
            .ok_or(PeerError::HandshakeIncomplete)?;
        self.connect(&node_wg, local_ipv4, remote_ipv4, psk)
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl LocalKey {
    /// Generate a fresh per-session X25519 key pair using the browser's CSPRNG.
    ///
    /// # Errors
    /// Throws a JavaScript error string if the browser has no Web Crypto random source.
    #[wasm_bindgen(constructor)]
    pub fn generate() -> Result<Self, JsValue> {
        Self::generate_native().map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Return the 32-byte X25519 public key to send to the server when requesting a relay lease.
    #[must_use]
    pub fn public_bytes(&self) -> Vec<u8> {
        self.public_key_array().to_vec()
    }

    /// Create a [`BrowserPeer`] for the node of a completed post-quantum `handshake`.
    ///
    /// The node key, host and preshared key all come from the handshake, so JavaScript cannot
    /// pair a verified exchange with a different node key.
    ///
    /// # Errors
    /// Returns a JavaScript error string if the handshake has not completed or an address slice
    /// has the wrong length.
    pub fn peer(
        &self,
        handshake: &wasm::PqHandshake,
        local_ipv4: &[u8],
        remote_ipv4: &[u8],
    ) -> Result<BrowserPeer, JsValue> {
        let (node_wg, psk) = handshake.completed()?;
        self.connect(&node_wg, local_ipv4, remote_ipv4, psk)
            .map_err(|error| JsValue::from_str(&error.to_string()))
    }
}

/// WebAssembly bindings for the post-quantum exchange (D434). The ML-KEM-1024 key and the derived
/// preshared key stay inside WASM; JavaScript only moves fragments and supplies the pinned node
/// identity key. The exchange itself is [`pq::Initiator`], the same code the native apps run.
#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use super::pq::{Binding, Initiator, PqError, PresharedSecret};
    use wasm_bindgen::prelude::*;

    /// One browser attempt of the post-quantum exchange, a thin wrapper over [`Initiator`].
    ///
    /// Create it after relay admission, send [`PqHandshake::hello`]'s fragments on the link, feed
    /// each incoming fragment to [`PqHandshake::receive`] until it returns `true`, then call
    /// [`super::LocalKey::peer`].
    #[wasm_bindgen]
    pub struct PqHandshake {
        /// The attempt; every key stays inside it.
        inner: Initiator,
    }

    #[wasm_bindgen]
    impl PqHandshake {
        /// Start an attempt bound to both `WireGuard` keys, the lease's target host and the pair
        /// token, trusting only the caller's roster pin: `node_host_id` (the 16-byte host the
        /// caller means to reach) and `node_identity` (that host's raw composite public key).
        /// Neither pin value is ever taken from the lease response.
        ///
        /// The transcript binds `lease_target_host_id`, and the node proof only verifies when it
        /// equals `node_host_id`, so a lease that names another host fails here.
        ///
        /// # Errors
        /// Returns a JavaScript error string if a key or identifier has the wrong length, the
        /// identity key does not parse, or the platform has no random source.
        #[wasm_bindgen(constructor)]
        pub fn new(
            node_host_id: &[u8],
            node_identity: &[u8],
            browser_wg: &[u8],
            node_wg: &[u8],
            lease_target_host_id: &[u8],
            pair_token: &[u8],
        ) -> Result<Self, JsValue> {
            let invalid = |_| JsValue::from_str("post-quantum binding has a wrong length");
            let binding = Binding {
                browser_wg: browser_wg.try_into().map_err(invalid)?,
                node_wg: node_wg.try_into().map_err(invalid)?,
                target_host_id: lease_target_host_id.try_into().map_err(invalid)?,
                pair_token: pair_token.try_into().map_err(invalid)?,
            };
            let pinned_host: [u8; 16] = node_host_id.try_into().map_err(invalid)?;
            let inner = Initiator::new(pinned_host, node_identity, binding).map_err(to_js)?;
            Ok(Self { inner })
        }

        /// Return the hello as length-prefixed relay datagrams (`[u16 BE len][datagram]...`).
        ///
        /// # Errors
        /// Returns a JavaScript error string if the key does not fit a message.
        pub fn hello(&self) -> Result<Vec<u8>, JsValue> {
            let mut out = Vec::new();
            for datagram in self.inner.hello_fragments().map_err(to_js)? {
                let len = u16::try_from(datagram.len()).map_err(|_| to_js(PqError::Malformed))?;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&datagram);
            }
            Ok(out)
        }

        /// Feed one reply fragment; return `true` once the reply verified and the key exists.
        ///
        /// # Errors
        /// Returns a JavaScript error string on a malformed fragment, a refused node proof, or a
        /// KEM failure. The attempt is then over.
        pub fn receive(&mut self, datagram: &[u8]) -> Result<bool, JsValue> {
            self.inner.receive(datagram).map_err(to_js)
        }
    }

    impl PqHandshake {
        /// The verified node key and preshared key, once the exchange completed.
        pub(crate) fn completed(&self) -> Result<([u8; 32], &PresharedSecret), JsValue> {
            self.inner
                .completed()
                .ok_or_else(|| JsValue::from_str("post-quantum handshake has not completed"))
        }
    }

    /// Turn a [`PqError`] into a JavaScript error string.
    fn to_js(error: PqError) -> JsValue {
        JsValue::from_str(&error.to_string())
    }
}

/// One encrypted `WireGuard` peer tunnel with bounded IPv4/UDP message framing.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct BrowserPeer {
    tunnel: Tunn,
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    next_send_seq: u32,
    reassembly: Reassembler,
}

impl BrowserPeer {
    /// Build a `WireGuard` handshake initiation datagram to start the Noise session.
    ///
    /// # Errors
    /// Returns [`PeerError::Tunnel`] if `GotaTun` refuses to format an initiation packet.
    pub fn initiate_native(&mut self) -> Result<Vec<u8>, PeerError> {
        self.tunnel
            .format_handshake_initiation(false)
            .map(|packet| wire_bytes(WgKind::HandshakeInit(packet)))
            .ok_or_else(|| PeerError::Tunnel("handshake initiation unavailable".to_owned()))
    }

    /// Advance `WireGuard` timers (keepalives, handshake retries, session expiry) and return any
    /// datagram that must be sent to the relay.
    pub fn poll_timer_native(&mut self) -> Option<Vec<u8>> {
        match self.tunnel.update_timers() {
            Ok(Some(packet)) => Some(wire_bytes(packet)),
            Ok(None) | Err(_) => None,
        }
    }

    /// Segment `payload` into IPv4/UDP packets and encrypt each into a `WireGuard` datagram.
    ///
    /// Empty payloads are encoded as a single empty segment so callers can send zero-length
    /// frames if needed. Messages larger than [`MAX_MESSAGE_BYTES`] are rejected before
    /// allocation.
    ///
    /// # Errors
    /// Returns [`PeerError::MessageTooLarge`] if `payload.len() > MAX_MESSAGE_BYTES` or
    /// [`PeerError::Tunnel`] if `GotaTun` cannot encapsulate a packet.
    pub fn send_message_frames(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, PeerError> {
        if payload.len() > MAX_MESSAGE_BYTES {
            return Err(PeerError::MessageTooLarge);
        }
        let chunk_count = if payload.is_empty() {
            1
        } else {
            payload.len().div_ceil(MAX_SEGMENT_PAYLOAD)
        };
        let mut out = Vec::with_capacity(chunk_count);
        for index in 0..chunk_count {
            let start = index * MAX_SEGMENT_PAYLOAD;
            let end = (start + MAX_SEGMENT_PAYLOAD).min(payload.len());
            let chunk = &payload[start..end];
            let mut flags = 0_u8;
            if index == 0 {
                flags |= FLAG_FIRST;
            }
            if index + 1 == chunk_count {
                flags |= FLAG_LAST;
            }
            let seq = self.next_send_seq;
            self.next_send_seq = self.next_send_seq.wrapping_add(1);
            let ipv4 = build_ipv4_udp_segment(self.local_ip, self.remote_ip, flags, seq, chunk)?;
            let packet = Packet::from_bytes(BytesMut::from(ipv4.as_slice()));
            if let Some(wg) = self.tunnel.handle_outgoing_packet(packet, || TUNNEL_MTU) {
                out.push(wire_bytes(wg));
            }
        }
        Ok(out)
    }

    /// Feed one `WireGuard` datagram received from the relay and collect all resulting events.
    ///
    /// When a handshake response completes, this method also drains any `WireGuard` packets that
    /// `GotaTun` queued while waiting for the session key.
    ///
    /// A handshake response that answers no initiation still pending is dropped with no events
    /// and no error (#974). The initiator starts a new handshake at the rekey limit and retries it
    /// every few seconds; when a busy device's answer queues behind terminal output, the answer
    /// to an initiation that retries already replaced arrives late, or the same answer twice.
    /// `WireGuard` drops such a packet. Ending the link instead killed live terminals at the
    /// two-minute rekey. Only that one case is dropped: the response carries no data, changes no
    /// session, and every other refusal (a response that fails verification included) is still
    /// an error.
    ///
    /// # Errors
    /// Returns [`PeerError::MalformedDatagram`] if `frame` is not a valid `WireGuard` packet,
    /// [`PeerError::Tunnel`] if decryption or handshake verification fails, or
    /// [`PeerError::MalformedSegment`] if a decrypted tunnel packet violates the IPv4/UDP framing.
    pub fn receive_datagram_events(&mut self, frame: &[u8]) -> Result<Vec<PeerEvent>, PeerError> {
        let packet = Packet::from_bytes(BytesMut::from(frame))
            .try_into_wg()
            .map_err(|_| PeerError::MalformedDatagram)?;
        let response = matches!(packet, WgKind::HandshakeResp(_));
        let mut events = Vec::new();
        match self.tunnel.handle_incoming_packet(packet) {
            TunnResult::WriteToNetwork(wg) => {
                events.push(PeerEvent::SendToRelay(wire_bytes(wg)));
                // Drain any packets queued behind the handshake completion.
                for queued in self.tunnel.get_queued_packets(|| TUNNEL_MTU) {
                    events.push(PeerEvent::SendToRelay(wire_bytes(queued)));
                }
            }
            TunnResult::WriteToTunnel(packet) if !packet.is_empty() => {
                let ipv4 = packet
                    .try_into_ipvx()
                    .map_err(|_| PeerError::MalformedSegment)?
                    .left()
                    .ok_or(PeerError::MalformedSegment)?;
                if let Some(message) = parse_ipv4_udp_segment(
                    ipv4.into_bytes().as_ref(),
                    self.remote_ip,
                    self.local_ip,
                    &mut self.reassembly,
                )? {
                    events.push(PeerEvent::Message(message));
                }
            }
            TunnResult::Done | TunnResult::WriteToTunnel(_) => {}
            // A stale handshake response (see above): it matches no pending initiation.
            TunnResult::Err(WireGuardError::UnexpectedPacket) if response => {}
            TunnResult::Err(error) => return Err(PeerError::Tunnel(format!("{error:?}"))),
        }
        Ok(events)
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl BrowserPeer {
    /// Create the initial `WireGuard` handshake initiation datagram.
    ///
    /// # Errors
    /// Returns a JavaScript error string if the handshake packet cannot be created.
    pub fn initiate(&mut self) -> Result<Vec<u8>, JsValue> {
        self.initiate_native()
            .map_err(|error| JsValue::from_str(&error.to_string()))
    }

    /// Poll `WireGuard` timers and return a datagram to send to the relay, or an empty buffer.
    pub fn poll_timer(&mut self) -> Vec<u8> {
        self.poll_timer_native().unwrap_or_default()
    }

    /// Encrypt one application message into length-prefixed `WireGuard` datagrams (`[u16 BE len][bytes]...`).
    ///
    /// # Errors
    /// Returns a JavaScript error string if the message exceeds the size limit or encryption fails.
    pub fn send_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, JsValue> {
        let frames = self
            .send_message_frames(payload)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let total: usize = frames.iter().map(|frame| 2 + frame.len()).sum();
        let mut out = Vec::with_capacity(total);
        for frame in frames {
            let len = u16::try_from(frame.len())
                .map_err(|_| JsValue::from_str("encrypted datagram exceeds u16 length"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&frame);
        }
        Ok(out)
    }

    /// Process one incoming `WireGuard` datagram and return tagged events:
    /// - `[0][u16 BE len][wg_datagram]` for outbound relay datagrams
    /// - `[1][u32 BE len][app_message]` for complete decrypted application messages
    ///
    /// # Errors
    /// Returns a JavaScript error string if the datagram or inner segment is invalid.
    pub fn receive_datagram(&mut self, frame: &[u8]) -> Result<Vec<u8>, JsValue> {
        let events = self
            .receive_datagram_events(frame)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let mut out = Vec::new();
        for event in events {
            match event {
                PeerEvent::SendToRelay(bytes) => {
                    let len = u16::try_from(bytes.len())
                        .map_err(|_| JsValue::from_str("relay datagram exceeds u16 length"))?;
                    out.push(WASM_TAG_NETWORK);
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(&bytes);
                }
                PeerEvent::Message(bytes) => {
                    let len = u32::try_from(bytes.len())
                        .map_err(|_| JsValue::from_str("message exceeds u32 length"))?;
                    out.push(WASM_TAG_MESSAGE);
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(&bytes);
                }
            }
        }
        Ok(out)
    }
}

/// Bounded in-order reassembler for segmented UDP application messages inside the tunnel.
///
/// Both [`BrowserPeer`] (in the browser WASM runtime) and the node-side UDP handler on
/// [`TUNNEL_PORT`] reuse this reassembler so segmentation and the [`MAX_MESSAGE_BYTES`] bound are
/// enforced identically on both ends of the `WireGuard` tunnel.
pub struct SegmentReassembler {
    inner: Reassembler,
}

impl Default for SegmentReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl SegmentReassembler {
    /// Create an empty segment reassembler ready for the first segment of a message.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: Reassembler::new(),
        }
    }

    /// Validate one raw UDP segment payload and return the complete message on the final segment.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::MalformedSegment`] when the 8-byte segment header is truncated, has
    /// non-zero reserved bits, has a mismatched payload length, or arrives out of sequence, and
    /// [`PeerError::MessageTooLarge`] when the reassembled payload exceeds [`MAX_MESSAGE_BYTES`].
    pub fn push_udp_payload(&mut self, seg: &[u8]) -> Result<Option<Vec<u8>>, PeerError> {
        if seg.len() < SEGMENT_HEADER_LEN {
            self.inner.reset();
            return Err(PeerError::MalformedSegment);
        }
        let flags = seg[0];
        let reserved = seg[1];
        if reserved != 0 {
            self.inner.reset();
            return Err(PeerError::MalformedSegment);
        }
        let seq = u32::from_be_bytes([seg[2], seg[3], seg[4], seg[5]]);
        let payload_len = usize::from(u16::from_be_bytes([seg[6], seg[7]]));
        if payload_len > MAX_SEGMENT_PAYLOAD || SEGMENT_HEADER_LEN + payload_len != seg.len() {
            self.inner.reset();
            return Err(PeerError::MalformedSegment);
        }
        self.inner.push(flags, seq, &seg[SEGMENT_HEADER_LEN..])
    }

    /// Discard any partial reassembly state after an error or transport reset.
    pub fn reset(&mut self) {
        self.inner.reset();
    }
}

/// Encode one application message into raw UDP segment payloads for [`TUNNEL_PORT`].
///
/// The caller's `next_seq` counter advances by one for each emitted segment so a node-side UDP
/// handler on the existing mesh device produces wire-compatible segments without instantiating a
/// second `WireGuard` stack.
///
/// # Errors
///
/// Returns [`PeerError::MessageTooLarge`] if `payload` exceeds [`MAX_MESSAGE_BYTES`].
pub fn encode_segments(payload: &[u8], next_seq: &mut u32) -> Result<Vec<Vec<u8>>, PeerError> {
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(PeerError::MessageTooLarge);
    }
    let chunk_count = payload.len().div_ceil(MAX_SEGMENT_PAYLOAD).max(1);
    let mut out = Vec::with_capacity(chunk_count);
    for idx in 0..chunk_count {
        let start = idx * MAX_SEGMENT_PAYLOAD;
        let end = (start + MAX_SEGMENT_PAYLOAD).min(payload.len());
        let chunk = &payload[start..end];
        let mut flags = 0_u8;
        if idx == 0 {
            flags |= FLAG_FIRST;
        }
        if idx + 1 == chunk_count {
            flags |= FLAG_LAST;
        }
        let seq = *next_seq;
        *next_seq = next_seq.wrapping_add(1);
        let payload_len_u16 = u16::try_from(chunk.len()).map_err(|_| PeerError::MessageTooLarge)?;
        let mut seg = Vec::with_capacity(SEGMENT_HEADER_LEN + chunk.len());
        seg.push(flags);
        seg.push(0);
        seg.extend_from_slice(&seq.to_be_bytes());
        seg.extend_from_slice(&payload_len_u16.to_be_bytes());
        seg.extend_from_slice(chunk);
        out.push(seg);
    }
    Ok(out)
}

/// Bounded in-order reassembly buffer for segmented application messages.
struct Reassembler {
    buffer: Vec<u8>,
    expected_seq: Option<u32>,
    active: bool,
}

impl Reassembler {
    /// Create an empty reassembler ready for the first segment.
    const fn new() -> Self {
        Self {
            buffer: Vec::new(),
            expected_seq: None,
            active: false,
        }
    }

    /// Append one validated segment and return the complete message when `FLAG_LAST` is set.
    fn push(&mut self, flags: u8, seq: u32, payload: &[u8]) -> Result<Option<Vec<u8>>, PeerError> {
        let is_first = (flags & FLAG_FIRST) != 0;
        let is_last = (flags & FLAG_LAST) != 0;
        if flags & !(FLAG_FIRST | FLAG_LAST) != 0 {
            self.reset();
            return Err(PeerError::MalformedSegment);
        }

        if is_first {
            self.buffer.clear();
            self.active = true;
            self.expected_seq = Some(seq.wrapping_add(1));
        } else {
            if !self.active || self.expected_seq != Some(seq) {
                self.reset();
                return Err(PeerError::MalformedSegment);
            }
            self.expected_seq = Some(seq.wrapping_add(1));
        }

        if self.buffer.len().saturating_add(payload.len()) > MAX_MESSAGE_BYTES {
            self.reset();
            return Err(PeerError::MessageTooLarge);
        }
        self.buffer.extend_from_slice(payload);

        if is_last {
            self.active = false;
            self.expected_seq = None;
            return Ok(Some(std::mem::take(&mut self.buffer)));
        }
        Ok(None)
    }

    /// Clear any partial message after a framing error.
    fn reset(&mut self) {
        self.buffer.clear();
        self.active = false;
        self.expected_seq = None;
    }
}

/// Encode one segment inside an IPv4/UDP packet with a valid IPv4 header checksum.
fn build_ipv4_udp_segment(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    flags: u8,
    seq: u32,
    payload: &[u8],
) -> Result<Vec<u8>, PeerError> {
    if payload.len() > MAX_SEGMENT_PAYLOAD {
        return Err(PeerError::MessageTooLarge);
    }
    let udp_len = UDP_HEADER_LEN + SEGMENT_HEADER_LEN + payload.len();
    let total_len = IPV4_HEADER_LEN + udp_len;
    let total_len_u16 = u16::try_from(total_len).map_err(|_| PeerError::MessageTooLarge)?;
    let udp_len_u16 = u16::try_from(udp_len).map_err(|_| PeerError::MessageTooLarge)?;
    let payload_len_u16 = u16::try_from(payload.len()).map_err(|_| PeerError::MessageTooLarge)?;

    let mut frame = vec![0_u8; total_len];
    // IPv4 header (20 bytes, IHL=5, protocol=17 UDP, TTL=64).
    frame[0] = 0x45;
    frame[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
    frame[8] = 64;
    frame[9] = 17;
    frame[12..16].copy_from_slice(&src_ip);
    frame[16..20].copy_from_slice(&dst_ip);
    let checksum = ipv4_header_checksum(&frame[..IPV4_HEADER_LEN]);
    frame[10..12].copy_from_slice(&checksum.to_be_bytes());

    // UDP header (8 bytes; checksum 0 is valid in IPv4 UDP and WireGuard authenticates the packet).
    let port = TUNNEL_PORT.to_be_bytes();
    frame[20..22].copy_from_slice(&port);
    frame[22..24].copy_from_slice(&port);
    frame[24..26].copy_from_slice(&udp_len_u16.to_be_bytes());

    // 8-byte segment header.
    frame[28] = flags;
    frame[29] = 0;
    frame[30..34].copy_from_slice(&seq.to_be_bytes());
    frame[34..36].copy_from_slice(&payload_len_u16.to_be_bytes());
    frame[36..].copy_from_slice(payload);
    Ok(frame)
}

/// Validate an incoming IPv4/UDP tunnel packet and feed its segment to `reassembly`.
fn parse_ipv4_udp_segment(
    packet: &[u8],
    expected_src: [u8; 4],
    expected_dst: [u8; 4],
    reassembly: &mut Reassembler,
) -> Result<Option<Vec<u8>>, PeerError> {
    if packet.len() < IPV4_HEADER_LEN + UDP_HEADER_LEN + SEGMENT_HEADER_LEN {
        return Err(PeerError::MalformedSegment);
    }
    let version = packet[0] >> 4;
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if version != 4 || ihl != IPV4_HEADER_LEN || packet[9] != 17 {
        return Err(PeerError::MalformedSegment);
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < IPV4_HEADER_LEN + UDP_HEADER_LEN + SEGMENT_HEADER_LEN || total_len > packet.len()
    {
        return Err(PeerError::MalformedSegment);
    }
    if packet[12..16] != expected_src || packet[16..20] != expected_dst {
        return Err(PeerError::MalformedSegment);
    }
    let src_port = u16::from_be_bytes([packet[20], packet[21]]);
    let dst_port = u16::from_be_bytes([packet[22], packet[23]]);
    let udp_len = usize::from(u16::from_be_bytes([packet[24], packet[25]]));
    if src_port != TUNNEL_PORT
        || dst_port != TUNNEL_PORT
        || udp_len < UDP_HEADER_LEN + SEGMENT_HEADER_LEN
        || IPV4_HEADER_LEN + udp_len > total_len
    {
        return Err(PeerError::MalformedSegment);
    }

    let seg = &packet[IPV4_HEADER_LEN + UDP_HEADER_LEN..IPV4_HEADER_LEN + udp_len];
    if seg.len() < SEGMENT_HEADER_LEN {
        reassembly.reset();
        return Err(PeerError::MalformedSegment);
    }
    let flags = seg[0];
    let reserved = seg[1];
    if reserved != 0 {
        reassembly.reset();
        return Err(PeerError::MalformedSegment);
    }
    let seq = u32::from_be_bytes([seg[2], seg[3], seg[4], seg[5]]);
    let payload_len = usize::from(u16::from_be_bytes([seg[6], seg[7]]));
    if payload_len > MAX_SEGMENT_PAYLOAD || SEGMENT_HEADER_LEN + payload_len != seg.len() {
        reassembly.reset();
        return Err(PeerError::MalformedSegment);
    }
    reassembly.push(flags, seq, &seg[SEGMENT_HEADER_LEN..])
}

/// Compute the standard RFC 791 one's-complement checksum for a 20-byte IPv4 header.
fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let mut index = 0;
    while index + 1 < header.len() {
        let word = u16::from_be_bytes([header[index], header[index + 1]]);
        sum += u32::from(word);
        index += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    u16::try_from(sum).map_or(0, |word| !word)
}

/// Copy one typed `WireGuard` datagram into a contiguous byte vector for relay framing.
fn wire_bytes(packet: WgKind) -> Vec<u8> {
    match packet {
        WgKind::HandshakeInit(packet) => packet.into_bytes().as_ref().to_vec(),
        WgKind::HandshakeResp(packet) => packet.into_bytes().as_ref().to_vec(),
        WgKind::CookieReply(packet) => packet.into_bytes().as_ref().to_vec(),
        WgKind::Data(packet) => packet.into_bytes().as_ref().to_vec(),
    }
}

/// Unit tests covering `WireGuard` handshake, segmentation, and input validation.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::pq::providers::{
        CompositeNodeProver, MlKem1024Initiator, MlKem1024Responder, PinnedNodeVerifier,
    };
    use super::*;

    /// Run the post-quantum exchange between the two keys with the real providers and return the
    /// browser's and the node's preshared keys.
    fn pq_exchange(
        browser: &LocalKey,
        node: &LocalKey,
    ) -> (pq::PresharedSecret, pq::PresharedSecret) {
        let binding = pq::Binding {
            browser_wg: browser.public_key_array(),
            node_wg: node.public_key_array(),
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
        (browser_psk, node_psk)
    }

    /// Drive a full Noise handshake between two peers and return them ready for data traffic.
    fn handshake_pair() -> (BrowserPeer, BrowserPeer) {
        let browser_key = LocalKey::generate_native().expect("key");
        let server_key = LocalKey::generate_native().expect("key");
        let browser_ip = [10, 254, 1, 2];
        let server_ip = [10, 254, 0, 1];
        let (browser_psk, server_psk) = pq_exchange(&browser_key, &server_key);
        let mut browser = browser_key
            .connect(
                &server_key.public_key_array(),
                &browser_ip,
                &server_ip,
                &browser_psk,
            )
            .expect("browser peer");
        let mut server = server_key
            .connect(
                &browser_key.public_key_array(),
                &server_ip,
                &browser_ip,
                &server_psk,
            )
            .expect("server peer");

        let init = browser.initiate_native().expect("init");
        let server_events = server
            .receive_datagram_events(&init)
            .expect("server recv init");
        assert_eq!(server_events.len(), 1);
        let PeerEvent::SendToRelay(resp) = &server_events[0] else {
            panic!("expected handshake response");
        };
        let browser_events = browser
            .receive_datagram_events(resp)
            .expect("browser recv resp");
        assert_ne!(browser_events, Vec::new());
        for event in browser_events {
            if let PeerEvent::SendToRelay(keepalive) = event {
                let ack = server
                    .receive_datagram_events(&keepalive)
                    .expect("server recv keepalive");
                assert_eq!(ack, Vec::new());
            }
        }
        (browser, server)
    }

    /// Verify small and multi-segment messages round-trip cleanly across a `WireGuard` tunnel.
    #[test]
    fn small_and_multi_segment_messages_round_trip_over_wireguard() {
        let (mut browser, mut server) = handshake_pair();

        // Small single-segment message.
        let small = b"hello terminal over wireguard";
        let frames = browser.send_message_frames(small).expect("send small");
        assert_eq!(frames.len(), 1);
        let events = server
            .receive_datagram_events(&frames[0])
            .expect("recv small");
        assert_eq!(events, vec![PeerEvent::Message(small.to_vec())]);

        // Multi-segment message larger than several MTUs (simulating a 20 KiB VT snapshot).
        let large: Vec<u8> = (0..20_000_u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let frames = server.send_message_frames(&large).expect("send large");
        assert!(frames.len() >= 20);
        let mut delivered = Vec::new();
        for frame in frames {
            delivered.extend(
                browser
                    .receive_datagram_events(&frame)
                    .expect("recv segment"),
            );
        }
        assert_eq!(delivered, vec![PeerEvent::Message(large)]);
    }

    /// Verify oversized messages, malformed `WireGuard` datagrams, and spoofed IPs are rejected.
    #[test]
    fn oversized_and_malformed_inputs_are_rejected() {
        let (mut browser, mut server) = handshake_pair();
        let oversized = vec![0_u8; MAX_MESSAGE_BYTES + 1];
        assert_eq!(
            browser.send_message_frames(&oversized),
            Err(PeerError::MessageTooLarge)
        );
        assert_eq!(
            server.receive_datagram_events(&[1, 2, 3]),
            Err(PeerError::MalformedDatagram)
        );

        // Wrong source IP inside a crafted IPv4 packet is rejected by parse_ipv4_udp_segment.
        let bad_ip = build_ipv4_udp_segment(
            [10, 254, 9, 9],
            [10, 254, 0, 1],
            FLAG_FIRST | FLAG_LAST,
            0,
            b"x",
        )
        .expect("build");
        let mut reassembly = Reassembler::new();
        assert_eq!(
            parse_ipv4_udp_segment(&bad_ip, [10, 254, 1, 2], [10, 254, 0, 1], &mut reassembly),
            Err(PeerError::MalformedSegment)
        );
    }

    /// Verify peer construction rejects invalid key and IPv4 address lengths.
    #[test]
    fn key_and_address_lengths_are_validated() {
        let key = LocalKey::generate_native().expect("key");
        let (psk, _) = pq_exchange(&key, &LocalKey::generate_native().expect("key"));
        assert_eq!(
            key.connect(&[0; 31], &[10, 0, 0, 1], &[10, 0, 0, 2], &psk)
                .err(),
            Some(PeerError::InvalidKeyLength)
        );
        assert_eq!(
            key.connect(&[0; 32], &[10, 0, 0], &[10, 0, 0, 2], &psk)
                .err(),
            Some(PeerError::InvalidIpv4Length)
        );
    }

    /// Verify the post-quantum key is really mixed into `WireGuard`: with matching X25519 keys but
    /// preshared keys from two different exchanges, the node refuses the handshake.
    #[test]
    fn mismatched_post_quantum_keys_fail_the_wireguard_handshake() {
        let browser_key = LocalKey::generate_native().expect("key");
        let server_key = LocalKey::generate_native().expect("key");
        let (browser_psk, _) = pq_exchange(&browser_key, &server_key);
        let (_, other_server_psk) = pq_exchange(&browser_key, &server_key);
        let mut browser = browser_key
            .connect(
                &server_key.public_key_array(),
                &[10, 0, 0, 2],
                &[10, 0, 0, 1],
                &browser_psk,
            )
            .expect("browser peer");
        let mut server = server_key
            .connect(
                &browser_key.public_key_array(),
                &[10, 0, 0, 1],
                &[10, 0, 0, 2],
                &other_server_psk,
            )
            .expect("server peer");
        let init = browser.initiate_native().expect("init");
        // The initiation carries no PSK-dependent MAC, so the node may answer it ...
        let answered = server.receive_datagram_events(&init).unwrap_or_default();
        // ... but the browser cannot complete a session from a response keyed with another PSK.
        let mut established = false;
        for event in answered {
            if let PeerEvent::SendToRelay(response) = event {
                established |= browser.receive_datagram_events(&response).is_ok();
            }
        }
        assert!(
            !established,
            "a WireGuard session formed with mismatched preshared keys"
        );
    }

    /// Verify the native path the apps use: a [`pq::Initiator`] exchange with a node, then
    /// [`LocalKey::connect_verified`], gives a tunnel that carries a message both ways. Before the
    /// exchange completes there is no tunnel at all.
    #[test]
    fn native_initiator_builds_a_working_tunnel_and_nothing_before() {
        let app_key = LocalKey::generate_native().expect("key");
        let node_key = LocalKey::generate_native().expect("key");
        let identity = infraternal_sig::SecretKey::generate().expect("identity");
        let binding = pq::Binding {
            browser_wg: app_key.public_key_array(),
            node_wg: node_key.public_key_array(),
            target_host_id: [3; 16],
            pair_token: [4; 16],
        };
        let mut initiator =
            pq::Initiator::new([3; 16], &identity.public_key().to_bytes(), binding).expect("start");
        let (app_ip, node_ip) = ([10, 254, 1, 2], [10, 254, 0, 1]);
        assert_eq!(
            app_key
                .connect_verified(&initiator, &app_ip, &node_ip)
                .err(),
            Some(PeerError::HandshakeIncomplete)
        );

        let mut hello = pq::PqAssembler::new(pq::PQ_KIND_HELLO);
        let mut message = None;
        for piece in initiator.hello_fragments().expect("hello") {
            message = hello.push(&piece).expect("hello fragment");
        }
        let prover = CompositeNodeProver { key: &identity };
        let (reply, node_psk) = pq::responder_reply(
            &binding,
            &message.expect("whole hello"),
            &MlKem1024Responder,
            &prover,
        )
        .expect("reply");
        let mut done = false;
        for piece in pq::fragment(pq::PQ_KIND_REPLY, &reply).expect("fragments") {
            done = initiator.receive(&piece).expect("reply fragment");
        }
        assert!(done);

        let mut app = app_key
            .connect_verified(&initiator, &app_ip, &node_ip)
            .expect("app peer");
        let mut node = node_key
            .connect(&app_key.public_key_array(), &node_ip, &app_ip, &node_psk)
            .expect("node peer");
        let init = app.initiate_native().expect("init");
        let answered = node.receive_datagram_events(&init).expect("node init");
        let [PeerEvent::SendToRelay(response)] = answered.as_slice() else {
            panic!("expected one handshake response");
        };
        for event in app.receive_datagram_events(response).expect("app resp") {
            if let PeerEvent::SendToRelay(keepalive) = event {
                node.receive_datagram_events(&keepalive).expect("keepalive");
            }
        }
        let frames = app.send_message_frames(b"keystroke").expect("send");
        let delivered: Vec<PeerEvent> = frames
            .iter()
            .flat_map(|frame| node.receive_datagram_events(frame).expect("node recv"))
            .collect();
        assert_eq!(delivered, vec![PeerEvent::Message(b"keystroke".to_vec())]);
        let frames = node.send_message_frames(b"echo").expect("send back");
        let delivered: Vec<PeerEvent> = frames
            .iter()
            .flat_map(|frame| app.receive_datagram_events(frame).expect("app recv"))
            .collect();
        assert_eq!(delivered, vec![PeerEvent::Message(b"echo".to_vec())]);
    }

    /// Verify 4 MiB messages round-trip through both `BrowserPeer` and the shared UDP segmenter,
    /// while 4 MiB + 1 byte fails explicitly with [`PeerError::MessageTooLarge`].
    #[test]
    fn four_mib_message_round_trips_and_over_limit_fails_explicitly() {
        assert_eq!(MAX_MESSAGE_BYTES, 4 * 1024 * 1024);

        let payload: Vec<u8> = (0..MAX_MESSAGE_BYTES)
            .map(|idx| u8::try_from(idx % 251).unwrap())
            .collect();

        // Shared UDP segmenter/reassembler path used by the node-side mesh tunnel handler.
        let mut seq = 7_u32;
        let segments = encode_segments(&payload, &mut seq).expect("encode 4 MiB segments");
        assert_eq!(segments.len(), MAX_MESSAGE_BYTES / MAX_SEGMENT_PAYLOAD);
        let mut reassembler = SegmentReassembler::new();
        let mut completed = None;
        for seg in &segments {
            if let Some(msg) = reassembler.push_udp_payload(seg).expect("push segment") {
                assert!(completed.is_none());
                completed = Some(msg);
            }
        }
        assert_eq!(completed.as_deref(), Some(payload.as_slice()));

        // Full WireGuard tunnel round-trip for a 4 MiB message.
        let (mut browser, mut node) = handshake_pair();
        let frames = browser
            .send_message_frames(&payload)
            .expect("encrypt 4 MiB message");
        assert_eq!(frames.len(), MAX_MESSAGE_BYTES / MAX_SEGMENT_PAYLOAD);
        let mut delivered = Vec::new();
        for frame in &frames {
            delivered.extend(
                node.receive_datagram_events(frame)
                    .expect("decrypt segment"),
            );
        }
        assert_eq!(delivered, vec![PeerEvent::Message(payload)]);

        // One byte over the 4 MiB protocol limit is rejected explicitly on both APIs.
        let oversized = vec![0_u8; MAX_MESSAGE_BYTES + 1];
        assert_eq!(
            encode_segments(&oversized, &mut seq),
            Err(PeerError::MessageTooLarge)
        );
        assert_eq!(
            browser.send_message_frames(&oversized),
            Err(PeerError::MessageTooLarge)
        );
    }
}
