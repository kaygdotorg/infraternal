//! Packet boundaries keep viewer traffic revocable and reserve space for holder traffic.

use super::{MAX_HELD_KEYS, MAX_OUTPUT_BYTES};
use std::collections::VecDeque;
use std::io::{self, Write};

/// Bound queue metadata even when the target accepts no bytes.
const MAX_VIEWER_PACKETS: usize = 1024;

/// Input state changes only when a complete packet reaches the transport.
#[derive(Clone, Copy)]
pub(super) enum Effect {
    /// A clipboard packet does not change held input.
    None,
    /// A completed framebuffer request allows one server update.
    Request,
    /// Key state after the packet.
    Key(u32, bool),
    /// Pointer state after the packet, including its last position.
    Pointer(u16, u16, u8),
}

/// Tracks the projected and the delivered held input separately.
#[derive(Clone, Default)]
struct Input {
    /// Unique keys that are down.
    keys: Vec<u32>,
    /// Last delivered coordinates while any button is down.
    pointer: Option<(u16, u16)>,
}

impl Input {
    /// Applies the effect of a queued or completed packet.
    fn apply(&mut self, effect: Effect) {
        match effect {
            Effect::None | Effect::Request => {}
            Effect::Key(key, down) => {
                let position = self.keys.iter().position(|&held| held == key);
                match (position, down) {
                    (None, true) => self.keys.push(key),
                    (Some(index), false) => {
                        self.keys.swap_remove(index);
                    }
                    _ => {}
                }
            }
            Effect::Pointer(x, y, buttons) => {
                self.pointer = (buttons != 0).then_some((x, y));
            }
        }
    }
}

/// Inline storage for short packets and exact-size storage for clipboard payloads.
enum Body {
    /// Inline bytes and their used length.
    Short([u8; 10], usize),
    /// Clipboard header and payload.
    Clipboard(Box<[u8]>),
}

impl Body {
    /// Copies a protocol packet of at most ten bytes.
    fn short(bytes: &[u8]) -> Self {
        let mut inline = [0; 10];
        inline[..bytes.len()].copy_from_slice(bytes);
        Self::Short(inline, bytes.len())
    }

    /// Borrows the complete wire packet.
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Short(bytes, len) => &bytes[..*len],
            Self::Clipboard(bytes) => bytes,
        }
    }
}

/// One indivisible RFB packet with its attachment ownership and input effect.
struct Entry {
    /// The bytes to send.
    body: Body,
    /// True for an action of the current viewer.
    viewer: bool,
    /// Input state change when the packet finishes.
    effect: Effect,
}

/// Bounded pending packets, with extra slots for releases and one refresh request.
#[derive(Default)]
pub(super) struct Output {
    /// Packets in wire order.
    entries: VecDeque<Entry>,
    /// Full lengths of queued packets, including a partially sent front packet.
    bytes: usize,
    /// Bytes already accepted from the front packet.
    offset: usize,
    /// Held input after applying queued actions.
    projected: Input,
    /// Held input after the last complete written packet.
    delivered: Input,
}

impl Output {
    /// Whether the transport still has packets to send.
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// A refresh still in the queue prevents duplicate requests.
    pub(super) fn has_request(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| matches!(entry.effect, Effect::Request))
    }

    /// True while a holder-generated key or button release is still queued.
    pub(super) fn has_releases(&self) -> bool {
        self.entries.iter().any(|entry| {
            !entry.viewer && matches!(entry.effect, Effect::Key(..) | Effect::Pointer(..))
        })
    }

    /// Drops old coordinate packets and queues any delivered button release on the new size.
    pub(super) fn fence_pointer(&mut self, size: (u16, u16)) -> io::Result<()> {
        let pointer = |entry: &Entry| matches!(entry.effect, Effect::Pointer(..));
        if self.offset != 0 && self.entries.front().is_some_and(pointer) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.entries.retain(|entry| !pointer(entry));
        self.bytes = self
            .entries
            .iter()
            .map(|entry| entry.body.bytes().len())
            .sum();
        self.projected = self.delivered.clone();
        for entry in &self.entries {
            self.projected.apply(entry.effect);
        }
        self.release_pointer(size);
        Ok(())
    }

    /// Refuses extra distinct holds so all releases fit in reserved slots.
    pub(super) fn allows_key(&self, key: u32) -> bool {
        self.projected.keys.len() < MAX_HELD_KEYS || self.projected.keys.contains(&key)
    }

    /// Checks both queue limits before accepting a viewer action.
    pub(super) fn fits_viewer(&self, size: usize) -> bool {
        self.entries.len() < MAX_VIEWER_PACKETS
            && size <= MAX_OUTPUT_BYTES.saturating_sub(self.bytes)
    }

    /// Enqueues a bounded short packet in wire order.
    pub(super) fn short(&mut self, bytes: &[u8], viewer: bool, effect: Effect) {
        self.push(Body::short(bytes), viewer, effect);
    }

    /// Enqueues an already bounded clipboard packet.
    pub(super) fn clipboard(&mut self, bytes: Vec<u8>) {
        self.push(
            Body::Clipboard(bytes.into_boxed_slice()),
            true,
            Effect::None,
        );
    }

    /// Adds a packet after its caller has checked the relevant queue budget.
    fn push(&mut self, body: Body, viewer: bool, effect: Effect) {
        self.bytes += body.bytes().len();
        self.projected.apply(effect);
        self.entries.push_back(Entry {
            body,
            viewer,
            effect,
        });
    }

    /// Purges the old attachment and queues safe releases for its delivered input.
    ///
    /// A partial viewer packet cannot be completed or skipped. Its caller must close the stream.
    pub(super) fn revoke(&mut self, size: (u16, u16)) -> io::Result<()> {
        if self.offset != 0 && self.entries.front().is_some_and(|entry| entry.viewer) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.entries.retain(|entry| !entry.viewer);
        self.bytes = self
            .entries
            .iter()
            .map(|entry| entry.body.bytes().len())
            .sum();
        self.projected = Input::default();
        // Earlier releases are ordered before any new viewer action. If any remain,
        // the new viewer cannot have delivered input of its own yet.
        if self.has_releases() {
            return Ok(());
        }
        for index in (0..self.delivered.keys.len()).rev() {
            let key = self.delivered.keys[index];
            self.short(&key_packet(key, false), false, Effect::Key(key, false));
        }
        self.release_pointer(size);
        Ok(())
    }

    /// Clamps a release before writing it into the current framebuffer's coordinate space.
    fn release_pointer(&mut self, size: (u16, u16)) {
        if let Some((x, y)) = self.delivered.pointer {
            let (width, height) = size;
            let (x, y) = (x.min(width - 1), y.min(height - 1));
            self.short(&pointer_packet(x, y, 0), false, Effect::Pointer(x, y, 0));
        }
    }

    /// Writes only at known packet boundaries and records completed input effects.
    pub(super) fn flush(
        &mut self,
        stream: &mut impl Write,
        requested: &mut bool,
    ) -> io::Result<()> {
        while let Some(entry) = self.entries.front() {
            let bytes = entry.body.bytes();
            match stream.write(&bytes[self.offset..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => {
                    self.offset += count;
                    if self.offset == bytes.len() {
                        self.offset = 0;
                        self.bytes -= bytes.len();
                        if matches!(entry.effect, Effect::Request) {
                            *requested = true;
                        }
                        self.delivered.apply(entry.effect);
                        self.entries.pop_front();
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        stream.flush()
    }
}

/// Encodes a key event or holder-generated release.
pub(super) fn key_packet(key: u32, down: bool) -> [u8; 8] {
    let [a, b, c, d] = key.to_be_bytes();
    [4, u8::from(down), 0, 0, a, b, c, d]
}

/// Encodes a pointer event or holder-generated release.
pub(super) fn pointer_packet(x: u16, y: u16, buttons: u8) -> [u8; 6] {
    let [xh, xl] = x.to_be_bytes();
    let [yh, yl] = y.to_be_bytes();
    [5, buttons, xh, xl, yh, yl]
}
