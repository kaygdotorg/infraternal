//! First-party RFB client for an already isolated local console [D104, D282, D292].
//!
//! The node can keep this connection and its framebuffer after a viewer leaves.
//! The local adapter checks the console identity before negotiating RFB.
//! The holder installs action rights from the admitted viewer’s rule.

use self::output::{Effect, Output, key_packet, pointer_packet};
use crate::wire::{Encoding, Rect, RectangleHeader};
#[cfg(any(
    test,
    feature = "test-support",
    target_os = "linux",
    target_os = "macos"
))]
use crate::wire::{PixelFormat, VERSION_3_8};
use flate2::{Decompress, FlushDecompress, Status};
use std::io::{self, Cursor, Read, Write};
use std::time::Instant;

/// Nonblocking framing for the server’s messages.
#[path = "client/packet.rs"]
mod packet;

/// Bounds the two compressed payloads accepted from a server.
#[path = "client/payload.rs"]
mod payload;

/// Packet boundaries and input state for revocable output.
#[path = "client/output.rs"]
mod output;

/// Gate the built-in Mac account login separately from the portable parser.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[path = "client/apple.rs"]
mod apple;
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
pub use apple::{MacLogin, MacSessionChoice, MacSessionOffer};

/// Pinned transport for the opt-in remote Mac account probe.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[path = "client/mac_carrier.rs"]
mod mac_carrier;
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
pub use mac_carrier::{MacHostPin, MacSshTarget, probe_mac_login};

/// Credential rebinding for an interrupted Mac connection.
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
#[path = "client/mac_redial.rs"]
mod mac_redial;
#[cfg(all(feature = "apple-login", any(target_os = "linux", target_os = "macos")))]
pub use mac_redial::{
    MacRedialAttempt, MacRedialAuthority, MacRedialFence, MacRedialLease, MacRedialResult,
    MacSavedCredential, MacSessionBinding, MacUnlockApproval, probe_mac_redial,
};

/// Admission for the named local console process.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "client/local.rs"]
mod local;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use local::LocalConsole;

/// In-memory client driver available to the tests and fuzz target.
#[cfg(any(test, feature = "test-support"))]
#[path = "client/fuzz.rs"]
mod fuzz;
#[cfg(any(test, feature = "test-support"))]
pub use fuzz::exercise_client;

/// Scripted peers for the RFB client.
#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;

/// Maximum retained local-console picture size, in pixels [#223].
const MAX_PIXELS: usize = 4_194_304;
/// Bounds packet work even for servers that send empty rectangles.
const MAX_RECTANGLES: u16 = 4096;
/// Caps both desktop labels and legacy clipboard messages before any allocation.
const MAX_TEXT_BYTES: usize = 1 << 20;
/// The server's legacy framebuffer resize notification.
const DESKTOP_SIZE: Encoding = Encoding(-223);
/// Advertise framebuffer encodings. Extended Clipboard needs Caps that match the decoder limits.
#[cfg(any(
    test,
    feature = "test-support",
    target_os = "linux",
    target_os = "macos"
))]
const SET_ENCODINGS: [Encoding; 3] = [DESKTOP_SIZE, Encoding::ZLIB, Encoding::RAW];

/// Make room for a whole clipboard message plus queued control and release packets.
const MAX_OUTPUT_BYTES: usize = MAX_TEXT_BYTES + 4096;
/// Bound input the holder needs to release when the controller detaches.
const MAX_HELD_KEYS: usize = 64;

/// Rights copied from a verified viewer’s access rule. The default is deny.
#[derive(Clone, Copy, Default)]
pub struct Access {
    /// Allow keyboard and pointer control.
    pub control: bool,
    /// Allow text to flow from the target to the viewer.
    pub clipboard_from_target: bool,
    /// Allow text to flow from the viewer to the target.
    pub clipboard_to_target: bool,
}

/// A picture owned by the holder and borrowed by its snapshot reader.
#[derive(Default)]
pub struct Framebuffer {
    /// Width and height in target pixels.
    size: (u16, u16),
    /// Connection-local tag carried by pointer actions for these coordinates.
    geometry_revision: u64,
    /// Packed, opaque BGRA rows.
    pixels: Vec<u8>,
}

impl Framebuffer {
    /// Clears the picture and frees an undersized allocation before growing it.
    fn resize(&mut self, width: u16, height: u16) -> io::Result<()> {
        let count = usize::from(width) * usize::from(height);
        if count == 0 || count > MAX_PIXELS {
            return Err(invalid("RFB framebuffer dimensions are out of range"));
        }
        let len = count
            .checked_mul(4)
            .ok_or_else(|| invalid("RFB framebuffer bytes overflow"))?;
        self.geometry_revision = self
            .geometry_revision
            .checked_add(1)
            .ok_or_else(|| invalid("RFB geometry revision expired"))?;
        if self.pixels.capacity() < len {
            self.pixels = Vec::new();
            self.pixels = vec![0; len];
        } else {
            self.pixels.clear();
            self.pixels.resize(len, 0);
        }
        self.size = (width, height);
        Ok(())
    }

    /// The connection-local geometry revision to use for pointer actions on this frame.
    #[must_use]
    pub fn geometry_revision(&self) -> u64 {
        self.geometry_revision
    }

    /// Validates a raw rectangle before reserving or slicing its pixel payload.
    fn check_rectangle(&self, rect: Rect) -> io::Result<usize> {
        let Rect {
            x,
            y,
            width,
            height,
        } = rect;
        let (frame_width, frame_height) = self.size;
        if width == 0
            || height == 0
            || u32::from(x) + u32::from(width) > u32::from(frame_width)
            || u32::from(y) + u32::from(height) > u32::from(frame_height)
        {
            return Err(invalid("RFB rectangle is outside the framebuffer"));
        }
        Ok(usize::from(width) * usize::from(height))
    }

    /// Returns the picture dimensions in target pixels.
    #[must_use]
    pub fn size(&self) -> (u16, u16) {
        self.size
    }

    /// Returns packed opaque BGRA bytes in row order.
    #[must_use]
    pub fn bgra(&self) -> &[u8] {
        &self.pixels
    }
}

/// A message read from the remote console.
pub enum Event {
    /// The retained picture changed.
    Frame,
    /// The target completed a request without changing any pixels.
    Unchanged,
    /// The target resized. A full refresh has been requested.
    Resize,
    /// The target emitted a bell.
    Bell,
    /// Legacy clipboard text decoded from Latin-1.
    Clipboard(String),
    /// A clipboard message consumed without exposing text to a viewer.
    ClipboardIgnored,
}

impl std::fmt::Debug for Event {
    /// Describes the message without logging clipboard contents.
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(match self {
            Self::Frame => "Frame",
            Self::Unchanged => "Unchanged",
            Self::Resize => "Resize",
            Self::Bell => "Bell",
            Self::Clipboard(_) => "Clipboard",
            Self::ClipboardIgnored => "ClipboardIgnored",
        })
    }
}

/// A connected RFB client with one retained picture and at most one update in flight.
///
/// Whether an admitted target has supplied its current full picture.
#[derive(Clone, Copy, Eq, PartialEq)]
enum PictureStage {
    /// Initial negotiation may accept input while the first refresh is in flight.
    #[cfg(any(
        test,
        feature = "test-support",
        target_os = "linux",
        target_os = "macos"
    ))]
    Starting,
    /// Discard old coordinates until the refreshed picture arrives.
    Resizing,
    /// The latest picture is available and its coordinates are current.
    Ready,
}

/// A byte stream alone cannot enter the unauthenticated local console protocol.
///
/// ```compile_fail
/// use infraternal_plugin_vnc::client::Client;
/// use std::io::Cursor;
/// let _ = Client::open(Cursor::new(Vec::<u8>::new()));
/// ```
pub struct Client<S> {
    /// The verified transport carrying RFB bytes.
    io: S,
    /// Picture private until the server responds to a full refresh.
    frame: Framebuffer,
    /// Incremental wire framing for an update the peer has started.
    pending: packet::Pending,
    /// Connection-wide dictionary for zlib rectangles.
    inflate: Decompress,
    /// Buffered writes in wire order. The holder drains them when the socket is writable.
    output: Output,
    /// Closes the live transport when its framing or authority is lost.
    close_transport: fn(&S),
    /// The admitted viewer’s current rights.
    access: Access,
    /// Absolute deadline for startup or a resize refresh.
    full_deadline: Option<Instant>,
    /// Absolute deadline for a holder-generated input release.
    release_deadline: Option<Instant>,
    /// Owns the snapshot and pointer fence state.
    picture: PictureStage,
    /// True after a successful framebuffer request and before its reply.
    requested: bool,
    /// True after an I/O or protocol error, which can leave the stream mid-message.
    failed: bool,
}

impl<S: Read + Write> Client<S> {
    /// Negotiates the wire from the checked console adapter or test fixture.
    #[cfg(any(
        test,
        feature = "test-support",
        target_os = "linux",
        target_os = "macos"
    ))]
    fn open(mut io: S) -> io::Result<Self> {
        let deadline = Instant::now() + packet::MESSAGE_TIMEOUT;
        negotiate_local(&mut io)?;
        let header = read::<24>(&mut io)?;
        let mut frame = Framebuffer::default();
        frame.resize(word(&header[0..2]), word(&header[2..4]))?;
        discard_name(&mut io, &header[20..24])?;
        let mut format = [0; 20];
        format[4..].copy_from_slice(&PixelFormat::XRGB8888_LE.to_wire());
        io.write_all(&format)?;
        io.write_all(&[2, 0])?;
        io.write_all(
            &u16::try_from(SET_ENCODINGS.len())
                .map_err(|_| invalid("Too many RFB encodings"))?
                .to_be_bytes(),
        )?;
        for encoding in SET_ENCODINGS {
            io.write_all(&encoding.0.to_be_bytes())?;
        }
        let mut client = Self {
            io,
            frame,
            pending: packet::Pending::default(),
            inflate: Decompress::new(true),
            output: Output::default(),
            close_transport: |_| {},
            access: Access::default(),
            full_deadline: Some(deadline),
            release_deadline: None,
            picture: PictureStage::Starting,
            requested: false,
            failed: false,
        };
        client.request(false)?;
        Ok(client)
    }

    /// Borrows the latest complete picture for a joining viewer.
    #[must_use]
    pub fn frame(&self) -> Option<&Framebuffer> {
        (self.picture == PictureStage::Ready && !self.failed).then_some(&self.frame)
    }

    /// Requests another update after the holder has processed the previous reply.
    ///
    /// # Errors
    /// Returns an error after stream failure, or on write failure.
    pub fn request_incremental(&mut self) -> io::Result<()> {
        self.check_live()?;
        if self.requested || self.output.has_request() {
            return Ok(());
        }
        self.request(self.picture == PictureStage::Ready)
    }

    /// Polls one server message from a nonblocking transport.
    ///
    /// A pending reply leaves input and the last complete frame available.
    /// Register level-triggered readability. A large update can yield while
    /// unread bytes still remain on the socket.
    ///
    /// # Errors
    /// A would-block result means the holder can wait for readable bytes or
    /// the message deadline. Other errors retire the stream.
    pub fn receive(&mut self) -> io::Result<Event> {
        self.receive_at(Instant::now)
    }

    /// The earliest deadline for a full refresh, a started reply or input release.
    #[must_use]
    pub fn receive_deadline(&self) -> Option<Instant> {
        [
            self.full_deadline,
            self.pending.deadline(),
            self.release_deadline,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Polls with a monotonic clock supplied by the caller or test.
    fn receive_at(&mut self, now: impl Fn() -> Instant) -> io::Result<Event> {
        self.check_live()?;
        self.check_release_deadline(now())?;
        if let Err(error) = self.pending.poll(
            &mut self.io,
            &mut self.frame,
            self.requested,
            self.full_deadline,
            &now,
        ) {
            if error.kind() != io::ErrorKind::WouldBlock {
                self.retire();
            }
            return Err(error);
        }

        // Decode only a complete packet. Restoring the scratch avoids an
        // allocation and keeps the previous picture available until this point.
        let mut pending = std::mem::take(&mut self.pending);
        let result = if pending.direct_frame() {
            self.requested = false;
            self.picture = PictureStage::Ready;
            self.full_deadline = None;
            Ok(Event::Frame)
        } else {
            self.read_message(pending.message(), now())
        };
        pending.reset();
        self.pending = pending;
        if result.is_err() {
            self.retire();
        }
        result
    }

    /// Replaces the viewer’s rights after releasing the previous viewer’s input.
    ///
    /// # Errors
    /// Propagates transport errors. Any queued releases are sent before the
    /// new viewer's actions.
    pub fn set_access(&mut self, access: Access) -> io::Result<()> {
        self.detach()?;
        self.access = access;
        Ok(())
    }

    /// Revokes viewer actions and releases input that reached the target.
    ///
    /// # Errors
    /// A partly sent viewer packet retires the transport. On backpressure,
    /// holder-generated releases stay queued ahead of a new viewer's actions.
    pub fn detach(&mut self) -> io::Result<()> {
        self.access = Access::default();
        self.check_live()?;
        if let Err(error) = self.output.revoke(self.frame.size) {
            self.retire();
            return Err(error);
        }
        self.arm_release_deadline(Instant::now());
        self.flush_pending()
    }

    /// Accepts a keysym press or release.
    ///
    /// # Errors
    /// Refuses a viewer without control, excess held keys or a failed stream.
    pub fn key(&mut self, keysym: u32, pressed: bool) -> io::Result<()> {
        require(self.access.control)?;
        if pressed && !self.output.allows_key(keysym) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Too many RFB keys held",
            ));
        }
        let packet = key_packet(keysym, pressed);
        self.reserve_viewer(packet.len())?;
        self.output
            .short(&packet, true, Effect::Key(keysym, pressed));
        self.flush_pending()
    }

    /// Accepts an absolute pointer event for the geometry published with its frame.
    ///
    /// # Errors
    /// Refuses a viewer without control, stale geometry, invalid coordinates or a failed stream.
    /// While a resize refresh is in flight, returns would-block without queuing input.
    pub fn pointer(
        &mut self,
        geometry_revision: u64,
        x: u16,
        y: u16,
        buttons: u8,
    ) -> io::Result<()> {
        require(self.access.control)?;
        if self.picture == PictureStage::Resizing {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if geometry_revision != self.frame.geometry_revision() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RFB pointer uses an old framebuffer geometry",
            ));
        }
        if x >= self.frame.size.0 || y >= self.frame.size.1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RFB pointer is outside the framebuffer",
            ));
        }
        let packet = pointer_packet(x, y, buttons);
        self.reserve_viewer(packet.len())?;
        self.output
            .short(&packet, true, Effect::Pointer(x, y, buttons));
        self.flush_pending()
    }

    /// Checks clipboard rights and sends legacy Latin-1 text.
    ///
    /// # Errors
    /// Refuses a viewer without clipboard rights, oversized text, unrepresentable
    /// characters or a failed connection.
    pub fn send_clipboard(&mut self, text: &str) -> io::Result<()> {
        require(self.access.clipboard_to_target)?;
        if text.len() > 2 * MAX_TEXT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RFB clipboard text is too long",
            ));
        }
        let mut packet = vec![6, 0, 0, 0, 0, 0, 0, 0];
        for character in text.chars() {
            let byte = u8::try_from(character).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "RFB clipboard requires Latin-1 text",
                )
            })?;
            packet.push(byte);
        }
        let length = packet.len() - 8;
        if length > MAX_TEXT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RFB clipboard text is too long",
            ));
        }
        let length = u32::try_from(length).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "RFB clipboard text is too long",
            )
        })?;
        packet[4..8].copy_from_slice(&length.to_be_bytes());
        self.reserve_viewer(packet.len())?;
        self.output.clipboard(packet);
        self.flush_pending()
    }

    /// Checks that the connection still has a known message boundary.
    fn check_live(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "RFB stream needs a new connection",
            ));
        }
        Ok(())
    }

    /// Whether to wait for socket writability as well as readability.
    #[must_use]
    pub fn has_pending_output(&self) -> bool {
        !self.output.is_empty() && !self.failed
    }

    /// Drains queued bytes without holding up receive or input on a slow peer.
    ///
    /// # Errors
    /// A would-block result leaves the unsent tail queued. Other errors retire
    /// the connection.
    pub fn flush_output(&mut self) -> io::Result<()> {
        self.check_live()?;
        self.check_release_deadline(Instant::now())?;
        let result = self.output.flush(&mut self.io, &mut self.requested);
        if self.release_deadline.is_some() && !self.output.has_releases() {
            self.release_deadline = None;
        }
        if result
            .as_ref()
            .is_err_and(|error| error.kind() != io::ErrorKind::WouldBlock)
        {
            self.retire();
        }
        result
    }

    /// Starts one release budget. Later revocation or resize never extends it.
    fn arm_release_deadline(&mut self, now: Instant) {
        if self.output.has_releases() {
            self.release_deadline
                .get_or_insert(now + packet::MESSAGE_TIMEOUT);
        }
    }

    /// Retires a connection that could not deliver its holder-generated release.
    fn check_release_deadline(&mut self, now: Instant) -> io::Result<()> {
        if self
            .release_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            self.retire();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "RFB input release expired",
            ));
        }
        Ok(())
    }

    /// Drops pending data and closes the transport before any further writes.
    fn retire(&mut self) {
        self.failed = true;
        self.access = Access::default();
        self.output = Output::default();
        self.pending.reset();
        self.full_deadline = None;
        self.release_deadline = None;
        (self.close_transport)(&self.io);
    }

    /// Makes room for a whole viewer action or leaves it with the caller to retry.
    fn reserve_viewer(&mut self, size: usize) -> io::Result<()> {
        self.check_live()?;
        if !self.output.fits_viewer(size) {
            self.flush_output()?;
            if !self.output.fits_viewer(size) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        Ok(())
    }

    /// Tries queued writes without rejecting a packet already accepted for output.
    fn flush_pending(&mut self) -> io::Result<()> {
        match self.flush_output() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            result => result,
        }
    }

    /// Requests the whole current area. The flag selects a full or incremental reply.
    fn request(&mut self, incremental: bool) -> io::Result<()> {
        let [wh, wl] = self.frame.size.0.to_be_bytes();
        let [hh, hl] = self.frame.size.1.to_be_bytes();
        self.output.short(
            &[3, u8::from(incremental), 0, 0, 0, 0, wh, wl, hh, hl],
            false,
            Effect::Request,
        );
        self.flush_pending()
    }

    /// Routes bounded messages and rejects extensions the client did not advertise.
    fn read_message(&mut self, packet: &[u8], now: Instant) -> io::Result<Event> {
        match packet[0] {
            0 => self.read_update(&mut Cursor::new(&packet[1..]), now),
            2 => Ok(Event::Bell),
            3 if !self.access.clipboard_from_target => Ok(Event::ClipboardIgnored),
            3 => {
                let (_, extended) = payload::clipboard_size(&packet[4..8])?;
                if extended {
                    Ok(payload::extended_text(&packet[8..])?
                        .map_or(Event::ClipboardIgnored, Event::Clipboard))
                } else {
                    Ok(Event::Clipboard(
                        packet[8..].iter().copied().map(char::from).collect(),
                    ))
                }
            }
            _ => Err(invalid("Unexpected RFB server message")),
        }
    }

    /// Reads every rectangle before exposing the changed picture to the holder.
    fn read_update(&mut self, packet: &mut Cursor<&[u8]>, now: Instant) -> io::Result<Event> {
        self.requested = false;
        let header = read::<3>(packet)?;
        let count = word(&header[1..3]);
        if count == 0 && self.picture == PictureStage::Ready {
            return Ok(Event::Unchanged);
        }
        for _ in 0..count {
            let header = RectangleHeader::decode(&read::<12>(packet)?)
                .map_err(|_| invalid("Invalid RFB rectangle header"))?;
            let Rect { width, height, .. } = header.rect;
            match header.encoding {
                Encoding::RAW => {
                    self.read_raw(packet, header.rect)?;
                }
                Encoding::ZLIB => {
                    let size = usize::try_from(u32::from_be_bytes(read::<4>(packet)?))
                        .map_err(|_| invalid("RFB zlib length is out of range"))?;
                    let start = usize::try_from(packet.position())
                        .map_err(|_| invalid("RFB rectangle offset is out of range"))?;
                    let source = *packet.get_ref();
                    let (compressed, rest) = source[start..]
                        .split_at_checked(size)
                        .ok_or_else(|| invalid("Incomplete RFB zlib rectangle"))?;
                    *packet = Cursor::new(rest);
                    self.read_zlib(compressed, header.rect)?;
                }
                DESKTOP_SIZE => {
                    self.frame.resize(width, height)?;
                    self.output.fence_pointer(self.frame.size)?;
                    self.arm_release_deadline(now);
                    self.picture = PictureStage::Resizing;
                    self.full_deadline
                        .get_or_insert(now + packet::MESSAGE_TIMEOUT);
                    self.request(false)?;
                    return Ok(Event::Resize);
                }
                _ => return Err(invalid("Unexpected RFB rectangle encoding")),
            }
        }
        // Alpha starts at zero and is set for each pixel the server supplies.
        // Check coverage only on the first picture and after size changes.
        if self.picture != PictureStage::Ready
            && self
                .frame
                .pixels
                .as_chunks::<4>()
                .0
                .iter()
                .any(|pixel| pixel[3] == 0)
        {
            return Err(invalid("RFB full refresh did not cover the framebuffer"));
        }
        self.picture = PictureStage::Ready;
        self.full_deadline = None;
        Ok(Event::Frame)
    }

    /// Reads raw rows in place after checking both axes, and fills the unused alpha byte.
    fn read_raw(&mut self, packet: &mut impl Read, rect: Rect) -> io::Result<()> {
        let Rect {
            x,
            y,
            width,
            height,
        } = rect;
        let frame_width = self.frame.size.0;
        let stride = usize::from(frame_width) * 4;
        let offset = usize::from(x) * 4;
        let length = usize::from(width) * 4;
        for row in self
            .frame
            .pixels
            .chunks_exact_mut(stride)
            .skip(usize::from(y))
            .take(usize::from(height))
        {
            let pixels = &mut row[offset..offset + length];
            packet.read_exact(pixels)?;
            for pixel in pixels.as_chunks_mut::<4>().0 {
                pixel[3] = 255;
            }
        }
        Ok(())
    }
    /// Expands a zlib rectangle directly into validated framebuffer rows.
    fn read_zlib(&mut self, mut source: &[u8], rect: Rect) -> io::Result<()> {
        let stride = usize::from(self.frame.size.0) * 4;
        let offset = usize::from(rect.x) * 4;
        let len = usize::from(rect.width) * 4;
        let mut status = Status::Ok;
        for row in self
            .frame
            .pixels
            .chunks_exact_mut(stride)
            .skip(usize::from(rect.y))
            .take(usize::from(rect.height))
        {
            let pixels = &mut row[offset..offset + len];
            let mut used = 0;
            while used < pixels.len() {
                if status == Status::StreamEnd {
                    return Err(invalid("RFB zlib rectangle ended early"));
                }
                let available = source.len();
                let (written, next) =
                    inflate_piece(&mut self.inflate, &mut source, &mut pixels[used..])?;
                if written == 0 && source.len() == available && next != Status::StreamEnd {
                    return Err(invalid("RFB zlib rectangle ended early"));
                }
                used += written;
                status = next;
            }
            for pixel in pixels.as_chunks_mut::<4>().0 {
                pixel[3] = 255;
            }
        }
        if status != Status::StreamEnd {
            let (extra, next) = inflate_piece(&mut self.inflate, &mut source, &mut [0])?;
            if extra != 0 {
                return Err(invalid("RFB zlib rectangle expands past its bounds"));
            }
            status = next;
        }
        if !source.is_empty() {
            return Err(invalid("RFB zlib rectangle has trailing bytes"));
        }
        if status == Status::StreamEnd {
            self.inflate.reset(true);
        }
        Ok(())
    }
}

/// Refuses an action outside the verified viewer’s rights.
fn require(allowed: bool) -> io::Result<()> {
    if allowed {
        Ok(())
    } else {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}

/// Negotiates a shared local console across RFB 3.3, 3.7 and 3.8.
#[cfg(any(
    test,
    feature = "test-support",
    target_os = "linux",
    target_os = "macos"
))]
fn negotiate_local(io: &mut (impl Read + Write)) -> io::Result<()> {
    let version = read::<12>(io)?;
    let modern = match &version {
        b"RFB 003.003\n" => false,
        b"RFB 003.007\n" | VERSION_3_8 => true,
        _ => return Err(invalid("Unsupported RFB version")),
    };
    io.write_all(&version)?;
    io.flush()?;
    if modern {
        let count = usize::from(read::<1>(io)?[0]);
        let mut types = [0; 255];
        io.read_exact(&mut types[..count])?;
        if !types[..count].contains(&1) {
            return Err(invalid("Local console does not offer RFB None security"));
        }
        io.write_all(&[1])?;
        io.flush()?;
        if &version == VERSION_3_8 && read::<4>(io)? != [0; 4] {
            return Err(invalid("Local console refused RFB security"));
        }
    } else if read::<4>(io)? != [0, 0, 0, 1] {
        return Err(invalid("Local console requires unsupported RFB security"));
    }
    io.write_all(&[1])?;
    io.flush()
}

/// Reads exactly one fixed-width wire field.
fn read<const N: usize>(io: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    io.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Reads an RFB big-endian 16-bit field from a fixed-width header.
fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

/// Skips a bounded desktop label without buffering or logging it.
#[cfg(any(
    test,
    feature = "test-support",
    target_os = "linux",
    target_os = "macos"
))]
fn discard_name(io: &mut impl Read, bytes: &[u8]) -> io::Result<()> {
    let length = crate::wire::server_name_length(bytes)?;
    if io::copy(&mut io.take(length), &mut io::sink())? != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

/// Advances the compressed stream and reports the exact number of decoded bytes.
fn inflate_piece(
    inflate: &mut Decompress,
    source: &mut &[u8],
    output: &mut [u8],
) -> io::Result<(usize, Status)> {
    let (before_in, before_out) = (inflate.total_in(), inflate.total_out());
    let status = inflate
        .decompress(source, output, FlushDecompress::Sync)
        .map_err(|_| invalid("Invalid RFB zlib rectangle"))?;
    let consumed = usize::try_from(inflate.total_in() - before_in)
        .map_err(|_| invalid("RFB zlib input length is out of range"))?;
    let written = usize::try_from(inflate.total_out() - before_out)
        .map_err(|_| invalid("RFB zlib output length is out of range"))?;
    *source = &source[consumed..];
    Ok((written, status))
}

/// Describes a protocol violation without including server-provided strings.
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
