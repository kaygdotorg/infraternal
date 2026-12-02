//! Collects a complete server message without blocking the holder or exposing partial pixels.

use super::{DESKTOP_SIZE, Encoding, Framebuffer, MAX_PIXELS, MAX_RECTANGLES, RectangleHeader};
use super::{invalid, payload, word};
use std::io::{self, Read};
use std::time::{Duration, Instant};

/// Bound the time spent assembling one started message. An idle peer owes no update.
pub(super) const MESSAGE_TIMEOUT: Duration = Duration::from_secs(5);
/// Yield to the holder between large reads even while the socket stays readable.
const POLL_BYTES: usize = 256 * 1024;
/// Raw payload and the maximum framing overhead of one framebuffer update.
pub(super) const MAX_PACKET_BYTES: usize =
    MAX_PIXELS * 4 + MAX_RECTANGLES as usize * 16 + 4 + payload::ZLIB_OVERHEAD;

/// The field whose boundary the reader will reach next.
enum Phase {
    /// Server message type.
    Kind,
    /// Count and padding of a framebuffer update.
    Update,
    /// Geometry and encoding of an update rectangle.
    Rectangle,
    /// Pixel data of a raw rectangle.
    Pixels,
    /// Compressed length before a zlib rectangle.
    ZlibLength,
    /// Payload of a full-size first rectangle, placed directly in the hidden picture.
    FirstFrame,
    /// Length and padding of a clipboard message.
    Clipboard,
    /// The final payload, which can be empty.
    End,
}

/// Reusable wire storage. Only bytes below `filled` belong to the current message.
pub(super) struct Pending {
    /// Storage retained between messages to avoid allocating once per frame.
    bytes: Vec<u8>,
    /// Number of bytes already received for this message.
    filled: usize,
    /// Offset immediately after the next field.
    end: usize,
    /// How to interpret the field once it arrives.
    phase: Phase,
    /// Remaining rectangles, including any raw rectangle being read.
    rectangles: u16,
    /// Bounds the sum of raw rectangle payloads, including overlaps.
    pixels_left: usize,
    /// Decoded bytes in the zlib rectangle being framed.
    zlib_decoded: usize,
    /// Compressed overhead left for this update.
    zlib_overhead: usize,
    /// Bytes read directly into an unpublished full picture.
    direct_bytes: usize,
    /// Arrival of the first byte, independent of when the update was requested.
    started: Option<Instant>,
}

impl Default for Pending {
    /// Start at the next server message type without allocating a frame buffer.
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            filled: 0,
            end: 1,
            phase: Phase::Kind,
            rectangles: 0,
            pixels_left: MAX_PIXELS,
            zlib_decoded: 0,
            zlib_overhead: payload::ZLIB_OVERHEAD,
            direct_bytes: 0,
            started: None,
        }
    }
}

impl Pending {
    /// The complete message, available only after `poll` returns success.
    pub(super) fn message(&self) -> &[u8] {
        &self.bytes[..self.filled]
    }

    /// Reuse the wire buffer for the next message. Clipboard text need not remain in scratch.
    pub(super) fn reset(&mut self) {
        if self.message().first() == Some(&3) {
            self.bytes[..self.filled].fill(0);
        }
        self.filled = 0;
        self.end = 1;
        self.phase = Phase::Kind;
        self.rectangles = 0;
        self.pixels_left = MAX_PIXELS;
        self.zlib_decoded = 0;
        self.zlib_overhead = payload::ZLIB_OVERHEAD;
        self.direct_bytes = 0;
        self.started = None;
    }

    /// Whether a complete full frame is already in the unpublished picture.
    pub(super) fn direct_frame(&self) -> bool {
        matches!(self.phase, Phase::FirstFrame)
    }

    /// Bytes reserved for staged wire data, as observed by the memory fixture.
    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// An idle incremental request has no deadline until its first byte.
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.started.map(|start| start + MESSAGE_TIMEOUT)
    }

    /// Read up to one whole message. A would-block result keeps the accumulated bytes.
    pub(super) fn poll(
        &mut self,
        read: &mut impl Read,
        framebuffer: &mut Framebuffer,
        requested: bool,
        full_deadline: Option<Instant>,
        now: impl Fn() -> Instant,
    ) -> io::Result<()> {
        let mut budget = POLL_BYTES;
        loop {
            let instant = now();
            if full_deadline.is_some_and(|deadline| instant >= deadline)
                || self.deadline().is_some_and(|deadline| instant >= deadline)
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "RFB message did not finish",
                ));
            }
            if matches!(self.phase, Phase::FirstFrame) {
                let len = framebuffer.pixels.len();
                if self.direct_bytes == len {
                    return Ok(());
                }
                if budget == 0 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                let end = len.min(self.direct_bytes + budget);
                let count = read_piece(read, &mut framebuffer.pixels[self.direct_bytes..end])?;
                let first_pixel = self.direct_bytes / 4 * 4;
                self.direct_bytes += count;
                let last_pixel = self.direct_bytes / 4 * 4;
                for pixel in framebuffer.pixels[first_pixel..last_pixel]
                    .as_chunks_mut::<4>()
                    .0
                {
                    pixel[3] = 255;
                }
                budget -= count;
                continue;
            }
            if self.filled == self.end {
                if matches!(self.phase, Phase::End) {
                    return Ok(());
                }
                self.advance(framebuffer, requested, full_deadline.is_some())?;
                continue;
            }
            if budget == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let end = self.end.min(self.filled + budget);
            if self.bytes.capacity() < end {
                let capacity = (self.bytes.capacity() * 2).clamp(end, MAX_PACKET_BYTES);
                self.bytes.reserve_exact(capacity - self.bytes.len());
            }
            if self.bytes.len() < end {
                self.bytes.resize(end, 0);
            }
            let count = read_piece(read, &mut self.bytes[self.filled..end])?;
            if count == 0 {
                continue;
            }
            self.started.get_or_insert(instant);
            self.filled += count;
            budget -= count;
        }
    }

    /// Validate a header before reserving its payload and select the next boundary.
    fn advance(
        &mut self,
        framebuffer: &Framebuffer,
        requested: bool,
        unpublished: bool,
    ) -> io::Result<()> {
        let (phase, extra) = match self.phase {
            Phase::Kind => match self.bytes[0] {
                0 if requested => (Phase::Update, 3),
                2 => (Phase::End, 0),
                3 => (Phase::Clipboard, 7),
                _ => return Err(invalid("Unexpected RFB server message")),
            },
            Phase::Update => {
                self.rectangles = word(&self.bytes[2..4]);
                if self.rectangles > MAX_RECTANGLES {
                    return Err(invalid("RFB update rectangle count is out of range"));
                }
                if self.rectangles == 0 {
                    (Phase::End, 0)
                } else {
                    (Phase::Rectangle, 12)
                }
            }
            Phase::Rectangle => {
                let header = RectangleHeader::decode(&self.bytes[self.filled - 12..self.filled])
                    .map_err(|_| invalid("Invalid RFB rectangle header"))?;
                match header.encoding {
                    Encoding::RAW | Encoding::ZLIB => {
                        let pixels = framebuffer.check_rectangle(header.rect)?;
                        self.pixels_left = self
                            .pixels_left
                            .checked_sub(pixels)
                            .ok_or_else(|| invalid("RFB update exceeds the pixel budget"))?;
                        if header.encoding == Encoding::ZLIB {
                            self.zlib_decoded = pixels * 4;
                            self.phase = Phase::ZlibLength;
                            self.end += 4;
                            return Ok(());
                        }
                        let whole = header.rect.x == 0
                            && header.rect.y == 0
                            && (header.rect.width, header.rect.height) == framebuffer.size;
                        if unpublished && self.filled == 16 && self.rectangles == 1 && whole {
                            (Phase::FirstFrame, 0)
                        } else {
                            (Phase::Pixels, pixels * 4)
                        }
                    }
                    DESKTOP_SIZE if self.rectangles == 1 => (Phase::End, 0),
                    _ => return Err(invalid("Unexpected RFB rectangle encoding")),
                }
            }
            Phase::ZlibLength => {
                let packed = u32::from_be_bytes(
                    self.bytes[self.filled - 4..self.filled]
                        .try_into()
                        .map_err(|_| invalid("Invalid RFB zlib length"))?,
                );
                let packed =
                    usize::try_from(packed).map_err(|_| invalid("Invalid RFB zlib length"))?;
                if packed == 0 {
                    return Err(invalid("RFB zlib rectangle has an empty body"));
                }
                self.zlib_overhead = self
                    .zlib_overhead
                    .checked_sub(packed.saturating_sub(self.zlib_decoded))
                    .ok_or_else(|| invalid("RFB zlib update exceeds the wire budget"))?;
                (Phase::Pixels, packed)
            }
            Phase::Pixels => {
                self.rectangles -= 1;
                if self.rectangles == 0 {
                    (Phase::End, 0)
                } else {
                    (Phase::Rectangle, 12)
                }
            }
            Phase::Clipboard => (Phase::End, payload::clipboard_size(&self.bytes[4..8])?.0),
            Phase::FirstFrame | Phase::End => return Ok(()),
        };
        self.phase = phase;
        self.end += extra;
        Ok(())
    }
}

/// Reads one nonempty field slice, returning zero only when an interrupted read should retry.
fn read_piece(read: &mut impl Read, bytes: &mut [u8]) -> io::Result<usize> {
    match read.read(bytes) {
        Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
        Ok(count) => Ok(count),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(0),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            Err(io::ErrorKind::WouldBlock.into())
        }
        Err(error) => Err(error),
    }
}
