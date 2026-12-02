//! Exercises the streaming client against an in-memory console with bounded read gaps.

use super::{Access, Client, Event};
use std::io::{self, Cursor, Read, Write};
use std::time::Instant;

/// A verified fixture completes negotiation, then alternates progress and pending reads.
struct Console<'a> {
    /// Known negotiation bytes with a two-by-one framebuffer.
    handshake: Cursor<&'static [u8]>,
    /// Arbitrary server bytes after negotiation.
    updates: &'a [u8],
    /// Number of bytes the fixture can return in one read.
    chunk: usize,
    /// Whether to return pending before making more progress.
    gap: bool,
}

impl Read for Console<'_> {
    /// Yields between chunks so the fuzz path exercises saved parser state.
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let handshake = self.handshake.read(output)?;
        if handshake != 0 {
            return Ok(handshake);
        }
        if std::mem::replace(&mut self.gap, false) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let count = output.len().min(self.updates.len()).min(self.chunk);
        output[..count].copy_from_slice(&self.updates[..count]);
        self.updates = &self.updates[count..];
        self.gap = count != 0;
        Ok(count)
    }
}

impl Write for Console<'_> {
    /// Discards client packets without allocating storage for them.
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        Ok(input.len())
    }

    /// The fixture has no output to drain.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Feeds arbitrary updates to the real holder and returns its complete frame count.
#[doc(hidden)]
#[must_use]
pub fn exercise_client(updates: &[u8], chunk: u8) -> usize {
    /// RFB 3.8 banner, None selection, success, and a two-by-one framebuffer description.
    const HANDSHAKE: &[u8; 42] = b"RFB 003.008\n\x01\x01\x00\x00\x00\x00\x00\x02\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let stream = Console {
        handshake: Cursor::new(HANDSHAKE),
        updates,
        chunk: usize::from(chunk).max(1),
        gap: false,
    };
    let Ok(mut client) = Client::open(stream) else {
        return 0;
    };
    if client
        .set_access(Access {
            clipboard_from_target: chunk & 1 != 0,
            ..Access::default()
        })
        .is_err()
    {
        return 0;
    }
    let now = Instant::now();
    let mut frames = 0;
    loop {
        match client.receive_at(|| now) {
            Ok(Event::Frame) => frames += 1,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
        if client.request_incremental().is_err() {
            break;
        }
    }
    frames
}
