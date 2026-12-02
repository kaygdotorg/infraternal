//! Bounds compressed rectangles and clipboard text before decoding peer bytes.

use super::{MAX_TEXT_BYTES, invalid};
use flate2::read::ZlibDecoder;
use std::io::{self, Read};

/// Extra wire space allowed for zlib framing and incompressible bytes.
pub(super) const ZLIB_OVERHEAD: usize = 64 * 1024;
/// Bound expanded clipboard text separately from its wire body.
const MAX_EXPANDED_CLIPBOARD: usize = 1 << 20;
/// A text-only extended clipboard Provide message.
const PROVIDE_TEXT: u32 = (1 << 28) | 1;

/// Reads the signed clipboard size and rejects an impossible body on the header alone.
pub(super) fn clipboard_size(bytes: &[u8]) -> io::Result<(usize, bool)> {
    let length = i32::from_be_bytes(
        bytes
            .try_into()
            .map_err(|_| invalid("Invalid RFB clipboard header"))?,
    );
    let size =
        usize::try_from(length.unsigned_abs()).map_err(|_| invalid("RFB clipboard is too long"))?;
    if size > MAX_TEXT_BYTES || (length < 0 && size < 4) {
        return Err(invalid("RFB clipboard length is out of range"));
    }
    Ok((size, length < 0))
}

/// Expands permitted UTF-8 text with independent length and expansion bounds.
pub(super) fn extended_text(body: &[u8]) -> io::Result<Option<String>> {
    let flags = u32::from_be_bytes(
        body.get(..4)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| invalid("Missing RFB clipboard flags"))?,
    );
    if flags != PROVIDE_TEXT {
        return Ok(None);
    }

    // One size word followed by text and its wire terminator.
    let limit = (MAX_EXPANDED_CLIPBOARD + 4) as u64;
    let mut decoder = ZlibDecoder::new(&body[4..]).take(limit + 1);
    let mut expanded = Vec::new();
    decoder.read_to_end(&mut expanded)?;
    if expanded.len() > MAX_EXPANDED_CLIPBOARD + 4 {
        return Err(invalid("Expanded RFB clipboard is too long"));
    }
    let size = expanded
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(|| invalid("Missing expanded RFB clipboard length"))?;
    let bytes = &expanded[4..];
    if usize::try_from(size).ok() != Some(bytes.len()) {
        return Err(invalid("Invalid expanded RFB clipboard length"));
    }
    let text = std::str::from_utf8(bytes.strip_suffix(&[0]).unwrap_or(bytes))
        .map_err(|_| invalid("RFB clipboard text is not UTF-8"))?;
    Ok(Some(text.to_owned()))
}
