//! Portable RFB 3.8 message framing. The caller owns transport and admission.

/// Checks pixel formats before either endpoint uses them.
mod pixels;
/// Shares headers sent by the framebuffer owner.
mod server;

pub use pixels::PixelFormat;
#[cfg(any(
    test,
    feature = "test-support",
    target_os = "linux",
    target_os = "macos"
))]
pub(crate) use server::server_name_length;
pub use server::{RectangleHeader, ServerInit};

/// The version banner sent by an RFB 3.8 endpoint.
pub const VERSION_3_8: &[u8; 12] = b"RFB 003.008\n";

/// An encoding identifier shared by `SetEncodings` and framebuffer rectangle headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Encoding(pub i32);

impl Encoding {
    /// Raw pixels in the viewer's negotiated pixel format.
    pub const RAW: Self = Self(0);
    /// Zlib-compressed pixels in a persistent server stream.
    pub const ZLIB: Self = Self(6);
    /// Extension negotiation for extended clipboard messages.
    pub const EXTENDED_CLIPBOARD: Self = Self(i32::from_be_bytes([0xc0, 0xa1, 0xe5, 0xce]));
}

/// Framebuffer coordinates in pixels, independent of the host's display scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    /// Left edge.
    pub x: u16,
    /// Top edge.
    pub y: u16,
    /// Horizontal extent.
    pub width: u16,
    /// Vertical extent.
    pub height: u16,
}

impl Rect {
    /// Decodes the eight-byte rectangle prefix used in requests and updates.
    #[must_use]
    pub fn from_wire([xh, xl, yh, yl, wh, wl, hh, hl]: [u8; 8]) -> Self {
        Self {
            x: u16::from_be_bytes([xh, xl]),
            y: u16::from_be_bytes([yh, yl]),
            width: u16::from_be_bytes([wh, wl]),
            height: u16::from_be_bytes([hh, hl]),
        }
    }
}

/// A malformed or incomplete RFB message. Only `Incomplete` permits retry with more input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// More input is needed for a complete frame.
    Incomplete,
    /// The message requests a pixel format this implementation cannot represent.
    PixelFormat,
    /// A declared list or payload exceeds the locally accepted bound.
    Limit,
}

/// Reads a fixed-size prefix at `offset` without advancing the caller's buffer.
fn prefix<const N: usize>(input: &[u8], offset: usize) -> Result<[u8; N], DecodeError> {
    input
        .get(offset..offset + N)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(DecodeError::Incomplete)
}

/// Checks wire framing and limits against complete and partial messages.
#[cfg(test)]
mod tests;
