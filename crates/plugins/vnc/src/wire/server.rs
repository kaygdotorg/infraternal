//! Reads and writes the common RFB headers sent by the framebuffer owner.

use super::{DecodeError, Encoding, PixelFormat, Rect, prefix};

/// Caps the server name before the client needs to buffer it.
const MAX_NAME: u32 = 4096;

/// Checks the fixed name length before the client allocates or discards a label.
#[cfg(any(
    test,
    feature = "test-support",
    target_os = "linux",
    target_os = "macos"
))]
pub(crate) fn server_name_length(input: &[u8]) -> std::io::Result<u64> {
    let bytes = prefix(input, 0).map_err(|_| std::io::ErrorKind::UnexpectedEof)?;
    let length = u32::from_be_bytes(bytes);
    if length > MAX_NAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "RFB desktop label is too long",
        ));
    }
    Ok(u64::from(length))
}

/// The desktop description sent after the viewer's `ClientInit`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServerInit<'a> {
    /// The initial framebuffer width in pixels.
    pub width: u16,
    /// The initial framebuffer height in pixels.
    pub height: u16,
    /// The initial pixel representation, before viewer negotiation.
    pub pixel_format: PixelFormat,
    /// Display label carried as bytes, independent of host string encoding.
    pub name: &'a [u8],
}

impl std::fmt::Debug for ServerInit<'_> {
    /// Describes the remote picture without exposing the peer-provided label.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServerInit")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("pixel_format", &self.pixel_format)
            .field("name_length", &self.name.len())
            .finish()
    }
}

impl<'a> ServerInit<'a> {
    /// Reads one `ServerInit` and returns the number of bytes used.
    ///
    /// # Errors
    ///
    /// Returns `Incomplete` for a partial frame, `PixelFormat` for an
    /// unsupported format, or `Limit` if the name is too long.
    pub fn decode(input: &'a [u8]) -> Result<(Self, usize), DecodeError> {
        let name_len = u32::from_be_bytes(prefix(input, 20)?);
        if name_len > MAX_NAME {
            return Err(DecodeError::Limit);
        }
        let end = 24 + name_len as usize;
        Ok((
            Self {
                width: u16::from_be_bytes(prefix(input, 0)?),
                height: u16::from_be_bytes(prefix(input, 2)?),
                pixel_format: PixelFormat::from_wire(prefix(input, 4)?)?,
                name: input.get(24..end).ok_or(DecodeError::Incomplete)?,
            },
            end,
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Appends a `ServerInit` to the outbound handshake.
    ///
    /// # Errors
    ///
    /// Returns `Limit` without appending anything if the name is too long.
    pub fn append(self, output: &mut Vec<u8>) -> Result<(), DecodeError> {
        let len = u32::try_from(self.name.len()).map_err(|_| DecodeError::Limit)?;
        if len > MAX_NAME {
            return Err(DecodeError::Limit);
        }
        output.extend_from_slice(&self.width.to_be_bytes());
        output.extend_from_slice(&self.height.to_be_bytes());
        output.extend_from_slice(&self.pixel_format.to_wire());
        output.extend_from_slice(&len.to_be_bytes());
        output.extend_from_slice(self.name);
        Ok(())
    }
}

/// A rectangle header shared by the framebuffer encoder and decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RectangleHeader {
    /// Where to apply the rectangle, in framebuffer pixels.
    pub rect: Rect,
    /// How the payload is stored. Unknown IDs are left to the decoder.
    pub encoding: Encoding,
}

impl RectangleHeader {
    /// Reads a rectangle header. The encoding's payload starts at byte 12.
    ///
    /// # Errors
    ///
    /// Returns `Incomplete` if fewer than 12 bytes are available.
    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            rect: Rect::from_wire(prefix(input, 0)?),
            encoding: Encoding(i32::from_be_bytes(prefix(input, 8)?)),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Appends a rectangle header to a framebuffer update, whose payload follows.
    pub fn append(self, output: &mut Vec<u8>) {
        for field in [self.rect.x, self.rect.y, self.rect.width, self.rect.height] {
            output.extend_from_slice(&field.to_be_bytes());
        }
        output.extend_from_slice(&self.encoding.0.to_be_bytes());
    }
}
