//! Validates the true-colour pixel formats used by RFB initialisation and negotiation.

use super::DecodeError;

/// Validated RFB pixel format. The padding bytes are cleared in the canonical wire form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PixelFormat([u8; 16]);

impl PixelFormat {
    /// Little-endian XRGB8888, with bytes in blue, green, red, padding order.
    pub const XRGB8888_LE: Self = Self([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);

    /// Reads a true-colour format with disjoint channels that fit in the pixel.
    ///
    /// # Errors
    ///
    /// Returns `DecodeError::PixelFormat` for indexed colour, unsupported pixel
    /// widths, overlapping channels or an inconsistent colour depth.
    pub fn from_wire(mut bytes: [u8; 16]) -> Result<Self, DecodeError> {
        let [
            bits,
            depth,
            endian,
            true_colour,
            rh,
            rl,
            gh,
            gl,
            bh,
            bl,
            rs,
            gs,
            bs,
            ..,
        ] = bytes;
        if !matches!(bits, 8 | 16 | 32) || !(1..=bits).contains(&depth) || true_colour == 0 {
            return Err(DecodeError::PixelFormat);
        }

        let mut mask = 0;
        for (max, shift) in [([rh, rl], rs), ([gh, gl], gs), ([bh, bl], bs)] {
            let max = u32::from(u16::from_be_bytes(max));
            if max == 0
                || !(max + 1).is_power_of_two()
                || max.ilog2() + u32::from(shift) >= u32::from(bits)
            {
                return Err(DecodeError::PixelFormat);
            }
            let channel = max << shift;
            if mask & channel != 0 {
                return Err(DecodeError::PixelFormat);
            }
            mask |= channel;
        }
        if mask.count_ones() > u32::from(depth) {
            return Err(DecodeError::PixelFormat);
        }
        bytes[2] = u8::from(endian != 0);
        bytes[3] = 1;
        bytes[13..].fill(0);
        Ok(Self(bytes))
    }

    /// Returns the number of bytes in one pixel.
    #[must_use]
    pub fn bytes_per_pixel(self) -> usize {
        usize::from(self.0[0] / 8)
    }

    /// Returns the canonical wire value for a `SetPixelFormat` or `ServerInit` message.
    #[must_use]
    pub fn to_wire(self) -> [u8; 16] {
        self.0
    }
}
