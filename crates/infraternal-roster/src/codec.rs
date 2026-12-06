//! The one canonical byte form of every roster object.
//!
//! Every signed roster object has exactly one valid encoding, so two honest
//! encoders always produce the same bytes and the same digest. The rules:
//!
//! - integers are unsigned and big endian, with a fixed width per field;
//! - variable arrays carry a fixed-width count before their items;
//! - optional fields carry one presence byte, `0` or `1`, and nothing else;
//! - keyed arrays are strictly ascending (sorted and unique);
//! - a decoder refuses trailing bytes, unknown type bytes and over-limit
//!   counts before it allocates anything for them.
//!
//! [`Writer`] appends to a `Vec<u8>`. [`Reader`] reads from a borrowed slice
//! and never panics on hostile input: every read is bounds checked and
//! returns [`DecodeError`] instead.

use crate::error::DecodeError;

/// Appends canonical fields to an owned buffer.
///
/// Writers never fail: callers validate limits before they encode, and the
/// decoder enforces the same limits on the way back in.
#[derive(Debug, Default)]
pub struct Writer {
    /// The bytes written so far.
    bytes: Vec<u8>,
}

impl Writer {
    /// Start an empty writer with room for `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
        }
    }

    /// Append one byte.
    pub fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    /// Append a 16-bit big-endian integer.
    pub fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Append a 32-bit big-endian integer.
    pub fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Append a 64-bit big-endian integer.
    pub fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Append raw bytes of a fixed, known width.
    pub fn raw(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    /// Append a presence byte and, when present, the value written by `write`.
    pub fn option<T>(&mut self, value: Option<&T>, write: impl FnOnce(&mut Self, &T)) {
        match value {
            None => self.u8(0),
            Some(inner) => {
                self.u8(1);
                write(self, inner);
            }
        }
    }

    /// Bytes written so far, for digests computed over a prefix.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Finish and take the buffer.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Reads canonical fields from a borrowed slice.
///
/// Call [`Reader::finish`] at the end: it refuses trailing bytes, which keeps
/// the encoding unique.
#[derive(Debug)]
pub struct Reader<'a> {
    /// Bytes not read yet.
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Start reading `bytes` from the beginning.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// Number of bytes still unread, used to check counts before allocating.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Take the next `len` bytes.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] when fewer bytes remain.
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        if self.rest.len() < len {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.rest.split_at(len);
        self.rest = tail;
        Ok(head)
    }

    /// Take a fixed-width array.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] when fewer than `N` bytes remain.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let head = self.take(N)?;
        let mut out = [0; N];
        out.copy_from_slice(head);
        Ok(out)
    }

    /// Read one byte.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] at the end of input.
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }

    /// Read a 16-bit big-endian integer.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] at the end of input.
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Read a 32-bit big-endian integer.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] at the end of input.
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Read a 64-bit big-endian integer.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] at the end of input.
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Read a presence byte and, when it is `1`, the value read by `read`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::InvalidValue`] for a presence byte other than 0 or 1,
    /// or whatever `read` returns.
    pub fn option<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Option<T>, DecodeError> {
        match self.u8()? {
            0 => Ok(None),
            1 => read(self).map(Some),
            _ => Err(DecodeError::InvalidValue("presence byte")),
        }
    }

    /// Check a count against its limit and against the bytes left, so a
    /// hostile count cannot make the decoder allocate before it fails.
    ///
    /// # Errors
    ///
    /// [`DecodeError::OverLimit`] above `max`, [`DecodeError::Truncated`]
    /// when `count * min_item_bytes` exceeds the remaining input.
    pub fn check_count(
        &self,
        count: usize,
        max: usize,
        min_item_bytes: usize,
        what: &'static str,
    ) -> Result<(), DecodeError> {
        if count > max {
            return Err(DecodeError::OverLimit(what));
        }
        if count.saturating_mul(min_item_bytes) > self.rest.len() {
            return Err(DecodeError::Truncated);
        }
        Ok(())
    }

    /// Refuse trailing bytes.
    ///
    /// # Errors
    ///
    /// [`DecodeError::TrailingBytes`] when input remains.
    pub fn finish(self) -> Result<(), DecodeError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}

/// Check that keys are strictly ascending, which makes a keyed array both
/// sorted and free of duplicates.
///
/// # Errors
///
/// [`DecodeError::Unsorted`] naming `what` when any key is not greater than
/// the one before it.
pub fn check_ascending<K: Ord>(
    keys: impl IntoIterator<Item = K>,
    what: &'static str,
) -> Result<(), DecodeError> {
    let mut previous: Option<K> = None;
    for key in keys {
        if previous.as_ref().is_some_and(|p| *p >= key) {
            return Err(DecodeError::Unsorted(what));
        }
        previous = Some(key);
    }
    Ok(())
}
