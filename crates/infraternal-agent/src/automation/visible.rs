//! Turns raw terminal output into the text a person would read (D314 `sessions wait --match`, `watch`).
//!
//! Terminal output mixes printed text with control sequences: colours, cursor moves, titles.
//! A `--match` pattern is written against what a person sees, so `done` must match even when
//! the program printed `ESC[32mdone`. [`Visible`] drops those sequences and keeps printed
//! characters, newlines and tabs. It keeps its parser state between chunks, because a sequence
//! can be split across two reads.
//!
//! It is deliberately not a terminal emulator: cursor moves and screen clears are dropped, not
//! applied, so a full-screen program's text comes out in the order it was written.

/// Where the parser is inside an escape sequence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    /// Plain text.
    #[default]
    Text,
    /// After ESC, before knowing the sequence kind.
    Escape,
    /// Inside `ESC [` … final byte.
    Csi,
    /// Inside a string sequence (`ESC ]`, `ESC P`, `ESC _`, `ESC ^`, `ESC X`), ended by BEL or `ESC \`.
    String,
    /// Saw ESC inside a string sequence; a `\` ends it.
    StringEscape,
    /// After `ESC (`-style charset selection, which takes one more byte.
    Charset,
}

/// Stateful filter from raw terminal bytes to readable text. Feed chunks in order.
#[derive(Debug, Default)]
pub struct Visible {
    state: State,
    /// Bytes of a UTF-8 character split across two chunks (at most three).
    pending: Vec<u8>,
}

impl Visible {
    /// Create a filter positioned in plain text.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Filter one chunk and append its readable text to `out`. Invalid UTF-8 becomes U+FFFD.
    pub fn push(&mut self, bytes: &[u8], out: &mut String) {
        let mut text = Vec::with_capacity(bytes.len());
        for &byte in bytes {
            self.state = match self.state {
                State::Text => match byte {
                    0x1b => State::Escape,
                    b'\n' | b'\t' => {
                        text.push(byte);
                        State::Text
                    }
                    // Carriage returns, bells, backspaces and other controls draw nothing new.
                    0x00..=0x1f | 0x7f => State::Text,
                    _ => {
                        text.push(byte);
                        State::Text
                    }
                },
                State::Escape => match byte {
                    b'[' => State::Csi,
                    b']' | b'P' | b'_' | b'^' | b'X' => State::String,
                    b'(' | b')' | b'*' | b'+' | b'#' | b'%' => State::Charset,
                    _ => State::Text,
                },
                // Parameters and intermediates are 0x20-0x3f; a final byte ends it.
                State::Csi => {
                    if (0x40..=0x7e).contains(&byte) {
                        State::Text
                    } else {
                        State::Csi
                    }
                }
                State::String => match byte {
                    0x07 => State::Text,
                    0x1b => State::StringEscape,
                    _ => State::String,
                },
                State::StringEscape => match byte {
                    b'\\' => State::Text,
                    0x1b => State::StringEscape,
                    _ => State::String,
                },
                State::Charset => State::Text,
            };
        }
        self.decode(&text, out);
    }

    /// Decode printed bytes, carrying an incomplete trailing character to the next chunk.
    fn decode(&mut self, bytes: &[u8], out: &mut String) {
        let mut joined;
        let mut bytes = bytes;
        if !self.pending.is_empty() {
            joined = std::mem::take(&mut self.pending);
            joined.extend_from_slice(bytes);
            bytes = &joined;
        }
        loop {
            match std::str::from_utf8(bytes) {
                Ok(text) => {
                    out.push_str(text);
                    return;
                }
                Err(error) => {
                    let (good, rest) = bytes.split_at(error.valid_up_to());
                    // `valid_up_to` marks a valid prefix, so this cannot fail.
                    out.push_str(std::str::from_utf8(good).unwrap_or_default());
                    if let Some(bad) = error.error_len() {
                        out.push('\u{fffd}');
                        bytes = &rest[bad..];
                    } else {
                        // An incomplete character at the end waits for the next chunk.
                        self.pending = rest.to_vec();
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The filter keeps what a person reads and drops terminal controls, across chunk splits.
    use super::Visible;

    /// Runs the filter over chunks in order and returns what a person would read.
    fn all(chunks: &[&[u8]]) -> String {
        let mut visible = Visible::new();
        let mut out = String::new();
        for chunk in chunks {
            visible.push(chunk, &mut out);
        }
        out
    }

    /// Colour, title and cursor sequences leave only the printed words.
    #[test]
    fn colours_titles_and_carriage_returns_are_dropped() {
        assert_eq!(
            all(&[b"\x1b]0;title\x07\x1b[1;32mdone\x1b[0m\r\nnext\tline\n"]),
            "done\nnext\tline\n"
        );
    }

    /// An escape sequence cut between two reads is still removed whole.
    #[test]
    fn a_sequence_split_between_chunks_is_still_dropped() {
        assert_eq!(all(&[b"a\x1b[3", b"8;5;1mb\x1b]2;x\x1b", b"\\c"]), "abc");
    }

    /// A UTF-8 character cut between two reads comes out once, intact.
    #[test]
    fn a_character_split_between_chunks_is_kept_whole() {
        let snowman = "\u{2603}".as_bytes();
        assert_eq!(all(&[&snowman[..1], &snowman[1..]]), "\u{2603}");
        assert_eq!(all(&[b"\xff!"]), "\u{fffd}!");
    }
}
