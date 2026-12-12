//! Chunk offset arithmetic of the Secrets plugin's chunked transfers (#830).

use super::*;

/// A chunk whose end overflows `usize` is refused, even when the file length
/// sits at the limit. The old code saturated `offset + len` to `usize::MAX`;
/// against a `total_bytes` of `usize::MAX` that passed the bound check and
/// then counted as the last chunk, so only the separate cap on `total_bytes`
/// kept it out.
#[test]
fn a_chunk_whose_end_overflows_is_refused() {
    assert_eq!(
        is_last_chunk(usize::MAX - 1, 4, usize::MAX),
        Err(PluginError::Rejected)
    );
    assert_eq!(
        is_last_chunk(usize::MAX, 1, usize::MAX),
        Err(PluginError::Rejected)
    );
}

/// A chunk inside the file is accepted and says whether it is the last one;
/// a chunk that runs past the file is refused.
#[test]
fn a_chunk_is_bounded_by_the_file_length() {
    assert_eq!(is_last_chunk(0, 10, 20), Ok(false));
    assert_eq!(is_last_chunk(10, 10, 20), Ok(true));
    assert_eq!(is_last_chunk(15, 10, 20), Err(PluginError::Rejected));
    assert_eq!(is_last_chunk(usize::MAX - 4, 4, usize::MAX), Ok(true));
}
