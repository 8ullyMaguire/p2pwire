//! §12.1's rules for the file stream: the root, the bitmaps, the relay lists, the source answer.
//!
//! The three messages themselves (`FileRequest`, `FileStatus`, `SlotOffer`) are not encoded here —
//! `transfer.rs` owns §12.2's blocks and the codec is unwritten. What this module fixes is the
//! part with a wrong answer in it, and one of those answers is famous in eD2K: **the two `have`
//! bitmaps default in opposite directions.**
//!
//! > `have` *(FileRequest)*: my piece bitmap, LSB first; missing bits are 0, so an empty bitmap
//! > holds no piece (**the opposite of `FileStatus.have`**); absent = unchanged
//!
//! > `have` *(FileStatus)*: uploader's piece bitmap, LSB first; missing bits are 1, so an empty
//! > bitmap is the complete file; absent = unchanged
//!
//! So a client that shares one bitmap reader between the two messages reports a downloader as
//! holding everything, or a complete file as held by nobody. [`piece_bit`] takes the default as an
//! argument rather than guessing, and the two callers in this module pass opposite ones.
//!
//! Two more that read as details and are not:
//!
//! * `root` is **32 bytes and only in the first** `FileRequest`; a first one without it is
//!   `MALFORMED`, and in a later one it is *ignored*, not refused.
//! * `want_sources` = 0 means "none" — and a later `FileRequest` is answered **only** when it is
//!   above 0, so a `have`-only update gets no reply at all.

/// `root`'s length: "32 bytes (§0)".
pub const ROOT_LEN: usize = 32;
/// "uploader uses the first 2 *(initial)* compact nodes of each" relay list.
pub const RELAYS_USED: usize = 2;
/// "at most `want_sources` of the request, and at most 50".
pub const SOURCES_MAX: usize = 50;
/// A sources-only `FileStatus` goes "at most once per 10 min *(initial)*".
pub const SOURCES_REPEAT_MS: u64 = 10 * 60 * 1000;
/// "peers uploader itself had a verified connection with for this file in the last hour
/// *(initial)*".
pub const SOURCE_VERIFIED_MS: u64 = 60 * 60 * 1000;

/// Why a stream's first message is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// No `root`, or not 32 bytes, in a stream's first `FileRequest`.
    Malformed,
}

/// Whether this `FileRequest` may open a stream.
///
/// The root is required and 32 bytes long in the **first** message; in a later one the spec says
/// it is "ignored", so a wrong length there is not an error and [`StreamError`] is `None`.
pub fn check_root(is_first: bool, root: Option<&[u8]>) -> Result<(), StreamError> {
    if !is_first {
        return Ok(());
    }
    match root {
        Some(r) if r.len() == ROOT_LEN => Ok(()),
        _ => Err(StreamError::Malformed),
    }
}

/// Bit `piece` of a `have` bitmap, LSB first, with `missing` as the value of a bit past the end.
///
/// `missing = false` is `FileRequest.have` (an empty bitmap holds no piece); `missing = true` is
/// `FileStatus.have` (an empty bitmap is the complete file). [`request_has`] and
/// [`status_has`] are the two named callers, so no call site has to remember which is which.
pub fn piece_bit(bitmap: &[u8], piece: u64, missing: bool) -> bool {
    let index = (piece / 8) as usize;
    match bitmap.get(index) {
        Some(byte) => byte & (1 << (piece % 8)) != 0,
        None => missing,
    }
}

/// `FileRequest.have`: missing bits are 0.
pub fn request_has(bitmap: &[u8], piece: u64) -> bool {
    piece_bit(bitmap, piece, false)
}

/// `FileStatus.have`: missing bits are 1 — **the opposite of [`request_has`]**.
pub fn status_has(bitmap: &[u8], piece: u64) -> bool {
    piece_bit(bitmap, piece, true)
}

/// Whether a piece past the file's last one is ignored: "`have` bits beyond the file's last piece
/// ignored, in both messages".
pub fn bit_in_file(piece: u64, file_pieces: u64) -> bool {
    piece < file_pieces
}

/// The compact nodes an uploader takes from one relay list: the first [`RELAYS_USED`], and never
/// more than the list holds.
pub fn relays_used(compact_len: usize, per_node: usize) -> usize {
    if per_node == 0 {
        return 0;
    }
    RELAYS_USED.min(compact_len / per_node)
}

/// How many sources a `FileStatus` may carry: at most the request's `want_sources`, at most
/// [`SOURCES_MAX`], and at most what the uploader actually has.
pub fn sources_to_send(want_sources: u32, available: usize) -> usize {
    (want_sources as usize).min(SOURCES_MAX).min(available)
}

/// Whether a later `FileRequest` is answered at all: only when it asks for sources, or for a set's
/// member bitmap (the extension, not modelled here).
pub fn answers_later_request(want_sources: u32) -> bool {
    want_sources > 0
}

/// Whether another sources-only `FileStatus` is due.
pub fn may_repeat_sources(last_sent_ms: Option<u64>, now_ms: u64) -> bool {
    match last_sent_ms {
        None => true,
        Some(last) => now_ms.saturating_sub(last) >= SOURCES_REPEAT_MS,
    }
}

/// Whether a peer may be named as a source: a verified connection **for this file** in the last
/// hour.
pub fn source_counts(verified_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(verified_ms) <= SOURCE_VERIFIED_MS
}
