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

use crate::checks::Note;
use crate::messages::take_len;
use crate::peer::Peer;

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

// ---------------------------------------------------------------------------------------------
// The two messages this stream opens with. `FileStatus` is not encoded yet.

/// §12.1's `FileRequest`.
///
/// `have`, `relays4` and `relays6` are `Option` because the spec distinguishes **absent**
/// ("unchanged") from **empty** ("none") — on the wire the first is the field missing and the
/// second is the field present with length 0. A `Vec<u8>` would collapse the two, which is what
/// `protoc`'s `1200` vector in the tests exists to catch.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileRequest {
    /// 32 B; required in the first request of a stream, ignored in later ones.
    pub root: Vec<u8>,
    /// This side's piece bitmap; `Some(&[])` is "I hold nothing", `None` is "unchanged".
    pub have: Option<Vec<u8>>,
    /// Max number of sources wanted; 0 = none.
    pub want_sources: u32,
    /// Compact v4 relays; `Some(&[])` is "none", `None` is "unchanged".
    pub relays4: Option<Vec<u8>>,
    /// Compact v6 relays; same rule.
    pub relays6: Option<Vec<u8>>,
    /// Name, ed2k and note already known: leave them out.
    pub brief: bool,
}

impl FileRequest {
    /// Encodes as §12.1's message. Proto3 omits zero scalars, which is why `want_sources: 0` and
    /// `brief: false` write nothing — and why an **empty** `have` still writes its key and a zero
    /// length.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.root.is_empty() {
            put_bytes(1, &self.root, &mut out);
        }
        if let Some(v) = &self.have {
            put_bytes(2, v, &mut out);
        }
        if self.want_sources != 0 {
            put_key(3 << 3, &mut out);
            put_key(u64::from(self.want_sources), &mut out);
        }
        if let Some(v) = &self.relays4 {
            put_bytes(4, v, &mut out);
        }
        if let Some(v) = &self.relays6 {
            put_bytes(5, v, &mut out);
        }
        if self.brief {
            put_key(6 << 3, &mut out);
            put_key(1, &mut out);
        }
        out
    }

    /// Decodes §12.1's message, keeping absent-vs-empty apart and skipping unknown fields.
    pub fn decode(buf: &[u8]) -> Result<FileRequest, StreamError> {
        let mut m = FileRequest::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) =
                crate::frame::read_varint(&buf[at..]).map_err(|_| StreamError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 2) | (2, 2) | (4, 2) | (5, 2) => {
                    let (b, n) = take_len(buf, at).map_err(|_| StreamError::Malformed)?;
                    at += n;
                    match field {
                        1 => m.root = b.to_vec(),
                        2 => m.have = Some(b.to_vec()),
                        4 => m.relays4 = Some(b.to_vec()),
                        _ => m.relays6 = Some(b.to_vec()),
                    }
                }
                (3, 0) => {
                    let (v, n) = crate::frame::read_varint(&buf[at..])
                        .map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.want_sources = u32::try_from(v).unwrap_or(u32::MAX);
                }
                (6, 0) => {
                    let (v, n) = crate::frame::read_varint(&buf[at..])
                        .map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.brief = v != 0;
                }
                _ => {
                    at +=
                        crate::messages::skip(buf, at, wire).map_err(|_| StreamError::Malformed)?
                }
            }
        }
        Ok(m)
    }
}

/// §12.1's `FileStatus`.
///
/// Three fields carry presence and they do it for **different reasons**, which is why all three
/// are `Option`:
///
/// * `have` and `recheck` are `optional`, so absent means "unchanged" — but `recheck = 0` is a
///   real instruction ("stay connected"), so a present zero must be written as `40 00` and not
///   omitted like a plain proto3 scalar.
/// * `rank = 0` is the strongest of these: it means "upload slot granted". A `uint32` that dropped
///   the zero would silently report nothing at all, so the encoder writes `28 00` and the protoc
///   vector pins it.
/// * `note` is a message field: absent is no note, and a **present empty** message (`3a 00`) is a
///   note with no rating, text or nick. Both are `Option<Note>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileStatus {
    /// 1: file size; a claim until a block verifies under it (§12.3).
    pub size: u64,
    /// 2: sent once, at most 255 bytes of UTF-8 (§10.7).
    pub name: String,
    /// 3: the eD2K part hash (§7.4), 16 bytes; sent once.
    pub ed2k: Vec<u8>,
    /// 4: the uploader's piece bitmap — missing bits are 1, so `Some(&[])` is the complete file.
    pub have: Option<Vec<u8>>,
    /// 5: queue position; 0 = slot granted. Present 0 must be written.
    pub rank: Option<u32>,
    /// 6: source exchange, at most `want_sources` of the request and at most 50.
    pub sources: Vec<Peer>,
    /// 7: the uploader's rating of the file.
    pub note: Option<Note>,
    /// 8: queued; 0 = stay connected, else ask again after this many seconds (§12.5).
    pub recheck: Option<u32>,
    /// 13: answer with a `FileRequest` within 30 s (§12.5).
    pub ping: bool,
}

impl FileStatus {
    /// Encodes as §12.1's message.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.size != 0 {
            put_key(1 << 3, &mut out);
            put_key(self.size, &mut out);
        }
        if !self.name.is_empty() {
            put_bytes(2, self.name.as_bytes(), &mut out);
        }
        if !self.ed2k.is_empty() {
            put_bytes(3, &self.ed2k, &mut out);
        }
        if let Some(v) = &self.have {
            put_bytes(4, v, &mut out);
        }
        if let Some(rank) = self.rank {
            put_key(5 << 3, &mut out);
            put_key(u64::from(rank), &mut out);
        }
        for p in &self.sources {
            put_bytes(6, &p.encode(), &mut out);
        }
        if let Some(n) = &self.note {
            put_bytes(7, &n.encode(), &mut out);
        }
        if let Some(r) = self.recheck {
            put_key(8 << 3, &mut out);
            put_key(u64::from(r), &mut out);
        }
        if self.ping {
            put_key(13 << 3, &mut out);
            put_key(1, &mut out);
        }
        out
    }

    /// Decodes §12.1's message. Extension fields (9–12, 14) are skipped as unknown fields.
    pub fn decode(buf: &[u8]) -> Result<FileStatus, StreamError> {
        let mut m = FileStatus::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) =
                crate::frame::read_varint(&buf[at..]).map_err(|_| StreamError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 0) => {
                    let (v, n) = crate::frame::read_varint(&buf[at..])
                        .map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.size = v;
                }
                (2, 2) => {
                    let (b, n) = take_len(buf, at).map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.name = core::str::from_utf8(b)
                        .map_err(|_| StreamError::Malformed)?
                        .to_string();
                }
                (3, 2) => {
                    let (b, n) = take_len(buf, at).map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.ed2k = b.to_vec();
                }
                (4, 2) => {
                    let (b, n) = take_len(buf, at).map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.have = Some(b.to_vec());
                }
                (5, 0) => {
                    let (v, n) = crate::frame::read_varint(&buf[at..])
                        .map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.rank = Some(u32::try_from(v).unwrap_or(u32::MAX));
                }
                (6, 2) => {
                    let (b, n) = take_len(buf, at).map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.sources
                        .push(Peer::decode(b).map_err(|_| StreamError::Malformed)?);
                }
                (7, 2) => {
                    let (b, n) = take_len(buf, at).map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.note = Some(Note::decode(b).map_err(|_| StreamError::Malformed)?);
                }
                (8, 0) => {
                    let (v, n) = crate::frame::read_varint(&buf[at..])
                        .map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.recheck = Some(u32::try_from(v).unwrap_or(u32::MAX));
                }
                (13, 0) => {
                    let (v, n) = crate::frame::read_varint(&buf[at..])
                        .map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.ping = v != 0;
                }
                _ => {
                    at +=
                        crate::messages::skip(buf, at, wire).map_err(|_| StreamError::Malformed)?
                }
            }
        }
        Ok(m)
    }
}

/// §12.1's `SlotOffer`: the file the downloader is queued for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlotOffer {
    /// 32 B.
    pub root: Vec<u8>,
}

impl SlotOffer {
    /// Encodes as §12.1's message.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.root.is_empty() {
            put_bytes(1, &self.root, &mut out);
        }
        out
    }

    /// Decodes §12.1's message.
    pub fn decode(buf: &[u8]) -> Result<SlotOffer, StreamError> {
        let mut m = SlotOffer::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) =
                crate::frame::read_varint(&buf[at..]).map_err(|_| StreamError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 2) => {
                    let (b, n) = take_len(buf, at).map_err(|_| StreamError::Malformed)?;
                    at += n;
                    m.root = b.to_vec();
                }
                _ => {
                    at +=
                        crate::messages::skip(buf, at, wire).map_err(|_| StreamError::Malformed)?
                }
            }
        }
        Ok(m)
    }
}

fn put_key(v: u64, out: &mut Vec<u8>) {
    let mut v = v;
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_bytes(field: u64, value: &[u8], out: &mut Vec<u8>) {
    put_key((field << 3) | 2, out);
    put_key(value.len() as u64, out);
    out.extend_from_slice(value);
}
