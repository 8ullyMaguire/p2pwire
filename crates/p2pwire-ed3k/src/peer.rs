//! §5.4's compact types: `Peer` and `FileInfo`.
//!
//! Two things here are wire-format rules rather than message rules, and both are load-bearing:
//!
//! - An endpoint is `ip ‖ port(2, big-endian)` — 6 bytes for IPv4, 18 for IPv6 (§5.4).
//! - A **compact node** is `node_id(16) ‖ endpoint`: 22 bytes for IPv4, 34 for IPv6 (§5.4).
//!   `relays4`/`relays6` are byte strings of whole compact nodes, which is what makes a
//!   relay list cheap; a length that is not a whole number of nodes is malformed, as §0
//!   requires for a fixed-layout `bytes` field.
//!
//! Size caps that make a message malformed (§5.4, §10.7): `name` at most 255 bytes of UTF-8,
//! and `artist`/`album`/`title` at most 128 bytes each, `codec` at most 32.

use crate::frame::read_varint;
use crate::messages::{skip, take_len, HelloError, EP4_LEN, EP6_LEN};

/// A compact node: `node_id(16) ‖ endpoint(6)` over IPv4 (§5.4).
pub const COMPACT_NODE_V4: usize = 22;

/// A compact node over IPv6: `node_id(16) ‖ endpoint(18)` (§5.4).
pub const COMPACT_NODE_V6: usize = 34;

/// A node ID's length (§6.1).
pub const NODE_ID_LEN: usize = 16;

/// `FileInfo.name`'s cap: "at most 255 bytes of UTF-8" (§10.7).
pub const MAX_NAME: usize = 255;

/// A media tag's cap: "at most 128 B of UTF-8 each" (§5.4).
pub const MAX_TAG: usize = 128;

/// `codec`'s cap: "at most 32 B" (§5.4).
pub const MAX_CODEC: usize = 32;

/// §5.4's `Peer`: who a node is, where it is, and the relays that reach it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Peer {
    /// 16-byte node ID.
    pub id: Vec<u8>,
    /// IPv4 endpoint, 6 bytes when present.
    pub ep4: Option<Vec<u8>>,
    /// IPv6 endpoint, 18 bytes when present.
    pub ep6: Option<Vec<u8>>,
    /// Whole 22-byte compact IPv4 nodes; only for a node not open in a family (§9.4).
    pub relays4: Vec<u8>,
    /// Whole 34-byte compact IPv6 nodes; likewise.
    pub relays6: Vec<u8>,
}

impl Peer {
    /// Parse a `Peer` body (§5.4), enforcing every fixed layout.
    pub fn decode(buf: &[u8]) -> Result<Peer, HelloError> {
        let mut p = Peer::default();
        let mut at = 0usize;

        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;

            match (field, wire) {
                (1, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    if b.len() != NODE_ID_LEN {
                        return Err(HelloError::BadEndpoint {
                            len: b.len(),
                            want: NODE_ID_LEN,
                        });
                    }
                    p.id = b.to_vec();
                }
                (2, 2) | (3, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    let want = if field == 2 { EP4_LEN } else { EP6_LEN };
                    if b.len() != want {
                        return Err(HelloError::BadEndpoint { len: b.len(), want });
                    }
                    if field == 2 {
                        p.ep4 = Some(b.to_vec());
                    } else {
                        p.ep6 = Some(b.to_vec());
                    }
                }
                (4, 2) | (5, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    let unit = if field == 4 { COMPACT_NODE_V4 } else { COMPACT_NODE_V6 };
                    if b.len() % unit != 0 {
                        // §0: a fixed-layout `bytes` field of a length the layout does not
                        // allow makes its message malformed.
                        return Err(HelloError::BadEndpoint { len: b.len(), want: unit });
                    }
                    if field == 4 {
                        p.relays4 = b.to_vec();
                    } else {
                        p.relays6 = b.to_vec();
                    }
                }
                _ => {
                    at += skip(buf, at, wire)?;
                }
            }
        }

        Ok(p)
    }

    /// Serialise a `Peer`, leaving absent and empty fields out.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.id.is_empty() {
            put_bytes(1, &self.id, &mut out);
        }
        if let Some(ep) = &self.ep4 {
            put_bytes(2, ep, &mut out);
        }
        if let Some(ep) = &self.ep6 {
            put_bytes(3, ep, &mut out);
        }
        if !self.relays4.is_empty() {
            put_bytes(4, &self.relays4, &mut out);
        }
        if !self.relays6.is_empty() {
            put_bytes(5, &self.relays6, &mut out);
        }
        out
    }

    /// The compact form, `node_id ‖ endpoint`, for a peer known on one family (§5.4).
    pub fn compact(&self, v6: bool) -> Option<Vec<u8>> {
        let ep = if v6 { self.ep6.as_ref() } else { self.ep4.as_ref() }?;
        if self.id.len() != NODE_ID_LEN {
            return None;
        }
        let mut out = Vec::with_capacity(NODE_ID_LEN + ep.len());
        out.extend_from_slice(&self.id);
        out.extend_from_slice(ep);
        Some(out)
    }
}

/// §5.4's `FileInfo`: what a publisher claims about a file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileInfo {
    /// 32-byte BLAKE3 root (§7).
    pub root: Vec<u8>,
    /// Size in bytes.
    pub size: u64,
    /// At most [`MAX_NAME`] bytes of UTF-8 (§10.7).
    pub name: String,
    /// 16-byte eD2K MD4 hash (§7.4).
    pub ed2k: Vec<u8>,
    /// Complete sources known to the sender.
    pub sources: u32,
    /// Media length in seconds, 0 = unknown.
    pub duration: u32,
    /// kbit/s, 0 = unknown.
    pub bitrate: u32,
    /// Sources holding the file in part (§10.3).
    pub partial: u32,
    /// Media tags, all optional, empty = unknown.
    pub artist: String,
    /// See [`FileInfo::artist`].
    pub album: String,
    /// See [`FileInfo::artist`].
    pub title: String,
    /// At most [`MAX_CODEC`] bytes, e.g. `h264`.
    pub codec: String,
}

impl FileInfo {
    /// Parse a `FileInfo` body (§5.4), enforcing the name and tag caps.
    ///
    /// The media tags are "a claim like the name: a client shows them, never checks them"
    /// (§5.4) — so a wrong *codec string* is not an error, but an over-long one is, because
    /// §5.4 makes it a size violation.
    pub fn decode(buf: &[u8]) -> Result<FileInfo, HelloError> {
        let mut f = FileInfo::default();
        let mut at = 0usize;

        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;

            match (field, wire) {
                (2, 0) | (5, 0) | (6, 0) | (7, 0) | (10, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    match field {
                        2 => f.size = v,
                        5 => f.sources = v as u32,
                        6 => f.duration = v as u32,
                        7 => f.bitrate = v as u32,
                        _ => f.partial = v as u32,
                    }
                }
                (1, 2) | (4, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    let want = if field == 1 { 32 } else { 16 };
                    if b.len() != want {
                        return Err(HelloError::BadEndpoint { len: b.len(), want });
                    }
                    if field == 1 {
                        f.root = b.to_vec();
                    } else {
                        f.ed2k = b.to_vec();
                    }
                }
                (3, 2) | (11, 2) | (12, 2) | (13, 2) | (14, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    let cap = match field {
                        3 => MAX_NAME,
                        14 => MAX_CODEC,
                        _ => MAX_TAG,
                    };
                    if b.len() > cap {
                        return Err(HelloError::TextTooLong(b.len()));
                    }
                    let s = core::str::from_utf8(b).map_err(|_| HelloError::Malformed)?;
                    let s = s.to_owned();
                    match field {
                        3 => f.name = s,
                        11 => f.artist = s,
                        12 => f.album = s,
                        13 => f.title = s,
                        _ => f.codec = s,
                    }
                }
                _ => {
                    at += skip(buf, at, wire)?;
                }
            }
        }

        Ok(f)
    }

    /// Parse a `FileInfo` **without** enforcing the caps or the fixed lengths.
    ///
    /// §10.7's Checks table makes the size rules part of the *record* check, and needs to
    /// name which one failed; [`FileInfo::decode`] refuses the whole body at the first
    /// violation, which would collapse four distinct rules into one error. This parser is
    /// that row's input: it accepts anything well-formed as protobuf, and
    /// [`crate::checks::check_file_sizes`] applies the caps afterwards.
    pub fn decode_lenient(buf: &[u8]) -> Result<FileInfo, HelloError> {
        let mut f = FileInfo::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (2, 0) | (5, 0) | (6, 0) | (7, 0) | (10, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    match field {
                        2 => f.size = v,
                        5 => f.sources = v as u32,
                        6 => f.duration = v as u32,
                        7 => f.bitrate = v as u32,
                        10 => f.partial = v as u32,
                        _ => {}
                    }
                }
                (1, 2) | (4, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    if field == 1 {
                        f.root = b.to_vec();
                    } else {
                        f.ed2k = b.to_vec();
                    }
                }
                (3, 2) | (11, 2) | (12, 2) | (13, 2) | (14, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    let s = core::str::from_utf8(b)
                        .map_err(|_| HelloError::Malformed)?
                        .to_owned();
                    match field {
                        3 => f.name = s,
                        11 => f.artist = s,
                        12 => f.album = s,
                        13 => f.title = s,
                        _ => f.codec = s,
                    }
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        Ok(f)
    }

    /// Serialise a `FileInfo` in ascending field order, defaults omitted.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.root.is_empty() {
            put_bytes(1, &self.root, &mut out);
        }
        if self.size != 0 {
            put_varint(2, self.size, &mut out);
        }
        if !self.name.is_empty() {
            put_bytes(3, self.name.as_bytes(), &mut out);
        }
        if !self.ed2k.is_empty() {
            put_bytes(4, &self.ed2k, &mut out);
        }
        if self.sources != 0 {
            put_varint(5, u64::from(self.sources), &mut out);
        }
        if self.duration != 0 {
            put_varint(6, u64::from(self.duration), &mut out);
        }
        if self.bitrate != 0 {
            put_varint(7, u64::from(self.bitrate), &mut out);
        }
        if self.partial != 0 {
            put_varint(10, u64::from(self.partial), &mut out);
        }
        if !self.artist.is_empty() {
            put_bytes(11, self.artist.as_bytes(), &mut out);
        }
        if !self.album.is_empty() {
            put_bytes(12, self.album.as_bytes(), &mut out);
        }
        if !self.title.is_empty() {
            put_bytes(13, self.title.as_bytes(), &mut out);
        }
        if !self.codec.is_empty() {
            put_bytes(14, self.codec.as_bytes(), &mut out);
        }
        out
    }
}

fn put_varint(field: u64, value: u64, out: &mut Vec<u8>) {
    crate::messages::put_key((field << 3) | 0, out);
    crate::messages::put_raw(value, out);
}

fn put_bytes(field: u64, value: &[u8], out: &mut Vec<u8>) {
    crate::messages::put_key((field << 3) | 2, out);
    crate::messages::put_raw(value.len() as u64, out);
    out.extend_from_slice(value);
}
