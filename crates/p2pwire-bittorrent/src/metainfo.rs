//! Torrent metainfo, and the two info-hashes that identify a torrent.
//!
//! A torrent's identity is **not** a hash of the whole file: it is a hash of the
//! `info` dictionary's *original bytes* as they appear in the `.torrent`, with no
//! re-encoding. That distinction is the bug this module is built to prevent — a
//! parser that decodes `info` into a struct and re-serialises it silently produces
//! a different hash the moment the source used any legal-but-non-canonical spelling,
//! or the moment a field the struct did not model is dropped.
//!
//! ```text
//! v1 info hash = SHA-1(   raw bytes of the "info" value )
//! v2 info hash = SHA-256( raw bytes of the "info" value )
//! ```
//!
//! A torrent may carry both (BEP 52's hybrid form), which is why [`InfoHashes`]
//! holds an optional v1 and an optional v2 rather than one hash. A v2-only torrent
//! has no v1 hash and must not be given a fabricated one.

use crate::bencode::{DecodeError, Value};

/// The identity of a torrent, in whichever generations it declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfoHashes {
    /// SHA-1 over the info dict, when the torrent has a v1 `pieces` field.
    pub v1: Option<[u8; 20]>,
    /// SHA-256 over the info dict, when the torrent declares `meta version = 2`.
    pub v2: Option<[u8; 32]>,
}

impl InfoHashes {
    /// The v1 hash as lower-case hex, the form magnet links and trackers use.
    pub fn v1_hex(&self) -> Option<String> {
        self.v1
            .map(|h| h.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// The v2 hash as lower-case hex, the form BEP 52 magnets use.
    pub fn v2_hex(&self) -> Option<String> {
        self.v2
            .map(|h| h.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Whether this is a hybrid torrent carrying both generations.
    pub fn is_hybrid(&self) -> bool {
        self.v1.is_some() && self.v2.is_some()
    }
}

/// Where a dictionary member's value begins in the source buffer.
///
/// The decoder records this so the info hash can be taken over the original bytes
/// instead of a re-encoding. Without it, every torrent whose source spelling differs
/// from this crate's canonical output would get a wrong identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// A parsed torrent: the top-level dictionary, plus the byte span of its `info` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Torrent {
    /// The whole top-level dictionary, so a caller can read `announce`, `url-list`, …
    pub root: Value,
    /// The `info` value on its own.
    pub info: Value,
    /// Where `info` sits in the buffer the torrent was parsed from.
    pub info_span: Span,
    /// The name field of the info dict, when it is valid UTF-8.
    pub name: Option<String>,
    /// The total size in bytes, summed over `files` or taken from `length`.
    pub total_length: Option<u64>,
    /// The number of pieces declared by the v1 `pieces` field (20 bytes each).
    ///
    /// This is the count the *torrent* declares, which is the authority: it comes from the
    /// length of `pieces`, not from arithmetic on the file size. `piece_count_for_size`
    /// computes the arithmetic separately, and a test asserts the two agree on well-formed
    /// torrents — a torrent whose `pieces` length disagrees with `ceil(size/piece length)`
    /// is malformed, and knowing which of the two is off is the point of keeping both.
    pub piece_count: Option<usize>,
    /// The top-level `piece layers` dictionary of a v2 torrent: merkle root -> the
    /// concatenated hashes of one layer of that file's tree.
    ///
    /// Kept as the raw pairs because BEP 52's validity rule is about the *bytes*: the keys must
    /// be the `pieces root` values of the files larger than one piece, and the values must be
    /// hashes of the right layer. A caller that verifies a download needs to compare them
    /// against roots it computes, so this stays byte-oriented.
    pub piece_layers: Option<Vec<(Vec<u8>, Value)>>,
}

impl Torrent {
    /// The piece count implied by the size and the piece length, computed with the shared
    /// chunker rather than with a second copy of the `ceil` rule.
    ///
    /// `None` when the torrent declares no `piece length` or no total length. Note that an
    /// empty torrent computes to **zero** pieces, which is BitTorrent's rule, not eD2K's.
    pub fn piece_count_for_size(&self) -> Option<u64> {
        let pairs = match &self.info {
            Value::Dict(p) => p,
            _ => return None,
        };
        let piece_length = match get(pairs, b"piece length") {
            Some(Value::Int(n)) if *n > 0 => *n as u64,
            _ => return None,
        };
        let size = self.total_length?;
        Some(p2pwire_blocks::Chunking::bittorrent(size, piece_length).count())
    }
}

/// Why a torrent could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaError {
    /// A `piece layers` value was present but not a dictionary.
    PieceLayersNotADict,
    /// The bencode itself was invalid.
    Bencode(DecodeError),
    /// The top level was not a dictionary.
    NotADictionary,
    /// There was no `info` key.
    NoInfo,
    /// `info` was not a dictionary.
    InfoNotADictionary,
    /// `info` has both `length` and `files`, which is invalid.
    LengthAndFiles,
    /// A `files` entry had no `length`.
    FileWithoutLength,
    /// `pieces` is not a multiple of 20 bytes.
    PiecesNotMultipleOf20(usize),
    /// `meta version` is present but is not 2.
    UnsupportedMetaVersion(i64),
}

impl From<DecodeError> for MetaError {
    fn from(e: DecodeError) -> Self {
        MetaError::Bencode(e)
    }
}

impl std::fmt::Display for MetaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MetaError::Bencode(e) => write!(f, "bencode: {e}"),
            MetaError::PieceLayersNotADict => write!(f, "piece layers is not a dictionary"),
            MetaError::NotADictionary => write!(f, "the torrent is not a dictionary"),
            MetaError::NoInfo => write!(f, "the torrent has no info dictionary"),
            MetaError::InfoNotADictionary => write!(f, "info is not a dictionary"),
            MetaError::LengthAndFiles => {
                write!(
                    f,
                    "info has both length and files, which excludes each other"
                )
            }
            MetaError::FileWithoutLength => write!(f, "a files entry has no length"),
            MetaError::PiecesNotMultipleOf20(n) => {
                write!(f, "pieces is {n} bytes, not a multiple of 20")
            }
            MetaError::UnsupportedMetaVersion(v) => {
                write!(f, "meta version {v} is not supported (only 2 exists)")
            }
        }
    }
}

impl std::error::Error for MetaError {}

impl Torrent {
    /// Parse a `.torrent` from its bytes.
    ///
    /// The bencode must be canonical: a torrent whose info dict is unsorted or has
    /// a duplicate key has no well-defined identity, so refusing it is the only
    /// honest answer. See [`crate::bencode`].
    pub fn parse(buf: &[u8]) -> Result<Torrent, MetaError> {
        let root = crate::bencode::decode(buf)?;
        let pairs = match &root {
            Value::Dict(p) => p,
            _ => return Err(MetaError::NotADictionary),
        };

        // Find info and its span in the original buffer. The decoder does not
        // report spans, so walk the buffer alongside the parsed root: for each
        // top-level pair, re-encode is NOT good enough, so instead re-scan.
        let (info, info_span) = find_info_span(buf, pairs)?;

        let info_pairs = match &info {
            Value::Dict(p) => p,
            _ => return Err(MetaError::InfoNotADictionary),
        };

        let name = match get(info_pairs, b"name") {
            Some(Value::Bytes(b)) => std::str::from_utf8(b).ok().map(|s| s.to_string()),
            _ => None,
        };

        let has_length = get(info_pairs, b"length").is_some();
        let has_files = get(info_pairs, b"files").is_some();
        if has_length && has_files {
            return Err(MetaError::LengthAndFiles);
        }

        let total_length = if let Some(Value::Int(n)) = get(info_pairs, b"length") {
            u64::try_from(*n).ok()
        } else if let Some(Value::List(files)) = get(info_pairs, b"files") {
            let mut sum: u64 = 0;
            for f in files {
                match f {
                    Value::Dict(fp) => match get(fp, b"length") {
                        Some(Value::Int(n)) => match u64::try_from(*n) {
                            Ok(v) => sum = sum.saturating_add(v),
                            Err(_) => return Err(MetaError::FileWithoutLength),
                        },
                        _ => return Err(MetaError::FileWithoutLength),
                    },
                    _ => return Err(MetaError::FileWithoutLength),
                }
            }
            Some(sum)
        } else {
            None
        };

        let piece_count = match get(info_pairs, b"pieces") {
            Some(Value::Bytes(p)) => {
                if p.len() % 20 != 0 {
                    return Err(MetaError::PiecesNotMultipleOf20(p.len()));
                }
                Some(p.len() / 20)
            }
            _ => None,
        };

        if let Some(Value::Int(v)) = get(info_pairs, b"meta version") {
            if *v != 2 {
                return Err(MetaError::UnsupportedMetaVersion(*v));
            }
        }

        // `piece layers` lives at the TOP level, outside `info`, and only a v2 torrent has it.
        let piece_layers = match &root {
            Value::Dict(p) => match get(p, b"piece layers") {
                Some(Value::Dict(d)) => Some(d.clone()),
                Some(_) => return Err(MetaError::PieceLayersNotADict),
                None => None,
            },
            _ => None,
        };

        Ok(Torrent {
            root,
            info,
            info_span,
            name,
            total_length,
            piece_count,
            piece_layers,
        })
    }

    /// Compute the info hashes over the **original bytes** of the info dict.
    ///
    /// A v1 hash is produced only when the torrent has a `pieces` field (v1
    /// torrents, hybrid torrents); a v2 hash only when it declares
    /// `meta version = 2`. A torrent that is v2-only gets no v1 hash, because
    /// inventing one would make it appear to peers as a v1 torrent it is not.
    pub fn info_hashes(&self, source: &[u8]) -> InfoHashes {
        let raw = &source[self.info_span.start..self.info_span.end];
        let pairs = match &self.info {
            Value::Dict(p) => p,
            _ => return InfoHashes { v1: None, v2: None },
        };
        let has_pieces = get(pairs, b"pieces").is_some();
        let is_v2 = matches!(get(pairs, b"meta version"), Some(Value::Int(2)));

        InfoHashes {
            v1: has_pieces.then(|| sha1(raw)),
            v2: is_v2.then(|| sha256(raw)),
        }
    }
}

impl Torrent {
    /// The `piece length` in bytes, when the torrent declares one.
    ///
    /// A v1 torrent must have this; a v2-only torrent may not, since its piece boundaries
    /// come from the block size instead.
    pub fn piece_length(&self) -> Option<u64> {
        match &self.info {
            Value::Dict(p) => match get(p, b"piece length") {
                Some(Value::Int(n)) if *n > 0 => Some(*n as u64),
                _ => None,
            },
            _ => None,
        }
    }

    /// The `meta version` integer, when present.
    ///
    /// BEP 52 says implementations "must check this field first and indicate that a torrent is
    /// of a newer version than they can handle before performing other validations", so this
    /// is deliberately cheap and separate from everything else.
    pub fn meta_version(&self) -> Option<u64> {
        match &self.info {
            Value::Dict(p) => match get(p, b"meta version") {
                Some(Value::Int(n)) => Some(*n as u64),
                _ => None,
            },
            _ => None,
        }
    }

    /// The v2 info hash: SHA-256 over the info dict's **source** bytes.
    ///
    /// `None` unless `meta version` is 2. BEP 52: "The info-hash must be the hash of the
    /// encoded form as found in the .torrent file", which is why this hashes `source`'s slice
    /// rather than a re-encoding.
    pub fn info_hash_v2(&self, source: &[u8]) -> Option<[u8; 32]> {
        if self.meta_version() != Some(2) {
            return None;
        }
        Some(sha256(&source[self.info_span.start..self.info_span.end]))
    }

    /// The v1 info hash, or `None` for a v2-only torrent.
    ///
    /// A v2-only torrent has no `pieces` field. Inventing a v1 hash for it would make the
    /// torrent appear on the v1 network as something it is not, so it stays absent.
    pub fn info_hash_v1(&self, source: &[u8]) -> Option<[u8; 20]> {
        let pairs = match &self.info {
            Value::Dict(p) => p,
            _ => return None,
        };
        // A `meta version` above 1 with no `pieces` is v2-only; a hybrid has both.
        // A v2-only torrent has no `pieces` field, so it has no v1 hash. The `?` returns None
        // here deliberately: a caller that asked for a v1 hash of a v2 torrent must get
        // "absent", not a hash it could hand to a v1 tracker.
        get(pairs, b"pieces")?;
        Some(sha1(&source[self.info_span.start..self.info_span.end]))
    }

    /// The `piece layers` dictionary: merkle root -> concatenated layer hashes.
    ///
    /// BEP 52: "A torrent is not valid if this field is absent". It lives OUTSIDE the info
    /// dict, which is why it is read from the top-level value rather than from `info`.
    pub fn piece_layers(&self) -> Option<&[(Vec<u8>, Value)]> {
        self.piece_layers.as_deref()
    }

    /// The byte length of the raw `pieces` field: 20 per v1 piece, or 32 per v2 piece.
    ///
    /// Returned rather than the count because the length is what a strict parser must
    /// validate: `pieces.len() % 20 != 0` is a malformed torrent, and truncating it to a
    /// count would hide that.
    pub fn pieces_len(&self) -> Option<usize> {
        match &self.info {
            Value::Dict(p) => match get(p, b"pieces") {
                Some(Value::Bytes(b)) => Some(b.len()),
                _ => None,
            },
            _ => None,
        }
    }
}

fn get<'a>(pairs: &'a [(Vec<u8>, Value)], key: &[u8]) -> Option<&'a Value> {
    pairs
        .iter()
        .find(|(k, _)| k.as_slice() == key)
        .map(|(_, v)| v)
}

/// Locate the `info` value's byte range inside `buf`.
///
/// Walks the buffer from the front, skipping whole values, until the top-level pair
/// whose key is `info` is reached; returns the value's start and end. This is done
/// on raw bytes because a re-encoding is not guaranteed to reproduce the source.
fn find_info_span(buf: &[u8], pairs: &[(Vec<u8>, Value)]) -> Result<(Value, Span), MetaError> {
    // The pairs are already parsed and sorted, so the index of "info" among them
    // is known; we need its position in the buffer, which means skipping the
    // preceding keys and values.
    let idx = pairs
        .iter()
        .position(|(k, _)| k.as_slice() == b"info")
        .ok_or(MetaError::NoInfo)?;

    let mut at = 1usize; // skip the leading 'd'
    for i in 0..=idx {
        // key
        let (key_start, key_end) = skip_string(buf, at)?;
        let key = &buf[key_start..key_end];
        // value
        let (val_start, val_end) = skip_value(buf, key_end)?;
        if i == idx {
            debug_assert_eq!(key, b"info");
            let info = crate::bencode::decode(&buf[val_start..val_end])?;
            return Ok((
                info,
                Span {
                    start: val_start,
                    end: val_end,
                },
            ));
        }
        at = val_end;
    }
    unreachable!("the index loop returns at idx")
}

/// Skip a bencoded byte string, returning its content range.
fn skip_string(buf: &[u8], at: usize) -> Result<(usize, usize), MetaError> {
    let mut i = at;
    let begin = i;
    while i < buf.len() && buf[i] != b':' {
        if !buf[i].is_ascii_digit() {
            return Err(MetaError::Bencode(DecodeError::MalformedLength));
        }
        i += 1;
    }
    if i >= buf.len() {
        return Err(MetaError::Bencode(DecodeError::UnexpectedEnd));
    }
    let digits = &buf[begin..i];
    if digits.is_empty() {
        return Err(MetaError::Bencode(DecodeError::MalformedLength));
    }
    let mut len: usize = 0;
    for &d in digits {
        len = len
            .checked_mul(10)
            .and_then(|n| n.checked_add((d - b'0') as usize))
            .ok_or(MetaError::Bencode(DecodeError::LengthOverflow))?;
    }
    let start = i + 1;
    let end = start
        .checked_add(len)
        .ok_or(MetaError::Bencode(DecodeError::LengthOverflow))?;
    if end > buf.len() {
        return Err(MetaError::Bencode(DecodeError::UnexpectedEnd));
    }
    Ok((start, end))
}

/// Skip one whole value, returning its byte range.
fn skip_value(buf: &[u8], at: usize) -> Result<(usize, usize), MetaError> {
    let start = at;
    match buf.get(at) {
        None => Err(MetaError::Bencode(DecodeError::UnexpectedEnd)),
        Some(b'i') => {
            let mut i = at + 1;
            while i < buf.len() && buf[i] != b'e' {
                i += 1;
            }
            if i >= buf.len() {
                return Err(MetaError::Bencode(DecodeError::UnexpectedEnd));
            }
            Ok((start, i + 1))
        }
        Some(b'l') => {
            let mut i = at + 1;
            loop {
                match buf.get(i) {
                    None => return Err(MetaError::Bencode(DecodeError::UnexpectedEnd)),
                    Some(b'e') => return Ok((start, i + 1)),
                    Some(_) => {
                        let (_, end) = skip_value(buf, i)?;
                        i = end;
                    }
                }
            }
        }
        Some(b'd') => {
            let mut i = at + 1;
            loop {
                match buf.get(i) {
                    None => return Err(MetaError::Bencode(DecodeError::UnexpectedEnd)),
                    Some(b'e') => return Ok((start, i + 1)),
                    Some(_) => {
                        let (_, kend) = skip_string(buf, i)?;
                        let (_, vend) = skip_value(buf, kend)?;
                        i = vend;
                    }
                }
            }
        }
        Some(b'0'..=b'9') => {
            let (_, end) = skip_string(buf, at)?;
            Ok((start, end))
        }
        Some(other) => Err(MetaError::Bencode(DecodeError::UnexpectedByte(*other))),
    }
}

// -- hashes ------------------------------------------------------------------
//
// Implemented here rather than pulled from a crate so the crate has no dependency
// for two fixed algorithms, and so the tests can see the exact bytes hashed.

/// SHA-1, for the v1 info hash.
///
/// BEP 3 chose SHA-1; it is broken for signatures but is still the torrent identity
/// algorithm, and a v1 torrent cannot be identified any other way.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (
        0x67452301u32,
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
        0xC3D2E1F0,
    );

    let ml = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&ml.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256, for the v2 info hash.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let ml = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&ml.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ ((!v[4]) & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// -- the scanner's own contract, tested where it lives -----------------------
//
// `parse` decodes the whole buffer before the scanner runs, so every malformed-input arm in
// `skip_string`/`skip_value` is unreachable through the public API: the decoder has already
// refused the input. They stay as defence in depth, and this module is the only place that
// can hold them to their word — a private function needs a private test.

#[cfg(test)]
mod scanner_tests {
    use super::*;
    use crate::bencode::DecodeError;

    fn s(buf: &[u8], at: usize) -> Result<(usize, usize), MetaError> {
        skip_string(buf, at)
    }

    #[test]
    fn a_length_is_digits_and_colon() {
        assert_eq!(s(b"3:abc", 0), Ok((2, 5)));
        assert_eq!(
            s(b"1a:xyz", 0),
            Err(MetaError::Bencode(DecodeError::MalformedLength)),
            "a letter in the length"
        );
        assert_eq!(
            s(b":x", 0),
            Err(MetaError::Bencode(DecodeError::MalformedLength)),
            "no digits at all"
        );
        assert_eq!(
            s(b"12", 0),
            Err(MetaError::Bencode(DecodeError::UnexpectedEnd)),
            "no colon"
        );
    }

    #[test]
    fn a_string_that_ends_the_buffer_is_a_string() {
        // The whole buffer is the value: `end == buf.len()` must be accepted, and the mutant
        // that refuses it turns a legal torrent tail into a truncation error.
        assert_eq!(s(b"3:abc", 0), Ok((2, 5)));
        assert_eq!(
            s(b"3:abcd", 0),
            Ok((2, 5)),
            "the extra byte belongs to whatever follows"
        );
        assert_eq!(
            s(b"4:abc", 0),
            Err(MetaError::Bencode(DecodeError::UnexpectedEnd)),
            "one byte short is an error"
        );
    }

    #[test]
    fn a_length_that_overflows_is_refused() {
        let big = b"99999999999999999999999999:x";
        assert_eq!(
            s(big, 0),
            Err(MetaError::Bencode(DecodeError::LengthOverflow))
        );
    }

    #[test]
    fn every_value_form_skips_to_its_own_end() {
        assert_eq!(skip_value(b"i42e", 0), Ok((0, 4)));
        assert_eq!(skip_value(b"l3:abci1ee", 0), Ok((0, 10)));
        assert_eq!(skip_value(b"d1:ai1ee", 0), Ok((0, 8)));
        assert_eq!(
            skip_value(b"x", 0),
            Err(MetaError::Bencode(DecodeError::UnexpectedByte(b'x'))),
            "an unknown byte is refused, not skipped"
        );
        assert_eq!(
            skip_value(b"i42", 0),
            Err(MetaError::Bencode(DecodeError::UnexpectedEnd)),
            "an integer needs its e"
        );
        assert_eq!(
            skip_value(b"l3:abc", 0),
            Err(MetaError::Bencode(DecodeError::UnexpectedEnd)),
            "a list needs its e"
        );
    }
}
