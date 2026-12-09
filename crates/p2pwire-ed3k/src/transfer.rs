//! §12.2's `BlockRequest` and §12.3's `Block`, plus §12.3's "the range is one block" rule.
//!
//! `Block` is the one message in §5 whose bytes sit **outside** the frame: "Frame is followed
//! by exactly `size` bytes, outside the protobuf body, so a block is never copied through the
//! serializer" (§12.3). Nothing in the protobuf can enforce that, so [`BlockStream`] holds it.
//!
//! The numbers §12.2 and §12.3 fix, all pinned by tests against `protoc` and against §7's
//! 256 KiB block size:
//!
//! - a range's `offset` is a multiple of 256 KiB, and `length` is 256 KiB or the rest
//! - `offset` and `length` have equal counts, every offset below the file size, each block once
//! - up to 16 ranges outstanding (§12.2, *initial*)
//! - `size` at most 256 KiB; `plain` at most 256 KiB (§12.3)

use crate::frame::read_varint;
use crate::messages::{put_key, put_raw, skip, take_len, HelloError};

/// §7's and §12.2's block size: 256 KiB.
pub const BLOCK: u64 = 256 * 1024;

/// The most ranges a `BlockRequest` may leave outstanding (§12.2, *initial*).
pub const MAX_OUTSTANDING: usize = 16;

/// §12.2's `BlockRequest`: ranges, in the order they should be sent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BlockRequest {
    /// Each a multiple of [`BLOCK`].
    pub offset: Vec<u64>,
    /// The length of the block at the same index.
    pub length: Vec<u32>,
    /// Send these ranges as they are, never compressed (§12.3).
    pub raw: bool,
}

/// Why a `BlockRequest` is malformed (§12.2: `Error{MALFORMED}`, stream closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeError {
    /// `offset` and `length` have different counts.
    CountMismatch { offset: usize, length: usize },
    /// An offset is not a multiple of 256 KiB.
    Unaligned(u64),
    /// A length is not 256 KiB and not the rest of the file.
    BadLength {
        offset: u64,
        length: u32,
        file_size: u64,
    },
    /// An offset is at or past the file size.
    PastEnd { offset: u64, file_size: u64 },
    /// The same block is named twice in one request.
    Duplicate(u64),
    /// More than 16 ranges outstanding (§12.2).
    TooManyOutstanding(usize),
}

impl BlockRequest {
    /// Parse a `BlockRequest`. `offset` and `length` are packed `repeated`, which is proto3's
    /// default and also what `protoc` writes; the unpacked form is accepted too (§0).
    pub fn decode(buf: &[u8]) -> Result<BlockRequest, HelloError> {
        let mut r = BlockRequest::default();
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
                    let mut i = 0;
                    while i < b.len() {
                        let (v, m) = read_varint(&b[i..]).map_err(|_| HelloError::Malformed)?;
                        i += m;
                        r.offset.push(v);
                    }
                }
                (2, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    let mut i = 0;
                    while i < b.len() {
                        let (v, m) = read_varint(&b[i..]).map_err(|_| HelloError::Malformed)?;
                        i += m;
                        r.length.push(v as u32);
                    }
                }
                (1, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    r.offset.push(v);
                }
                (2, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    r.length.push(v as u32);
                }
                (3, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    r.raw = v != 0;
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        Ok(r)
    }

    /// Serialise, writing `offset` and `length` packed as `protoc` does.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.offset.is_empty() {
            let mut b = Vec::new();
            for o in &self.offset {
                put_raw(*o, &mut b);
            }
            put_bytes(1, &b, &mut out);
        }
        if !self.length.is_empty() {
            let mut b = Vec::new();
            for l in &self.length {
                put_raw(u64::from(*l), &mut b);
            }
            put_bytes(2, &b, &mut out);
        }
        if self.raw {
            put_varint(3, 1, &mut out);
        }
        out
    }

    /// §12.2's range rules, checked against the file's size.
    ///
    /// "`offset` a multiple of 256 KiB; `length` that block's length: 256 KiB, or the rest of
    /// the file. `offset` and `length` have equal entry counts, every `offset` is below file
    /// size, each block named once."
    pub fn validate(&self, file_size: u64) -> Result<(), RangeError> {
        if self.offset.len() != self.length.len() {
            return Err(RangeError::CountMismatch {
                offset: self.offset.len(),
                length: self.length.len(),
            });
        }
        if self.offset.len() > MAX_OUTSTANDING {
            return Err(RangeError::TooManyOutstanding(self.offset.len()));
        }
        let mut seen: Vec<u64> = Vec::new();
        for (i, &off) in self.offset.iter().enumerate() {
            if off % BLOCK != 0 {
                return Err(RangeError::Unaligned(off));
            }
            if off >= file_size {
                return Err(RangeError::PastEnd {
                    offset: off,
                    file_size,
                });
            }
            if seen.contains(&off) {
                return Err(RangeError::Duplicate(off));
            }
            seen.push(off);

            // The range's length: 256 KiB, or whatever is left of the file.
            let remaining = file_size - off;
            let want = remaining.min(BLOCK);
            let got = u64::from(self.length[i]);
            if got != want {
                return Err(RangeError::BadLength {
                    offset: off,
                    length: self.length[i],
                    file_size,
                });
            }
        }
        Ok(())
    }
}

/// §12.3's `Block`: the header of a message whose payload follows outside the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Block {
    /// The offset this block answers.
    pub offset: u64,
    /// Bytes that follow this frame; the range length when not compressed; at most 256 KiB.
    pub size: u32,
    /// Set when those bytes are zstd: the length of the file data they hold.
    pub plain: Option<u32>,
}

impl Block {
    /// Parse a `Block` header.
    pub fn decode(buf: &[u8]) -> Result<Block, HelloError> {
        let mut b = Block::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 0) | (2, 0) | (3, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    match field {
                        1 => b.offset = v,
                        2 => b.size = v as u32,
                        _ => b.plain = Some(v as u32),
                    }
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        Ok(b)
    }

    /// Serialise a `Block` header.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.offset != 0 {
            put_varint(1, self.offset, &mut out);
        }
        if self.size != 0 {
            put_varint(2, u64::from(self.size), &mut out);
        }
        if let Some(p) = self.plain {
            put_varint(3, u64::from(p), &mut out);
        }
        out
    }

    /// §12.3's length rule: `plain` (compressed) or `size` (not) must equal the range's
    /// length, and `size` must not exceed 256 KiB.
    ///
    /// "Breaking either → protocol fault".
    pub fn check_length(&self, range_len: u32) -> Result<(), &'static str> {
        if u64::from(self.size) > BLOCK {
            return Err("size exceeds 256 KiB");
        }
        let carrier = self.plain.unwrap_or(self.size);
        if carrier != range_len {
            return Err("length is not the range's");
        }
        Ok(())
    }
}

/// §12.3's one structural rule that protobuf cannot express: after the frame come exactly
/// `size` bytes, outside the body.
///
/// `split` is the only sanctioned way to read a block, so the payload is never mistaken for
/// another frame.
pub fn split_block<'a>(header: &Block, buf: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), &'static str> {
    let n = header.size as usize;
    if buf.len() < n {
        return Err("the payload is shorter than `size`");
    }
    Ok((&buf[..n], &buf[n..]))
}

fn put_varint(field: u64, value: u64, out: &mut Vec<u8>) {
    put_key((field << 3) | 0, out);
    put_raw(value, out);
}

fn put_bytes(field: u64, value: &[u8], out: &mut Vec<u8>) {
    put_key((field << 3) | 2, out);
    put_raw(value.len() as u64, out);
    out.extend_from_slice(value);
}
