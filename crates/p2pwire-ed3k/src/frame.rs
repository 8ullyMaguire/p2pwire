//! §5.1's frame header: `tag varint (type << 1 | z)`, `len varint`, then the body.
//!
//! Every number here is cited: §5.1 gives the header layout, the "types 1–63 keep the tag at
//! one byte; 64 and up take two" rule, and the two ways a header fails to parse (>10-byte
//! varint, `len` above 1 MiB); §5.2 repeats the 1 MiB cap and adds that "a varint longer than
//! its value needs is accepted" (§0's non-canonical varint rule, explicitly allowed here).
//!
//! What this module is not: it does not decompress. `z` is reported, and §5.3's zstd profile
//! is the caller's business. It also does not frame the three hop messages that carry raw
//! bytes after the body (§5.1) — that is exchange state, not header state.

use crate::MAX_FRAME_BODY;

/// The compressed-body flag: the low bit of the tag varint (§5.1).
pub const FLAG_ZSTD: u64 = 1;

/// The largest type the header can express: `tag = (type << 1) | z`, so the type is what
/// is left after the low bit is removed.
pub const MAX_TYPE: u64 = u64::MAX >> 1;

/// A frame header as read from a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// The message type: the tag with the `z` bit removed (§5.1's table).
    pub msg_type: u64,
    /// Whether the body is zstd-compressed (§5.1, §5.3).
    pub zstd: bool,
    /// The body's length in bytes.
    pub len: usize,
}

/// Why a header did not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// A varint ran past ten bytes (§5.1) or ran off the end of the buffer.
    BadVarint,
    /// `len` is above 1 MiB (§5.1, §5.2).
    BodyTooLarge(usize),
    /// The header stopped mid-way: more bytes are needed.
    Incomplete,
}

/// Read a protobuf base-128 varint (§0), reporting how many bytes it used.
///
/// Ten bytes is the limit — a `uint64` carries at most 9×7 + 1 bits — and a varint longer
/// than its value needs is accepted, as §5.1 says explicitly.
pub fn read_varint(buf: &[u8]) -> Result<(u64, usize), FrameError> {
    let mut value: u64 = 0;
    for (i, &byte) in buf.iter().enumerate() {
        if i >= 10 {
            return Err(FrameError::BadVarint);
        }
        let low = u64::from(byte & 0x7f);
        if i == 9 && low > 1 {
            // Ten bytes carry 7*9 + 1 = 64 bits; the tenth byte may only contribute bit 63.
            return Err(FrameError::BadVarint);
        }
        value |= low << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(FrameError::Incomplete)
}

/// Parse a frame header, reporting how many bytes it used (§5.1).
pub fn parse_header(buf: &[u8]) -> Result<(FrameHeader, usize), FrameError> {
    let (tag, n) = read_varint(buf)?;
    let zstd = tag & FLAG_ZSTD != 0;
    let msg_type = tag >> 1;

    let (len, m) = read_varint(&buf[n..])?;
    if len > MAX_FRAME_BODY as u64 {
        return Err(FrameError::BodyTooLarge(len as usize));
    }

    Ok((
        FrameHeader {
            msg_type,
            zstd,
            len: len as usize,
        },
        n + m,
    ))
}

/// Write a frame header. Types 1–63 keep the tag at one byte, 64 and up take two (§5.1).
pub fn write_header(h: FrameHeader, out: &mut Vec<u8>) {
    let tag = (h.msg_type << 1) | u64::from(h.zstd);
    write_varint(tag, out);
    write_varint(h.len as u64, out);
}

fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}
