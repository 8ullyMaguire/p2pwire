//! `compact-encoding`'s unsigned integer, the width-variable primitive every hypercore
//! message is built from.
//!
//! The encoding, from `compact-encoding`'s own `uint` codec:
//!
//! ```text
//! value <= 0xfc        one byte, the value
//! value <= 0xffff      0xfd, then the value as LE u16
//! value <= 0xffffffff  0xfe, then the value as LE u32
//! otherwise            0xff, then the value as LE u64
//! ```
//!
//! The reference implementation splits the 64-bit case into a low word and a high word and
//! writes each little-endian, which is the same thing as a little-endian u64 and is what
//! this module does.

/// Errors from a varint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarintError {
    /// The buffer ended inside the value.
    Truncated,
    /// A value was encoded in a wider form than it needed, so `decode(encode(x)) == x`
    /// would still hold but the bytes would not be the canonical ones.
    NonCanonical,
}

impl std::fmt::Display for VarintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VarintError::Truncated => write!(f, "buffer ended inside the value"),
            VarintError::NonCanonical => write!(f, "value used a wider form than it needs"),
        }
    }
}

impl std::error::Error for VarintError {}

impl From<VarintError> for crate::HyperError {
    fn from(e: VarintError) -> crate::HyperError {
        match e {
            VarintError::Truncated => crate::HyperError::Truncated,
            VarintError::NonCanonical => crate::HyperError::NonCanonical,
        }
    }
}

/// Append `n` to `out` in `compact-encoding`'s form.
pub fn encode_uint(n: u64, out: &mut Vec<u8>) {
    if n <= 0xfc {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// Encode `n` as a standalone buffer.
pub fn uint_bytes(n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    encode_uint(n, &mut out);
    out
}

/// Read one value from `buf[at..]`, returning it and the offset just past it.
///
/// Every width is checked against the bytes actually present: a `0xff` with seven bytes
/// left is truncation, not a value with a missing high byte.
pub fn decode_uint(buf: &[u8], at: usize) -> Result<(u64, usize), VarintError> {
    let Some(&prefix) = buf.get(at) else {
        return Err(VarintError::Truncated);
    };
    match prefix {
        0x00..=0xfc => Ok((prefix as u64, at + 1)),
        0xfd => {
            let Some(b) = buf.get(at + 1..at + 3) else {
                return Err(VarintError::Truncated);
            };
            let n = u16::from_le_bytes([b[0], b[1]]) as u64;
            // A value below the prefix's range would have been written in the short form by
            // the reference encoder, so accepting it here would decode bytes the encoder
            // can never produce.
            if n <= 0xfc {
                return Err(VarintError::NonCanonical);
            }
            Ok((n, at + 3))
        }
        0xfe => {
            let Some(b) = buf.get(at + 1..at + 5) else {
                return Err(VarintError::Truncated);
            };
            let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
            if n <= 0xffff {
                return Err(VarintError::NonCanonical);
            }
            Ok((n, at + 5))
        }
        _ => {
            let Some(b) = buf.get(at + 1..at + 9) else {
                return Err(VarintError::Truncated);
            };
            let n = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            if n <= 0xffff_ffff {
                return Err(VarintError::NonCanonical);
            }
            Ok((n, at + 9))
        }
    }
}
