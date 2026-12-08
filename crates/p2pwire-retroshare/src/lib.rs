//! RetroShare's `RsItem` wire format.
//!
//! RetroShare is a friend-to-friend network: peers connect only after exchanging PGP certificates,
//! and file sharing, chat, forums and channels all travel over that authenticated mesh. Every
//! message is an `RsItem`, and the framing here is the layer below all of them.
//!
//! # The header, in full
//!
//! ```text
//!  0        4        8
//!  +--------+--------+----------------...
//!  |  type  |  size  |  payload
//!  +--------+--------+
//!   big-endian both
//! ```
//!
//! The type word is four packed bytes: `version << 24 | class << 16 | type << 8 | subtype`.
//!
//! # The size includes the header
//!
//! This is the rule that breaks a client if it is read as "payload length". libretroshare's
//! `setRsItemHeader(data, tlvsize, item->PacketId(), tlvsize)` passes the same `tlvsize` as both
//! the buffer size and the declared size, and `RsSerialiser::deserialise` compares the declared
//! size against the bytes available. So a 100-byte payload is a 108-byte packet, and an empty
//! payload is an 8-byte one - never a 0-byte one.
//!
//! # The ceiling
//!
//! `RsSerialiser::MAX_SERIAL_SIZE` is 262143 (2^18 - 1), and `deserialise` rejects anything larger
//! before touching the contents. Both directions refuse it here for the same reason: a packet
//! nobody will accept is worse produced than refused.
//!
//! # Not implemented
//!
//! PGP certificate exchange and authentication, the TCP/UDP transports, the GXS group layers, and
//! the individual item types' payloads - this is the envelope and the primitive encodings the
//! serialiser builds payloads from.
//!
//! Sources: `serialiser/rsserial.cc`, `rsserial.h`, `rsbaseserial.cc` and `rsitems/rsitem.h` in
//! <https://github.com/RetroShare/libretroshare>.

#![deny(missing_docs)]

use std::fmt;

/// The `RsItem` header's length: a type word and a size, 4 bytes each.
pub const RS_HEADER_LEN: usize = 8;

/// `RsSerialiser::MAX_SERIAL_SIZE`: 2^18 - 1.
///
/// The comment in the source explains the ceiling: "Remember that every pqistreamer allocates an
/// input buffer of this size! So don't make it too big!"
pub const MAX_SERIAL_SIZE: u32 = 262_143;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a packet could not be written or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsSerializeError {
    /// The packet would exceed [`MAX_SERIAL_SIZE`].
    TooLarge,
    /// The buffer is shorter than the header, or shorter than the declared size.
    Truncated,
    /// The declared size is below the 8-byte header, so there is no payload to read.
    SizeBelowHeader,
    /// A string is longer than its 16-bit length prefix can describe.
    StringTooLong,
}

impl fmt::Display for RsSerializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RsSerializeError::TooLarge => {
                write!(f, "a packet must be at most {MAX_SERIAL_SIZE} bytes")
            }
            RsSerializeError::Truncated => f.write_str("the buffer is shorter than the packet"),
            RsSerializeError::SizeBelowHeader => {
                f.write_str("a declared size below the 8-byte header is malformed")
            }
            RsSerializeError::StringTooLong => {
                f.write_str("a string must fit in a 16-bit length prefix")
            }
        }
    }
}

impl std::error::Error for RsSerializeError {}

// ---------------------------------------------------------------------------
// the header
// ---------------------------------------------------------------------------

/// An `RsItem` header: the packed type word and the total packet size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsItemHeader {
    /// The packed type word.
    pub type_id: u32,
    /// The packet's total size, header included.
    pub size: u32,
}

impl RsItemHeader {
    /// A header with this type and size.
    pub fn new(type_id: u32, size: u32) -> Self {
        RsItemHeader { type_id, size }
    }

    /// `type = (ver << 24) + (cls << 16) + (t << 8) + subtype`.
    pub fn pack_type(version: u8, class: u8, kind: u8, subtype: u8) -> u32 {
        ((version as u32) << 24)
            | ((class as u32) << 16)
            | ((kind as u32) << 8)
            | subtype as u32
    }

    /// `type >> 24`.
    pub fn version(&self) -> u8 {
        (self.type_id >> 24) as u8
    }

    /// `(type >> 16) & 0xFF`.
    pub fn class(&self) -> u8 {
        ((self.type_id >> 16) & 0xFF) as u8
    }

    /// `(type >> 8) & 0xFF`.
    pub fn kind(&self) -> u8 {
        ((self.type_id >> 8) & 0xFF) as u8
    }

    /// `type & 0xFF`.
    pub fn subtype(&self) -> u8 {
        (self.type_id & 0xFF) as u8
    }

    /// `(type >> 8) & 0xFFFF`: the class and type together, which is how a *service* packet is
    /// addressed.
    pub fn service(&self) -> u16 {
        ((self.type_id >> 8) & 0xFFFF) as u16
    }

    /// The 8 bytes: type then size, both big-endian.
    pub fn to_bytes(&self) -> [u8; RS_HEADER_LEN] {
        let mut out = [0u8; RS_HEADER_LEN];
        out[..4].copy_from_slice(&self.type_id.to_be_bytes());
        out[4..].copy_from_slice(&self.size.to_be_bytes());
        out
    }

    /// Read a header from at least [`RS_HEADER_LEN`] bytes.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, RsSerializeError> {
        if buf.len() < RS_HEADER_LEN {
            return Err(RsSerializeError::Truncated);
        }
        Ok(RsItemHeader {
            type_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            size: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }
}

// ---------------------------------------------------------------------------
// packets
// ---------------------------------------------------------------------------

/// Build a packet: the header, then the payload, with the size counting both.
pub fn serialise_packet(type_id: u32, payload: &[u8]) -> Result<Vec<u8>, RsSerializeError> {
    let total = (payload.len() as u64) + RS_HEADER_LEN as u64;
    if total > MAX_SERIAL_SIZE as u64 {
        return Err(RsSerializeError::TooLarge);
    }
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&RsItemHeader::new(type_id, total as u32).to_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse a packet, returning its header and its payload.
///
/// The payload is exactly `size - 8` bytes; anything past the declared size is left for the
/// caller, which is what makes this usable on a buffer holding several packets.
pub fn parse_packet(buf: &[u8]) -> Result<(RsItemHeader, &[u8]), RsSerializeError> {
    let header = RsItemHeader::from_bytes(buf)?;
    if header.size > MAX_SERIAL_SIZE {
        return Err(RsSerializeError::TooLarge);
    }
    if (header.size as usize) < RS_HEADER_LEN {
        return Err(RsSerializeError::SizeBelowHeader);
    }
    if buf.len() < header.size as usize {
        return Err(RsSerializeError::Truncated);
    }
    Ok((header, &buf[RS_HEADER_LEN..header.size as usize]))
}

// ---------------------------------------------------------------------------
// primitives
// ---------------------------------------------------------------------------

/// A `uint16`, big-endian.
pub fn put_u16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

/// A `uint32`, big-endian (`setRawUInt32` calls `htonl`).
pub fn put_u32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// A `uint64`, big-endian.
pub fn put_u64(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

/// A length-prefixed string: a `uint16` length, then the bytes, with no NUL terminator.
///
/// The length carries the size, which is why an embedded NUL is data rather than the end of the
/// string.
pub fn put_string(s: &[u8]) -> Result<Vec<u8>, RsSerializeError> {
    if s.len() > u16::MAX as usize {
        return Err(RsSerializeError::StringTooLong);
    }
    let mut out = Vec::with_capacity(2 + s.len());
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s);
    Ok(out)
}

/// Read a length-prefixed string, returning it and how many bytes it used.
pub fn get_string(buf: &[u8]) -> Result<(Vec<u8>, usize), RsSerializeError> {
    if buf.len() < 2 {
        return Err(RsSerializeError::Truncated);
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return Err(RsSerializeError::Truncated);
    }
    Ok((buf[2..2 + len].to_vec(), 2 + len))
}

/// The nth matching key for a type, as `RsSerialiser` computes it.
///
/// Step 0 masks `0xFFFFFF00` (so the subtype is ignored), step 1 masks `0xFFFF0000` (so the type
/// is too), step 2 masks `0xFF000000` (so only the version remains). A serialiser registered at a
/// broader mask catches everything under it, which is why the lookup widens rather than matching
/// exactly.
pub fn match_key(type_id: u32, step: u32) -> u32 {
    match step {
        0 => type_id & 0xFFFF_FF00,
        1 => type_id & 0xFFFF_0000,
        _ => type_id & 0xFF00_0000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_round_trips() {
        let p = serialise_packet(0x00010002, b"payload").unwrap();
        let (h, body) = parse_packet(&p).unwrap();
        assert_eq!(h.type_id, 0x00010002);
        assert_eq!(h.size as usize, p.len());
        assert_eq!(body, b"payload");
    }
}
