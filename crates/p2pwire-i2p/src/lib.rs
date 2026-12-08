//! I2P's I2NP: message headers in three formats, message types, and the tunnel carriers.
//!
//! I2P is a garlic-routed anonymising network. Its file-sharing traffic - I2PSnark torrents, and
//! the network database's RouterInfo and LeaseSet stores - all travels as I2NP messages, so this
//! is the layer a client on I2P has to speak.
//!
//! # Why the header is the interesting part
//!
//! The same logical header has **three wire formats**, and the difference is not cosmetic:
//!
//! | format | length | expiration | size | checksum |
//! |---|---|---|---|---|
//! | standard (TCP, and inside carriers) | 16 | 8 bytes, **milliseconds** | 2 bytes | 1 byte |
//! | short SSU (obsolete) | 5 | 4 bytes, **seconds** | - | - |
//! | short NTCP2 / SSU2 / ECIES | 9 | 4 bytes, **seconds** | - | - |
//!
//! The two units are the trap. A parser that conflates them is wrong by a factor of a thousand in
//! one direction, and past 2106 in the other (the spec says so: the short expiration "is unsigned
//! and will wrap around on Feb. 7, 2106").
//!
//! # Endianness
//!
//! Everything is big-endian: common-structures defines Integer as "1 to 8 bytes in network byte
//! order (big endian)". That is worth stating because several other crates in this workspace are
//! little-endian, and the mismatch is invisible in a round-trip test.
//!
//! # Not implemented, and recorded as such
//!
//! The bodies of DatabaseStore, DatabaseLookup, DatabaseSearchReply, DeliveryStatus, Garlic and
//! the four tunnel-build messages; the tunnel message layer's own delivery instructions (which
//! are a *different* format from garlic cloves' - the spec warns about exactly that); and every
//! transport (NTCP2, SSU2). This crate is the header, the type table, the checksum, and the two
//! carriers whose framing is fully specified in the I2NP document.
//!
//! Sources: <https://i2p.net/spec/i2np> and
//! <https://i2p.net/en/docs/specs/common-structures/>.

#![deny(missing_docs)]

use std::fmt;

/// The standard header's length: type(1) + id(4) + expiration(8) + size(2) + checksum(1).
pub const I2NP_HEADER_LEN: usize = 16;

/// The short SSU header's length: type(1) + seconds(4).
pub const SHORT_SSU_HEADER_LEN: usize = 5;

/// The short NTCP2/SSU2 header's length: type(1) + id(4) + seconds(4).
pub const SHORT_NTCP2_HEADER_LEN: usize = 9;

/// A TunnelData message's payload is fixed at this many bytes.
pub const TUNNEL_DATA_LEN: usize = 1024;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why an I2NP structure could not be read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I2npError {
    /// The buffer is shorter than the chosen header format.
    HeaderTooShort,
    /// A header carrying `size`/`checksum` was asked to be written in a short format, or the
    /// reverse.
    FormatMismatch,
    /// A header whose expiration is in milliseconds cannot be written in a format that stores
    /// seconds, or the reverse.
    ExpirationUnitMismatch,
    /// A payload's first-byte SHA-256 did not match the header's checksum.
    ChecksumMismatch,
    /// A declared length disagreed with the bytes present.
    LengthMismatch,
    /// A tunnel id was zero, which the spec forbids.
    ZeroTunnelId,
    /// A TunnelData payload was not exactly 1024 bytes.
    BadTunnelDataLength(usize),
}

impl fmt::Display for I2npError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            I2npError::HeaderTooShort => f.write_str("the buffer is shorter than this header format"),
            I2npError::FormatMismatch => {
                f.write_str("the header's fields do not match the format it was asked to write")
            }
            I2npError::ExpirationUnitMismatch => f.write_str(
                "the standard header stores milliseconds and the short formats store seconds; \
                 they cannot be written as each other",
            ),
            I2npError::ChecksumMismatch => {
                f.write_str("the payload's SHA-256 first byte does not match the checksum")
            }
            I2npError::LengthMismatch => {
                f.write_str("a declared length disagrees with the bytes present")
            }
            I2npError::ZeroTunnelId => f.write_str("a tunnel id must be nonzero"),
            I2npError::BadTunnelDataLength(n) => {
                write!(f, "TunnelData's payload is fixed at 1024 bytes, not {n}")
            }
        }
    }
}

impl std::error::Error for I2npError {}

// ---------------------------------------------------------------------------
// message types
// ---------------------------------------------------------------------------

/// The I2NP message types, from the spec's table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// 0, reserved.
    Reserved,
    /// 1.
    DatabaseStore,
    /// 2.
    DatabaseLookup,
    /// 3.
    DatabaseSearchReply,
    /// 10.
    DeliveryStatus,
    /// 11.
    Garlic,
    /// 18.
    TunnelData,
    /// 19.
    TunnelGateway,
    /// 20.
    Data,
    /// 21, deprecated.
    TunnelBuild,
    /// 22, deprecated.
    TunnelBuildReply,
    /// 23.
    VariableTunnelBuild,
    /// 24.
    VariableTunnelBuildReply,
    /// 25.
    ShortTunnelBuild,
    /// 26.
    OutboundTunnelBuildReply,
    /// 224-254, reserved for experimental messages.
    Experimental,
    /// 255, reserved for future expansion.
    FutureExpansion,
    /// Any other number: a code point the spec's table does not assign.
    Unassigned(u8),
}

impl MessageType {
    /// The byte this message type is on the wire.
    pub fn to_u8(self) -> u8 {
        match self {
            MessageType::Reserved => 0,
            MessageType::DatabaseStore => 1,
            MessageType::DatabaseLookup => 2,
            MessageType::DatabaseSearchReply => 3,
            MessageType::DeliveryStatus => 10,
            MessageType::Garlic => 11,
            MessageType::TunnelData => 18,
            MessageType::TunnelGateway => 19,
            MessageType::Data => 20,
            MessageType::TunnelBuild => 21,
            MessageType::TunnelBuildReply => 22,
            MessageType::VariableTunnelBuild => 23,
            MessageType::VariableTunnelBuildReply => 24,
            MessageType::ShortTunnelBuild => 25,
            MessageType::OutboundTunnelBuildReply => 26,
            MessageType::Experimental => 224,
            MessageType::FutureExpansion => 255,
            MessageType::Unassigned(n) => n,
        }
    }

    /// Read a message type from its byte.
    ///
    /// 224-254 is a **range**, and the spec assigns no names inside it: reporting it as
    /// [`MessageType::Experimental`] is the honest reading, and reporting a specific name there
    /// would refuse a legal experimental message.
    pub fn from_u8(b: u8) -> MessageType {
        match b {
            0 => MessageType::Reserved,
            1 => MessageType::DatabaseStore,
            2 => MessageType::DatabaseLookup,
            3 => MessageType::DatabaseSearchReply,
            10 => MessageType::DeliveryStatus,
            11 => MessageType::Garlic,
            18 => MessageType::TunnelData,
            19 => MessageType::TunnelGateway,
            20 => MessageType::Data,
            21 => MessageType::TunnelBuild,
            22 => MessageType::TunnelBuildReply,
            23 => MessageType::VariableTunnelBuild,
            24 => MessageType::VariableTunnelBuildReply,
            25 => MessageType::ShortTunnelBuild,
            26 => MessageType::OutboundTunnelBuildReply,
            224..=254 => MessageType::Experimental,
            255 => MessageType::FutureExpansion,
            other => MessageType::Unassigned(other),
        }
    }
}

// ---------------------------------------------------------------------------
// headers
// ---------------------------------------------------------------------------

/// Which of the three wire formats a header is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderFormat {
    /// 16 bytes, milliseconds, with a size and a checksum.
    Standard,
    /// 5 bytes, seconds, no message id. Obsolete, but legal.
    ShortSsu,
    /// 9 bytes, seconds, with a message id.
    ShortNtcp2,
}

impl HeaderFormat {
    /// How many bytes this format occupies.
    #[allow(clippy::len_without_is_empty)] // a header format is never "empty"; there is no such value
    pub fn len(self) -> usize {
        match self {
            HeaderFormat::Standard => I2NP_HEADER_LEN,
            HeaderFormat::ShortSsu => SHORT_SSU_HEADER_LEN,
            HeaderFormat::ShortNtcp2 => SHORT_NTCP2_HEADER_LEN,
        }
    }

    /// Whether this format stores an expiration in seconds.
    pub fn seconds(self) -> bool {
        !matches!(self, HeaderFormat::Standard)
    }

    /// Whether this format carries a size and a checksum.
    pub fn carries_size_and_checksum(self) -> bool {
        matches!(self, HeaderFormat::Standard)
    }
}

/// A parsed I2NP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The message type.
    pub msg_type: MessageType,
    /// The message id. Always present, but on the wire the SSU short format omits it, in which
    /// case this is 0 and `has_message_id` is false.
    pub message_id: u32,
    /// Whether the buffer actually carried a message id.
    pub has_message_id: bool,
    /// The expiration, in the unit the format uses - see [`Header::expiration_is_seconds`].
    pub expiration: u64,
    /// Whether `expiration` is seconds (short formats) or milliseconds (standard).
    pub expiration_is_seconds: bool,
    /// The payload length, in the standard format only.
    pub size: Option<u16>,
    /// The payload's truncated SHA-256, in the standard format only.
    pub checksum: Option<u8>,
}

impl Header {
    /// This header with a different type, for tests and for rewriting a message.
    pub fn with_type(mut self, t: MessageType) -> Self {
        self.msg_type = t;
        self
    }

    /// The expiration as milliseconds, converting from seconds where the format stores them.
    ///
    /// Load-bearing: comparing an expiration from a short header against one from a standard
    /// header without this conversion is a factor-of-1000 error.
    pub fn expiration_millis(&self) -> u64 {
        if self.expiration_is_seconds {
            self.expiration.saturating_mul(1000)
        } else {
            self.expiration
        }
    }
}

/// Parse a header in the given format.
pub fn parse_header(buf: &[u8], format: HeaderFormat) -> Result<Header, I2npError> {
    if buf.len() < format.len() {
        return Err(I2npError::HeaderTooShort);
    }
    let msg_type = MessageType::from_u8(buf[0]);
    match format {
        HeaderFormat::Standard => Ok(Header {
            msg_type,
            message_id: u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
            has_message_id: true,
            expiration: u64::from_be_bytes([
                buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11], buf[12],
            ]),
            expiration_is_seconds: false,
            size: Some(u16::from_be_bytes([buf[13], buf[14]])),
            checksum: Some(buf[15]),
        }),
        HeaderFormat::ShortNtcp2 => Ok(Header {
            msg_type,
            message_id: u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
            has_message_id: true,
            expiration: u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) as u64,
            expiration_is_seconds: true,
            size: None,
            checksum: None,
        }),
        HeaderFormat::ShortSsu => Ok(Header {
            msg_type,
            message_id: 0,
            has_message_id: false,
            expiration: u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as u64,
            expiration_is_seconds: true,
            size: None,
            checksum: None,
        }),
    }
}

/// Write a header in the format its fields imply.
///
/// The format is derived, not guessed: a header with a size and checksum is standard, one without
/// is short - but SSU and NTCP2 short differ only in whether a message id is present, so
/// [`write_header_as`] is the unambiguous form.
pub fn write_header(h: &Header) -> Result<Vec<u8>, I2npError> {
    let format = if h.size.is_some() || h.checksum.is_some() {
        HeaderFormat::Standard
    } else if h.has_message_id {
        HeaderFormat::ShortNtcp2
    } else {
        HeaderFormat::ShortSsu
    };
    write_header_as(h, format)
}

/// Write a header in an explicitly chosen format, refusing a header whose fields do not fit it.
pub fn write_header_as(h: &Header, format: HeaderFormat) -> Result<Vec<u8>, I2npError> {
    if h.expiration_is_seconds != format.seconds() {
        return Err(I2npError::ExpirationUnitMismatch);
    }
    if format.carries_size_and_checksum() != (h.size.is_some() && h.checksum.is_some()) {
        return Err(I2npError::FormatMismatch);
    }
    let mut out = Vec::with_capacity(format.len());
    out.push(h.msg_type.to_u8());
    match format {
        HeaderFormat::Standard => {
            out.extend_from_slice(&h.message_id.to_be_bytes());
            out.extend_from_slice(&h.expiration.to_be_bytes());
            out.extend_from_slice(&h.size.unwrap_or(0).to_be_bytes());
            out.push(h.checksum.unwrap_or(0));
        }
        HeaderFormat::ShortNtcp2 => {
            out.extend_from_slice(&h.message_id.to_be_bytes());
            out.extend_from_slice(&(h.expiration as u32).to_be_bytes());
        }
        HeaderFormat::ShortSsu => {
            out.extend_from_slice(&(h.expiration as u32).to_be_bytes());
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// the checksum
// ---------------------------------------------------------------------------

use sha2::{Digest, Sha256};

/// The payload checksum: SHA-256's first byte.
pub fn checksum(payload: &[u8]) -> u8 {
    Sha256::digest(payload)[0]
}

/// Does `payload` hash to `expected`?
pub fn verify_checksum(payload: &[u8], expected: u8) -> bool {
    checksum(payload) == expected
}

/// Require the checksum to match, reporting a typed error if it does not.
pub fn require_checksum(payload: &[u8], expected: u8) -> Result<(), I2npError> {
    if verify_checksum(payload, expected) {
        Ok(())
    } else {
        Err(I2npError::ChecksumMismatch)
    }
}

// ---------------------------------------------------------------------------
// the two fully-specified carriers
// ---------------------------------------------------------------------------

/// A TunnelData message: a tunnel id and a fixed 1024-byte payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelData<'a> {
    /// The tunnel this is directed at; nonzero.
    pub tunnel_id: u32,
    /// Exactly [`TUNNEL_DATA_LEN`] bytes.
    pub data: &'a [u8],
}

impl<'a> TunnelData<'a> {
    /// Parse the body, given the tunnel id from the enclosing context.
    pub fn parse(data: &'a [u8], tunnel_id: u32) -> Result<Self, I2npError> {
        if tunnel_id == 0 {
            return Err(I2npError::ZeroTunnelId);
        }
        if data.len() != TUNNEL_DATA_LEN {
            return Err(I2npError::BadTunnelDataLength(data.len()));
        }
        Ok(TunnelData { tunnel_id, data })
    }
}

/// A TunnelGateway message: a tunnel id, a 16-bit length, and an I2NP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelGateway<'a> {
    /// The tunnel this enters.
    pub tunnel_id: u32,
    /// The declared payload length.
    pub length: u16,
    /// The payload, which is an I2NP message with a standard 16-byte header.
    pub payload: &'a [u8],
}

impl<'a> TunnelGateway<'a> {
    /// Parse a TunnelGateway body: `tunnel_id(4) length(2) payload(length)`.
    pub fn parse(buf: &'a [u8]) -> Result<Self, I2npError> {
        if buf.len() < 6 {
            return Err(I2npError::HeaderTooShort);
        }
        let tunnel_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if tunnel_id == 0 {
            return Err(I2npError::ZeroTunnelId);
        }
        let length = u16::from_be_bytes([buf[4], buf[5]]);
        let payload = &buf[6..];
        if payload.len() != length as usize {
            return Err(I2npError::LengthMismatch);
        }
        Ok(TunnelGateway {
            tunnel_id,
            length,
            payload,
        })
    }

    /// Encode back to bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + self.payload.len());
        out.extend_from_slice(&self.tunnel_id.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(self.payload);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_standard_header_round_trips() {
        let h = Header {
            msg_type: MessageType::Data,
            message_id: 5,
            has_message_id: true,
            expiration: 1_700_000_000_000,
            expiration_is_seconds: false,
            size: Some(10),
            checksum: Some(1),
        };
        let b = write_header(&h).unwrap();
        assert_eq!(parse_header(&b, HeaderFormat::Standard).unwrap(), h);
    }
}
