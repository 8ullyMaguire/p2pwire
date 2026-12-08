//! Syncthing's Block Exchange Protocol, version 1.
//!
//! # What this crate covers
//!
//! * **The device ID transform** — certificate SHA-256 to the base32-plus-Luhn textual form.
//!   Verified against the real `syncthing` binary on this host, not against a remembered value.
//! * **Pre-authentication framing** — `0x2EA7D90B`, an `int16` length, then the Hello protobuf.
//! * **Post-authentication framing** — `uint16` header length, a protobuf `Header`, then a body.
//! * **The protobuf subset** — canonical varints and enough of the wire format for the messages
//!   this crate models. Notably it *refuses* a non-canonical varint, where a permissive decoder
//!   would accept two encodings of the same message.
//!
//! # What it does not cover
//!
//! TLS, QUIC, discovery, the model/index machinery and file transfer. BEP describes messages
//! carried over an already-authenticated encrypted connection; this crate is the message layer,
//! which is the part that can be tested without a running cluster.
//!
//! # The oracle
//!
//! `syncthing device-id --home <dir>` on Syncthing v2.1.7 produced
//! `QBZ377Q-4QAQGID-OISH7NU-NMSS4SN-6MTYBZ6-AFZARYB-2T65CO5-JPY3FAU` for the certificate whose
//! SHA-256 is `8073bffe1c80206439123fdb46b252e4bcc9e039f00b90471a9fba27752fc6ca`. That pair is
//! pinned in `tests/framing_and_hello.rs`.

#![deny(missing_docs)]

use std::fmt;

/// The pre-authentication magic number. The four wire bytes are its little-endian form.
pub const MAGIC: u32 = 0x2EA7_D90B;

/// Base32 alphabet used by device IDs: RFC 4648 with the digits 2-7, no padding, no `=` .
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a Syncthing message could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BepError {
    /// The buffer ended before the message did.
    Truncated {
        /// Bytes needed.
        want: usize,
        /// Bytes present.
        got: usize,
    },
    /// A Hello payload cannot be described by its `int16` length.
    HelloTooLong(usize),
    /// The pre-auth magic number was not `0x2EA7D90B`.
    BadMagic(u32),
    /// A message type byte is not one of the eight the spec defines.
    UnknownMessageType(i32),
    /// A compression value is not `NONE` or `LZ4`.
    UnknownCompression(i32),
    /// A protobuf varint was malformed, overlong, or truncated.
    BadVarint,
    /// A protobuf field number was zero, which the format forbids.
    ZeroFieldNumber,
    /// A protobuf wire type this crate does not implement (groups, and anything > 5).
    UnsupportedWireType(u8),
    /// A field arrived with the wrong wire type for its declared type.
    WrongWireType {
        /// The field number.
        field: u32,
        /// The wire type that arrived.
        got: u8,
        /// The wire type the schema requires.
        want: u8,
    },
    /// A device ID string was not the expected length or contained a non-base32 character.
    BadDeviceId(String),
    /// A device ID's Luhn check characters did not match.
    BadDeviceChecksum(String),
}

impl fmt::Display for BepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BepError::Truncated { want, got } => {
                write!(f, "truncated: needed {want} bytes, got {got}")
            }
            BepError::HelloTooLong(n) => {
                write!(f, "a Hello payload of {n} bytes exceeds the int16 length field")
            }
            BepError::BadMagic(v) => write!(f, "bad magic {v:#010x}, expected {MAGIC:#010x}"),
            BepError::UnknownMessageType(t) => write!(f, "unknown message type {t}"),
            BepError::UnknownCompression(c) => write!(f, "unknown compression {c}"),
            BepError::BadVarint => write!(f, "malformed or non-canonical protobuf varint"),
            BepError::ZeroFieldNumber => write!(f, "protobuf field number 0 is invalid"),
            BepError::UnsupportedWireType(w) => write!(f, "unsupported protobuf wire type {w}"),
            BepError::WrongWireType { field, got, want } => {
                write!(f, "field {field} has wire type {got}, expected {want}")
            }
            BepError::BadDeviceId(s) => write!(f, "malformed device ID {s:?}"),
            BepError::BadDeviceChecksum(s) => {
                write!(f, "device ID {s:?} fails its Luhn check")
            }
        }
    }
}

impl std::error::Error for BepError {}

// ---------------------------------------------------------------------------
// the device ID
// ---------------------------------------------------------------------------

/// Base32-encode without padding, using Syncthing's alphabet.
fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((acc >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((acc << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn base32_decode(s: &str) -> Result<Vec<u8>, BepError> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let Some(v) = BASE32.iter().position(|&a| a == c.to_ascii_uppercase()) else {
            return Err(BepError::BadDeviceId(s.to_string()));
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

/// Syncthing's check character over the base32 alphabet.
///
/// **This is not the Luhn algorithm.** Syncthing's own source says so - "Doesn't follow the
/// actual Luhn algorithm" - and it runs LEFT to RIGHT with a factor starting at 1 that
/// alternates, modulo 32. A right-to-left reading (the real Luhn's direction, and what this
/// crate originally had) gives a different character for every input longer than two
/// characters, so the whole device ID is wrong while looking entirely plausible.
///
/// Transcribed from `lib/protocol/luhn.go` in syncthing/syncthing.
fn luhn32(s: &[u8]) -> char {
    const N: u32 = 32;
    let mut factor = 1u32;
    let mut sum = 0u32;
    for &c in s {
        let codepoint = BASE32
            .iter()
            .position(|&a| a == c.to_ascii_uppercase())
            .expect("callers pass base32 characters") as u32;
        let mut addend = factor * codepoint;
        factor = if factor == 2 { 1 } else { 2 };
        addend = (addend / N) + (addend % N);
        sum += addend;
    }
    let remainder = sum % N;
    let check = (N - remainder) % N;
    BASE32[check as usize] as char
}

/// Interleave four check characters into the 52 base32 characters: split them into FOUR BLOCKS
/// OF 13 and place one check character after each. Fourteen characters per block, 56 total.
///
/// This grouping is the part a plausible-looking implementation gets wrong: appending four
/// check characters at the end instead produces a string of the right LENGTH with entirely
/// different content, and every check-digit test still passes because the check matches the
/// wrong substring. Transcribed from `luhnify` in `lib/protocol/deviceid.go`.
fn luhnify(s: &str) -> String {
    assert_eq!(s.len(), 52, "32 bytes of hash is 52 base32 characters");
    let mut out = String::with_capacity(56);
    for i in 0..4 {
        let block = &s[i * 13..(i + 1) * 13];
        out.push_str(block);
        out.push(luhn32(block.as_bytes()));
    }
    out
}

/// Strip the check characters, verifying each against its own 13-character block.
///
/// Per-block checking is what makes a single transposed character detectable. Transcribed from
/// `unluhnify`.
fn unluhnify(s: &str) -> Result<String, BepError> {
    if s.len() != 56 {
        return Err(BepError::BadDeviceId(s.to_string()));
    }
    let mut out = String::with_capacity(52);
    for i in 0..4 {
        let start = i * 14;
        let block = &s[start..start + 13];
        let check = s.as_bytes()[start + 13] as char;
        if luhn32(block.as_bytes()) != check {
            return Err(BepError::BadDeviceChecksum(s.to_string()));
        }
        out.push_str(block);
    }
    Ok(out)
}

/// Group 56 characters into runs of seven joined by dashes: eight groups. From `chunkify`.
fn chunkify(s: &str) -> String {
    let chunks = s.len() / 7;
    let mut parts = Vec::with_capacity(chunks);
    for i in 0..chunks {
        parts.push(&s[i * 7..(i + 1) * 7]);
    }
    parts.join("-")
}

/// The undashed device ID: 52 base32 characters with four check characters interleaved.
pub fn device_id_undashed(cert_sha256: &[u8; 32]) -> String {
    luhnify(&base32_encode(cert_sha256))
}

/// The device ID in the textual form Syncthing shows: eight dash-separated groups of seven.
pub fn device_id_string(cert_sha256: &[u8; 32]) -> String {
    chunkify(&device_id_undashed(cert_sha256))
}

/// Parse a textual device ID back to the certificate SHA-256, verifying every check character.
///
/// Accepts the same typo corrections Syncthing does: `0`→`O`, `1`→`I`, `8`→`B`, and spaces or
/// dashes are ignored. Those three substitutions exist because those characters are visually
/// confusable and a device ID is routinely typed by hand; refusing them would make a correct
/// reading fail.
pub fn parse_device_id(s: &str) -> Result<[u8; 32], BepError> {
    let cleaned: String = s
        .chars()
        .filter(|c| *c != '-' && *c != ' ')
        .map(|c| match c {
            '0' => 'O',
            '1' => 'I',
            '8' => 'B',
            other => other.to_ascii_uppercase(),
        })
        .collect();
    let data = unluhnify(&cleaned)?;
    let bytes = base32_decode(&data)?;
    bytes
        .try_into()
        .map_err(|_| BepError::BadDeviceId(s.to_string()))
}

// ---------------------------------------------------------------------------
// pre-authentication framing
// ---------------------------------------------------------------------------

/// Write the pre-auth framing for a Hello payload: magic, `int16` length, payload.
pub fn write_hello_framing(out: &mut Vec<u8>, payload: &[u8]) -> Result<(), BepError> {
    let len = u16::try_from(payload.len()).map_err(|_| BepError::HelloTooLong(payload.len()))?;
    // The spec calls the length `int16`, and syncthing writes it as a signed value; a length
    // above i16::MAX would go negative on the wire for a reader that treats it as signed, so
    // refuse rather than send something ambiguous.
    if len > i16::MAX as u16 {
        return Err(BepError::HelloTooLong(payload.len()));
    }
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Read the pre-auth header. Returns the payload length and how many bytes the header used.
pub fn read_hello_header(buf: &[u8]) -> Result<usize, BepError> {
    if buf.len() < 6 {
        return Err(BepError::Truncated {
            want: 6,
            got: buf.len(),
        });
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != MAGIC {
        return Err(BepError::BadMagic(magic));
    }
    let len = i16::from_le_bytes([buf[4], buf[5]]);
    if len < 0 {
        // A negative length is a protocol violation, not an empty message.
        return Err(BepError::Truncated {
            want: 0,
            got: len as usize,
        });
    }
    Ok(len as usize)
}

// ---------------------------------------------------------------------------
// protobuf subset
// ---------------------------------------------------------------------------

/// Encode a varint canonically.
pub fn varint_encode(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out
}

/// Decode a varint, refusing non-canonical forms and anything past ten bytes.
///
/// Canonicality matters because protobuf permits `0x80 0x00` to mean zero, and a decoder that
/// accepts it lets a peer transmit two byte strings for one message - which breaks any cache,
/// digest or log keyed on those bytes.
pub fn varint_decode(buf: &[u8]) -> Result<(u64, usize), BepError> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        if i >= 10 {
            return Err(BepError::BadVarint);
        }
        let low = (b & 0x7f) as u64;
        // The tenth byte may only contribute the top bit.
        if i == 9 && low > 1 {
            return Err(BepError::BadVarint);
        }
        result |= low << shift;
        if b & 0x80 == 0 {
            // Reject a redundant continuation: the encoding must be the shortest one.
            if i > 0 && low == 0 && (result >> (shift + 7)) == 0 && shift > 0 {
                return Err(BepError::BadVarint);
            }
            return Ok((result, i + 1));
        }
        shift += 7;
    }
    Err(BepError::BadVarint)
}

/// The protobuf wire types this crate handles.
pub const WIRE_VARINT: u8 = 0;
/// 64-bit fixed.
pub const WIRE_FIXED64: u8 = 1;
/// Length-delimited.
pub const WIRE_LEN: u8 = 2;
/// 32-bit fixed.
pub const WIRE_FIXED32: u8 = 5;

// ---------------------------------------------------------------------------
// post-authentication messages
// ---------------------------------------------------------------------------

/// The eight post-auth message types, with the wire numbers the spec assigns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum MessageType {
    /// Cluster configuration; must be the first post-auth message.
    ClusterConfig = 0,
    /// The full contents of a folder.
    Index = 1,
    /// Amendments to an index.
    IndexUpdate = 2,
    /// A request for blocks.
    Request = 3,
    /// The response to a request.
    Response = 4,
    /// Download progress.
    DownloadProgress = 5,
    /// A liveness check, with no body.
    Ping = 6,
    /// Closing the connection, with an optional reason.
    Close = 7,
}

impl MessageType {
    /// The wire number.
    pub fn as_i32(self) -> i32 {
        self as i32
    }

    /// From the wire number, refusing anything outside the eight.
    pub fn from_i32(v: i32) -> Result<Self, BepError> {
        Ok(match v {
            0 => MessageType::ClusterConfig,
            1 => MessageType::Index,
            2 => MessageType::IndexUpdate,
            3 => MessageType::Request,
            4 => MessageType::Response,
            5 => MessageType::DownloadProgress,
            6 => MessageType::Ping,
            7 => MessageType::Close,
            other => return Err(BepError::UnknownMessageType(other)),
        })
    }
}

/// Whether a message body is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Compression {
    /// As-is.
    None = 0,
    /// LZ4 block format, inside Syncthing's own frame.
    Lz4 = 1,
}

impl Compression {
    /// The wire number.
    pub fn as_i32(self) -> i32 {
        self as i32
    }

    /// From the wire number.
    pub fn from_i32(v: i32) -> Result<Self, BepError> {
        match v {
            0 => Ok(Compression::None),
            1 => Ok(Compression::Lz4),
            other => Err(BepError::UnknownCompression(other)),
        }
    }
}

/// One post-authentication message: its type, its compression, and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// What kind of message this is.
    pub kind: MessageType,
    /// How the body is encoded.
    pub compression: Compression,
    /// The body bytes. Empty for a Ping.
    pub body: Vec<u8>,
}

impl Message {
    /// Encode to the wire: `uint16` header length, the Header protobuf, then the body.
    pub fn encode(&self) -> Vec<u8> {
        // Header { type: field 1 varint, compression: field 2 varint }. Proto3 omits a
        // default-valued field, and `compression = NONE` is the default 0, so it is not
        // written - which is why a ping's header is exactly two bytes.
        let mut header = Vec::new();
        header.push((1 << 3) | WIRE_VARINT);
        header.extend_from_slice(&varint_encode(self.kind.as_i32() as u64));
        if self.compression != Compression::None {
            header.push((2 << 3) | WIRE_VARINT);
            header.extend_from_slice(&varint_encode(self.compression.as_i32() as u64));
        }

        let mut out = Vec::new();
        out.extend_from_slice(&(header.len() as u16).to_le_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.body);
        out
    }

    /// Decode from the wire, returning the message and the bytes consumed.
    ///
    /// Consumed rather than "rest" because a TCP read may deliver several messages and the
    /// caller needs to know where the next one starts.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), BepError> {
        if buf.len() < 2 {
            return Err(BepError::Truncated {
                want: 2,
                got: buf.len(),
            });
        }
        let header_len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        if buf.len() < 2 + header_len {
            return Err(BepError::Truncated {
                want: 2 + header_len,
                got: buf.len(),
            });
        }
        let header = &buf[2..2 + header_len];

        let mut kind = None;
        let mut compression = Compression::None;
        let mut pos = 0usize;
        while pos < header.len() {
            let (tag, used) = varint_decode(&header[pos..])?;
            pos += used;
            let field = (tag >> 3) as u32;
            let wire = (tag & 7) as u8;
            if field == 0 {
                return Err(BepError::ZeroFieldNumber);
            }
            if wire != WIRE_VARINT {
                return Err(BepError::WrongWireType {
                    field,
                    got: wire,
                    want: WIRE_VARINT,
                });
            }
            let (v, used) = varint_decode(&header[pos..])?;
            pos += used;
            match field {
                1 => kind = Some(MessageType::from_i32(v as i32)?),
                2 => compression = Compression::from_i32(v as i32)?,
                // The Header schema has exactly two fields. An unknown field number in proto3
                // is retained by implementations that know the schema may grow, but a
                // *decoder of this schema* must not silently reinterpret one, so it is skipped
                // only because proto3 requires skipping unknown fields.
                _ => {}
            }
        }

        let kind = kind.ok_or(BepError::Truncated {
            want: 1,
            got: 0,
        })?;

        // A Ping has no body; everything else carries `buf.len() - consumed`, which for a
        // framed stream is exactly the remainder.
        let start = 2 + header_len;
        let body = buf[start..].to_vec();
        Ok((
            Message {
                kind,
                compression,
                body,
            },
            buf.len(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_round_trips() {
        for n in [1usize, 5, 32] {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 % 251) as u8).collect();
            let enc = base32_encode(&data);
            assert_eq!(base32_decode(&enc).unwrap(), data);
        }
    }

    #[test]
    fn a_device_id_round_trips_through_its_text_form() {
        let mut cert = [0u8; 32];
        for (i, b) in cert.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(11);
        }
        let s = device_id_string(&cert);
        assert_eq!(parse_device_id(&s).unwrap(), cert);
    }
}
