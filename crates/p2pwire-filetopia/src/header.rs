//! The four-byte header every Filetopia packet begins with.
//!
//! ```text
//! wire[0..4] = FastCrypt1([PROTOCOL_REVISION, type, len_lo, len_hi], password, 4)
//! ```
//!
//! Under the default password the key is longer than the message, so `j` never wraps and the
//! header's "encryption" is a **fixed XOR pad** (`00 2f cb 22`) identical for every packet —
//! see `fastcrypt::keystream`. The first byte is not even transformed: it carries the protocol
//! revision in the clear, and the decoder never reads it back.

use crate::fastcrypt::{decrypt1, encrypt1, FastCryptError};

/// `Header.HEADER_LENGTH`.
pub const HEADER_LEN: usize = 4;

/// `Header.PROTOCOL_REVISION` — written as a literal on every packet, checked on none.
pub const PROTOCOL_REVISION: u8 = 4;

/// The password `Header(int, int)` passes to `Encrypt1`.
pub const DEFAULT_PASSWORD: &[u8] = b"freqhead";

/// `Header.HT_*` — the six packet types the client names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderType {
    Text = 181,
    Request = 182,
    Group = 183,
    Buffer = 184,
    BufComp = 185,
    ReqSmall = 186,
}

impl HeaderType {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            181 => HeaderType::Text,
            182 => HeaderType::Request,
            183 => HeaderType::Group,
            184 => HeaderType::Buffer,
            185 => HeaderType::BufComp,
            186 => HeaderType::ReqSmall,
            _ => return None,
        })
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Why a header could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// Fewer than [`HEADER_LEN`] bytes were supplied. The client reads a full four bytes with
    /// no length check of its own.
    ShortHeader { got: usize },
    /// `h[1]` named a type the client does not declare.
    UnknownType { got: u8 },
    /// The password was empty.
    Cipher(FastCryptError),
}

impl From<FastCryptError> for HeaderError {
    fn from(e: FastCryptError) -> Self {
        HeaderError::Cipher(e)
    }
}

impl core::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HeaderError::ShortHeader { got } => {
                write!(f, "a Filetopia header is {HEADER_LEN} bytes, got {got}")
            }
            HeaderError::UnknownType { got } => write!(f, "no FILEtopia header type {got}"),
            HeaderError::Cipher(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HeaderError {}

/// A decoded Filetopia packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: HeaderType,
    /// The body length. The four header bytes are **not** included.
    pub len: u16,
}

impl Header {
    /// Encode under the default password.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        self.encode_with(DEFAULT_PASSWORD).expect("the default password is not empty")
    }

    /// Encode under an arbitrary password. `Header(int, int, String)`.
    pub fn encode_with(&self, password: &[u8]) -> Result<[u8; HEADER_LEN], HeaderError> {
        let plain = [
            PROTOCOL_REVISION,
            self.kind.as_u8(),
            (self.len & 0xff) as u8,
            (self.len >> 8) as u8,
        ];
        let enc = encrypt1(&plain, password)?;
        let mut out = [0u8; HEADER_LEN];
        out.copy_from_slice(&enc);
        Ok(out)
    }

    /// Decode under the default password.
    pub fn decode(bytes: &[u8]) -> Result<Self, HeaderError> {
        Self::decode_with(bytes, DEFAULT_PASSWORD)
    }

    /// Decode under an arbitrary password. `decodeHeader(byte[], String)`.
    pub fn decode_with(bytes: &[u8], password: &[u8]) -> Result<Self, HeaderError> {
        if bytes.len() < HEADER_LEN {
            return Err(HeaderError::ShortHeader { got: bytes.len() });
        }
        let h = decrypt1(&bytes[..HEADER_LEN], password)?;
        // Byte 0 is deliberately not inspected: the client never reads it.
        let kind = HeaderType::from_u8(h[1]).ok_or(HeaderError::UnknownType { got: h[1] })?;
        let len = u16::from_le_bytes([h[2], h[3]]);
        Ok(Header { kind, len })
    }

    /// Bytes on the wire for this packet: the four-byte header plus the body.
    pub fn wire_len(&self) -> usize {
        HEADER_LEN + self.len as usize
    }

    /// Same as [`Header::wire_len`], named for the other natural reading.
    pub fn total_len(&self) -> usize {
        self.wire_len()
    }

    /// Whether the decoder validates `PROTOCOL_REVISION`. It does not; this exists so a caller
    /// cannot assume otherwise, and so the omission is a documented fact rather than a gap.
    pub fn checks_revision() -> bool {
        false
    }
}
