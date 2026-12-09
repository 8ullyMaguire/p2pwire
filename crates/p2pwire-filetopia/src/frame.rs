//! Packet framing: where one Filetopia message ends and the next begins.
//!
//! A packet is a four-byte [`Header`](crate::header::Header) followed by exactly `len` body
//! bytes. The part worth getting right is what happens when the body has not all arrived:
//! the client `mark()`s before reading the header and `reset()`s when the rest is missing, so
//! a short buffer consumes **nothing**. A reader that eats the header would desynchronise the
//! stream on the first segmented packet.
//!
//! The body itself is still encrypted here — this module only finds its boundaries.

use crate::fastcrypt::{decrypt_body, encrypt_body, FastCryptError};
use crate::header::{Header, HeaderError, HeaderType, HEADER_LEN};
use crate::zlib::{inflate, ZlibError};

/// One framed packet, borrowing its body from the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub kind: HeaderType,
    /// The declared body length.
    pub len: u16,
    /// The body bytes, still encrypted.
    pub body: &'a [u8],
}

/// Why a packet could not be framed or built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The header could not be read.
    Header(HeaderError),
    /// The body cannot be represented in the header's 16-bit length field.
    BodyTooLarge { len: usize },
    /// The body cipher refused to run.
    Cipher(FastCryptError),
}

impl From<HeaderError> for FrameError {
    fn from(e: HeaderError) -> Self {
        FrameError::Header(e)
    }
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::Header(e) => write!(f, "{e}"),
            FrameError::BodyTooLarge { len } => write!(
                f,
                "a Filetopia body is at most {}, got {len}",
                u16::MAX
            ),
            FrameError::Cipher(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Whether the client inflates a body of this type.
///
/// `nextPacket` ends with `if (type == 186) return out; return Zlib.decompress(out);` — so
/// `HT_REQSMALL` is the one channel that travels **uncompressed** and every other type must
/// arrive deflated. A sender that skips compression on a Text packet produces a stream the
/// client cannot read.
pub fn body_is_compressed(kind: HeaderType) -> bool {
    !matches!(kind, HeaderType::ReqSmall)
}

/// Split one packet off the front of `buf`.
///
/// Returns `Ok(None)` when the buffer does not yet hold a whole packet, and in that case
/// **nothing may be consumed** — the caller will call again as more bytes arrive. The returned
/// count is the number of bytes the packet occupied, header included.
pub fn split(buf: &[u8]) -> Result<Option<(Frame<'_>, usize)>, FrameError> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    let header = Header::decode(&buf[..HEADER_LEN])?;
    let total = HEADER_LEN + header.len as usize;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((
        Frame {
            kind: header.kind,
            len: header.len,
            body: &buf[HEADER_LEN..total],
        },
        total,
    )))
}

/// Build the wire form of one packet: header, then `body`.
///
/// The body is placed as given, so `body_is_compressed` and any encryption are the caller's
/// responsibility — see the crate docs for what is and is not covered yet.
pub fn encode(kind: HeaderType, body: &[u8]) -> Result<Vec<u8>, FrameError> {
    let len = u16::try_from(body.len()).map_err(|_| FrameError::BodyTooLarge { len: body.len() })?;
    let header = Header { kind, len };
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(body);
    Ok(out)
}

/// A packet after the full read path: framed, decrypted, and inflated if its type carries
/// compressed data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: HeaderType,
    /// The plaintext body.
    pub body: Vec<u8>,
}

/// Why a packet could not be read.
#[derive(Debug)]
pub enum ReadError {
    /// The framing layer refused it.
    Frame(FrameError),
    /// The body cipher refused it.
    Cipher(FastCryptError),
    /// The body was not a valid zlib stream, though its type says it must be.
    Compressed(ZlibError),
}

impl core::fmt::Display for ReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReadError::Frame(e) => write!(f, "{e}"),
            ReadError::Cipher(e) => write!(f, "{e}"),
            ReadError::Compressed(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ReadError {}

impl From<FrameError> for ReadError {
    fn from(e: FrameError) -> Self {
        ReadError::Frame(e)
    }
}

impl From<FastCryptError> for ReadError {
    fn from(e: FastCryptError) -> Self {
        ReadError::Cipher(e)
    }
}

impl From<ZlibError> for ReadError {
    fn from(e: ZlibError) -> Self {
        ReadError::Compressed(e)
    }
}

/// Read one packet the way `P2PPacketReader.nextPacket` does: frame it, decrypt the body under
/// `session_key`, then inflate it unless the type is [`HeaderType::ReqSmall`].
///
/// Returns `Ok(None)` when the buffer does not hold a whole packet, and consumes nothing.
pub fn read(buf: &[u8], session_key: &[u8]) -> Result<Option<(Message, usize)>, ReadError> {
    let Some((frame, used)) = split(buf)? else {
        return Ok(None);
    };
    let plain = decrypt_body(frame.body, session_key)?;
    let body = if body_is_compressed(frame.kind) {
        inflate(&plain)?
    } else {
        plain
    };
    Ok(Some((Message { kind: frame.kind, body }, used)))
}

/// Build the wire form of one packet: header, then `body` enciphered under `session_key`.
///
/// `body` must already be in wire form — deflated when [`body_is_compressed`] holds — because
/// that is what `P2PPacketWriter` hands to its cipher after it compresses.
pub fn frame(kind: HeaderType, body: &[u8], session_key: &[u8]) -> Result<Vec<u8>, FrameError> {
    let ciphertext = encrypt_body(body, session_key).map_err(FrameError::Cipher)?;
    encode(kind, &ciphertext)
}
