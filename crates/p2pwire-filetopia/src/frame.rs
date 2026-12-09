//! Packet framing: where one Filetopia message ends and the next begins.
//!
//! A packet is a four-byte [`Header`](crate::header::Header) followed by exactly `len` body
//! bytes. The part worth getting right is what happens when the body has not all arrived:
//! the client `mark()`s before reading the header and `reset()`s when the rest is missing, so
//! a short buffer consumes **nothing**. A reader that eats the header would desynchronise the
//! stream on the first segmented packet.
//!
//! The body itself is still encrypted here — this module only finds its boundaries.

use crate::header::{Header, HeaderError, HeaderType, HEADER_LEN};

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
