//! The eD2K TCP frame: one byte of opcode, four bytes of little-endian length.
//!
//! ```text
//! opcode  1 byte
//! length  4 bytes, little-endian, NOT counting the 5-byte header
//! payload length bytes
//! ```
//!
//! The length is the payload only, which is the single most common off-by-five in
//! eD2K implementations. It is pinned here by the round-trip test and by a
//! by-hand vector.
//!
//! **Obfuscation note.** An obfuscated eD2K connection (eMule's `OP_EMULEPROT`
//! CryptLayer) wraps the same frames behind RC4 in both directions after a
//! negotiated handshake, so this module is the plaintext layer under it.

/// Header size: 1 byte opcode + 4 bytes length.
pub const HEADER_LEN: usize = 5;

/// A protocol family. The opcode byte's meaning depends on which one is in force,
/// and they are announced by the first packet of a connection or by context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// `PROTO_EDONKEY` — the original eDonkey2000 message set.
    Edonkey,
    /// `PROTO_EMULE` — eMule's extended set.
    Emule,
    /// `PROTO_EDONKEY_CS` / compression layer, and other per-connection sets.
    Other(u8),
}

/// One eD2K message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// The largest payload this crate will accept, to keep a hostile length from
/// allocating the process out of memory.
///
/// eMule's own limit for a single packet is far below this; the value here is a
/// safety bound, not a protocol maximum.
pub const MAX_PAYLOAD: usize = 32 * 1024 * 1024;

/// Parse one message from the front of `buf`.
///
/// Returns `Ok(Some((message, consumed)))` when a whole message is present,
/// `Ok(None)` when more bytes are needed, and `Err` when the frame cannot be
/// valid at all (a length above [`MAX_PAYLOAD`]).
pub fn parse(buf: &[u8]) -> Result<Option<(Message, usize)>, FrameError> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    let opcode = buf[0];
    let len = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(FrameError::LengthTooLarge(len));
    }
    let total = HEADER_LEN + len;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((
        Message { opcode, payload: buf[HEADER_LEN..total].to_vec() },
        total,
    )))
}

/// Parse every whole message in `buf`, returning the messages and the number of
/// bytes consumed. A trailing partial message is left unconsumed.
pub fn parse_all(buf: &[u8]) -> Result<(Vec<Message>, usize), FrameError> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some((m, used)) = parse(&buf[at..])? {
        out.push(m);
        at += used;
    }
    Ok((out, at))
}

/// Serialise a message.
pub fn encode(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.push(opcode);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// A length field above what this crate will accept.
    LengthTooLarge(usize),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::LengthTooLarge(n) => {
                write!(f, "frame length {n} exceeds the {MAX_PAYLOAD}-byte safety bound")
            }
        }
    }
}

impl std::error::Error for FrameError {}

// -- the opcodes this crate names, from eMule's Protocol.h ------------------
// Client-to-client (PROTO_EDONKEY).
pub mod op {
    pub const OP_LOGINREQUEST: u8 = 0x01;
    pub const OP_GETSERVERLIST: u8 = 0x14;
    pub const OP_OFFERFILES: u8 = 0x15;
    pub const OP_SEARCHREQUEST: u8 = 0x16;
    pub const OP_DISCONNECT: u8 = 0x18;
    pub const OP_GETSOURCES: u8 = 0x19;
    pub const OP_QUERY_MORE_RESULT: u8 = 0x21;
    pub const OP_GETSOURCES_OBFU: u8 = 0x23;
    pub const OP_FILEREQUEST: u8 = 0x58;
    pub const OP_FILEREQANSNOFIL: u8 = 0x59;
    pub const OP_END_OF_DOWNLOAD: u8 = 0x49;
    pub const OP_REQUESTPARTS: u8 = 0x47;
    pub const OP_SENDINGPART: u8 = 0x46;
    pub const OP_HASHREQUEST: u8 = 0x51;
    pub const OP_FILESTATUS: u8 = 0x50;
    // Server (<->) messages.
    pub const OP_LOGIN: u8 = 0x01;
    pub const OP_SERVERSTATUS: u8 = 0x34;
    pub const OP_FOUNDSOURCES: u8 = 0x42;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_length_counts_the_payload_only() {
        // A 3-byte payload: opcode, then 03 00 00 00, then the bytes.
        let bytes = encode(0x58, &[0xaa, 0xbb, 0xcc]);
        assert_eq!(bytes, vec![0x58, 3, 0, 0, 0, 0xaa, 0xbb, 0xcc]);
        assert_eq!(bytes.len(), HEADER_LEN + 3, "the header is not counted by the length");
    }

    #[test]
    fn an_empty_payload_is_a_valid_message() {
        let bytes = encode(0x18, &[]);
        assert_eq!(bytes.len(), HEADER_LEN);
        let (m, used) = parse(&bytes).unwrap().unwrap();
        assert_eq!(m.opcode, 0x18);
        assert!(m.payload.is_empty());
        assert_eq!(used, HEADER_LEN);
    }

    #[test]
    fn a_partial_header_needs_more_bytes_and_does_not_error() {
        assert_eq!(parse(&[]).unwrap(), None);
        assert_eq!(parse(&[0x58]).unwrap(), None);
        assert_eq!(parse(&[0x58, 3, 0, 0]).unwrap(), None, "4 of 5 header bytes");
    }

    #[test]
    fn a_partial_payload_needs_more_bytes() {
        let bytes = encode(0x58, &[1, 2, 3]);
        for cut in HEADER_LEN..bytes.len() {
            assert_eq!(parse(&bytes[..cut]).unwrap(), None, "cut at {cut}");
        }
        assert!(parse(&bytes).unwrap().is_some());
    }

    #[test]
    fn two_messages_back_to_back_both_parse() {
        let mut buf = encode(0x15, b"first");
        buf.extend_from_slice(&encode(0x16, b"second"));
        let (msgs, used) = parse_all(&buf).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].payload, b"first");
        assert_eq!(msgs[1].payload, b"second");
        assert_eq!(used, buf.len());
    }

    #[test]
    fn a_trailing_partial_message_is_left_unconsumed() {
        let mut buf = encode(0x15, b"whole");
        let partial = encode(0x16, b"incomplete");
        buf.extend_from_slice(&partial[..4]);
        let (msgs, used) = parse_all(&buf).unwrap();
        assert_eq!(msgs.len(), 1, "only the whole one");
        assert_eq!(used, HEADER_LEN + 5);
    }

    #[test]
    fn an_absurd_length_is_an_error_not_an_allocation() {
        // 0xFFFFFFFF payload length. A parser that trusted it would try to
        // reserve 4 GiB; this one refuses.
        let buf = [0x58, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(parse(&buf), Err(FrameError::LengthTooLarge(0xffff_ffff)));
    }

    #[test]
    fn a_message_at_the_safety_bound_is_accepted_and_one_above_is_not() {
        let mut buf = vec![0x58];
        buf.extend_from_slice(&(MAX_PAYLOAD as u32).to_le_bytes());
        // Do not allocate the payload: only the header decides.
        assert_eq!(parse(&buf).unwrap(), None, "header ok, payload missing");
        let mut buf = vec![0x58];
        buf.extend_from_slice(&((MAX_PAYLOAD + 1) as u32).to_le_bytes());
        assert!(matches!(parse(&buf), Err(FrameError::LengthTooLarge(_))));
    }

    #[test]
    fn every_opcode_round_trips() {
        for opcode in 0..=255u8 {
            let bytes = encode(opcode, b"x");
            let (m, _) = parse(&bytes).unwrap().unwrap();
            assert_eq!(m.opcode, opcode);
        }
    }
}
