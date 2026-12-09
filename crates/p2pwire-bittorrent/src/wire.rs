//! The peer wire protocol: the handshake, and the length-prefixed message framing
//! from BEP 3.
//!
//! ```text
//! handshake   19 "BitTorrent protocol" 8 reserved 20 info_hash 20 peer_id
//!            68 bytes exactly, no length prefix, sent first in both directions
//!
//! message     4-byte big-endian length, then 1 type byte, then the payload
//!             length 0 is a keep-alive and has NO type byte
//! ```
//!
//! Two rules here are the ones that break first attempts:
//!
//! * the handshake is **not** length-prefixed — it is a fixed 68 bytes, and a parser
//!   that reads a length first consumes the `19` and desynchronises;
//! * a zero length is a **keep-alive**, so a parser that always reads a type byte
//!   consumes the next message's length as a type.
//!
//! The reserved field is not opaque: its bits are what a peer advertises support
//! for (BEP 10 extensions, DHT, fast extension). [`Reserved`] models the ones this
//! crate names, and leaves the rest addressable by bit.

#![allow(clippy::len_without_is_empty)]

/// The protocol string every BitTorrent peer sends, prefixed with its length.
pub const PROTOCOL: &[u8] = b"BitTorrent protocol";

/// Length of the handshake: 1 + 19 + 8 + 20 + 20.
pub const HANDSHAKE_LEN: usize = 68;

/// Every peer-wire message type from BEP 3, plus the ones BEP 6/10 add that this
/// crate names.
pub mod msg {
    /// No payload; the peer has nothing to send.
    pub const KEEP_ALIVE: u8 = 0xff;
    pub const CHOKE: u8 = 0;
    pub const UNCHOKE: u8 = 1;
    pub const INTERESTED: u8 = 2;
    pub const NOT_INTERESTED: u8 = 3;
    pub const HAVE: u8 = 4;
    pub const BITFIELD: u8 = 5;
    pub const REQUEST: u8 = 6;
    pub const PIECE: u8 = 7;
    pub const CANCEL: u8 = 8;
    /// BEP 6, fast extension.
    pub const PORT: u8 = 9;
    /// BEP 10, extension protocol.
    pub const EXTENDED: u8 = 20;
}

/// The 8 reserved bytes, viewed as the extension bits a peer sets.
///
/// The field is a bitfield, not a magic number: reading it as opaque bytes makes a
/// client unable to tell whether the peer will answer an extension handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reserved(pub [u8; 8]);

impl Reserved {
    /// A peer that advertises nothing.
    pub const NONE: Reserved = Reserved([0; 8]);

    /// BEP 10 extension protocol: byte 5, bit 0x10.
    pub const EXTENSION: Reserved = Reserved([0, 0, 0, 0, 0, 0x10, 0, 0]);

    /// BEP 5 DHT: byte 7, bit 0x01.
    pub const DHT: Reserved = Reserved([0, 0, 0, 0, 0, 0, 0, 0x01]);

    /// BEP 6 fast extension: byte 7, bit 0x04.
    pub const FAST: Reserved = Reserved([0, 0, 0, 0, 0, 0, 0, 0x04]);

    /// BEP 52 v2 torrents: byte 7, bit 0x10. A v2-only torrent may only be served by a
    /// peer that sets it, because without the bit there is no agreed way to ask for the
    /// piece hashes at all.
    pub const V2: Reserved = Reserved([0, 0, 0, 0, 0, 0, 0, 0x10]);

    /// Whether a bit is set. `byte` 0..8, `bit` 0..8 counting from the low bit.
    pub fn has(&self, byte: usize, bit: u8) -> bool {
        self.0.get(byte).is_some_and(|b| b & (1 << bit) != 0)
    }

    /// The union of two reserved sets, for a client that supports several.
    pub fn union(self, other: Reserved) -> Reserved {
        let mut out = self.0;
        for (i, b) in other.0.iter().enumerate() {
            out[i] |= b;
        }
        Reserved(out)
    }

    pub fn supports_extensions(&self) -> bool {
        self.has(5, 4)
    }

    pub fn supports_dht(&self) -> bool {
        self.has(7, 0)
    }

    pub fn supports_fast(&self) -> bool {
        self.has(7, 2)
    }

    pub fn supports_v2(&self) -> bool {
        self.has(7, 4)
    }
}

/// A parsed handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handshake {
    pub reserved: Reserved,
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
}

/// Why a handshake could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// Fewer than 68 bytes.
    TooShort(usize),
    /// The protocol string did not match, so this is not a BitTorrent peer.
    WrongProtocol,
    /// The length prefix before the protocol string was not 19.
    WrongProtocolLength(u8),
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::TooShort(n) => {
                write!(f, "handshake needs {HANDSHAKE_LEN} bytes, got {n}")
            }
            HandshakeError::WrongProtocol => write!(f, "not a BitTorrent peer"),
            HandshakeError::WrongProtocolLength(n) => {
                write!(f, "protocol string length is {n}, not 19")
            }
        }
    }
}

impl std::error::Error for HandshakeError {}

impl Handshake {
    /// Build a handshake.
    pub fn new(reserved: Reserved, info_hash: [u8; 20], peer_id: [u8; 20]) -> Handshake {
        Handshake {
            reserved,
            info_hash,
            peer_id,
        }
    }

    /// Serialise to the 68 bytes that go on the wire.
    pub fn to_bytes(&self) -> [u8; HANDSHAKE_LEN] {
        let mut out = [0u8; HANDSHAKE_LEN];
        out[0] = PROTOCOL.len() as u8;
        out[1..20].copy_from_slice(PROTOCOL);
        out[20..28].copy_from_slice(&self.reserved.0);
        out[28..48].copy_from_slice(&self.info_hash);
        out[48..68].copy_from_slice(&self.peer_id);
        out
    }

    /// Parse a handshake from the front of `buf`.
    ///
    /// Refuses anything that is not exactly a BitTorrent handshake, including a
    /// peer speaking a different protocol — a helpful error costs nothing here and
    /// saves debugging a desynchronised stream.
    pub fn parse(buf: &[u8]) -> Result<Handshake, HandshakeError> {
        if buf.len() < HANDSHAKE_LEN {
            return Err(HandshakeError::TooShort(buf.len()));
        }
        if buf[0] != 19 {
            return Err(HandshakeError::WrongProtocolLength(buf[0]));
        }
        if &buf[1..20] != PROTOCOL {
            return Err(HandshakeError::WrongProtocol);
        }
        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&buf[20..28]);
        let mut info_hash = [0u8; 20];
        info_hash.copy_from_slice(&buf[28..48]);
        let mut peer_id = [0u8; 20];
        peer_id.copy_from_slice(&buf[48..68]);
        Ok(Handshake {
            reserved: Reserved(reserved),
            info_hash,
            peer_id,
        })
    }
}

/// One peer-wire message. A keep-alive is a distinct variant because it has no
/// type byte at all, and modelling it as `type = 0` length 0 loses that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Four zero bytes. No type, no payload.
    KeepAlive,
    /// A typed message with a payload.
    Typed { id: u8, payload: Vec<u8> },
}

impl Message {
    pub fn new(id: u8, payload: Vec<u8>) -> Message {
        Message::Typed { id, payload }
    }

    /// Whether this message has the given type.
    pub fn is(&self, id: u8) -> bool {
        matches!(self, Message::Typed { id: got, .. } if *got == id)
    }
}

/// The largest message payload this crate will accept, so a hostile length cannot
/// make the process allocate gigabytes.
///
/// BEP 3's practical ceiling is a bitfield for a large torrent; 4 MiB is above any
/// real bitfield or piece request this layer handles.
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;

/// Parse one message from the front of `buf`.
///
/// `Ok(None)` means more bytes are needed.
pub fn parse_message(buf: &[u8]) -> Result<Option<(Message, usize)>, FrameError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_MESSAGE {
        return Err(FrameError::LengthTooLarge(len));
    }
    if len == 0 {
        return Ok(Some((Message::KeepAlive, 4)));
    }
    let total = 4 + len;
    if buf.len() < total {
        return Ok(None);
    }
    let id = buf[4];
    let payload = buf[5..total].to_vec();
    Ok(Some((Message::Typed { id, payload }, total)))
}

/// Parse every whole message in `buf`, leaving a trailing partial one unconsumed.
pub fn parse_messages(buf: &[u8]) -> Result<(Vec<Message>, usize), FrameError> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some((m, used)) = parse_message(&buf[at..])? {
        out.push(m);
        at += used;
    }
    Ok((out, at))
}

/// Serialise a message.
pub fn encode_message(m: &Message) -> Vec<u8> {
    match m {
        Message::KeepAlive => vec![0, 0, 0, 0],
        Message::Typed { id, payload } => {
            let mut out = Vec::with_capacity(5 + payload.len());
            out.extend_from_slice(&((payload.len() + 1) as u32).to_be_bytes());
            out.push(*id);
            out.extend_from_slice(payload);
            out
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    LengthTooLarge(usize),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::LengthTooLarge(n) => {
                write!(f, "message length {n} exceeds the {MAX_MESSAGE}-byte bound")
            }
        }
    }
}

impl std::error::Error for FrameError {}
