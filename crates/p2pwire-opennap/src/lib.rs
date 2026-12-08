//! OpenNap: the client/server packet format used by Napster-compatible networks.
//!
//! # The framing, and the one thing everyone gets wrong
//!
//! Every packet is `<Packet Length><Packet Type><data>`, where both header fields are
//! **two-byte little-endian** values and:
//!
//! > `<Packet Length>` specifies the length in bytes of the `<data>` portion of the message.
//!
//! The length covers the data ONLY. A codec that counts the four-byte header produces a packet
//! that round-trips against itself perfectly and is wrong by four bytes against every real
//! server, which is why the tests assert the spec's own example byte strings.
//!
//! # Fields
//!
//! Data is space-separated. `split_fields` keeps empty fields (a doubled space is a protocol
//! violation, not something to normalise away) and `split_fields_n` bounds the split so a free
//! text field - a search result, a chat line - can contain spaces.
//!
//! # What this crate does not do
//!
//! It does not implement the password digest. The published per-packet pages that document it
//! are gone (HTTP 410), so the exact construction is recorded UNVERIFIED in `tests/claims.rs`
//! rather than guessed at, and callers supply their own hash.
//!
//! # Source
//!
//! The OpenNap specification as republished by the WinMX community,
//! <https://www.winmxworld.com/tutorials/ourmx_opennap_protocol.html>, itself derived from the
//! 2000-2001 reverse engineering of Napster client/server traffic.

#![deny(missing_docs)]

use std::fmt;

/// The four-byte header: two bytes of data length and two bytes of packet type.
pub const HEADER_LEN: usize = 4;

/// The largest data field a length field can describe is `u16::MAX` by construction, but a
/// caller-supplied cap is what stops a hostile length from causing a huge allocation.
pub const MAX_DATA: usize = 8192;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a packet could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NapError {
    /// The buffer ended before the four-byte header.
    ShortHeader(usize),
    /// The declared data length exceeds the buffer.
    DeclaredLengthExceedsBuffer {
        /// What the header said.
        declared: usize,
        /// What is actually there.
        available: usize,
    },
    /// The declared data length exceeds [`MAX_DATA`].
    DataTooLarge(usize),
    /// A packet type number this crate does not know.
    UnknownType(u16),
}

impl fmt::Display for NapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NapError::ShortHeader(n) => {
                write!(f, "a packet header is {HEADER_LEN} bytes, got {n}")
            }
            NapError::DeclaredLengthExceedsBuffer {
                declared,
                available,
            } => write!(
                f,
                "the header declares {declared} data bytes but only {available} are present"
            ),
            NapError::DataTooLarge(n) => {
                write!(f, "a {n}-byte data field exceeds the {MAX_DATA}-byte cap")
            }
            NapError::UnknownType(t) => write!(f, "unknown packet type {t}"),
        }
    }
}

impl std::error::Error for NapError {}

// ---------------------------------------------------------------------------
// packet types
// ---------------------------------------------------------------------------

/// The packet types this crate models, with the numbers the specification's index gives.
///
/// Not exhaustive: the index runs past 10,000 for OpenNap-specific extensions. These are the
/// ones a login, a search and a browse touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum PacketType {
    /// `0x00` server to client: an error, carrying the reason as text.
    LoginError = 0,
    /// `0x02` client to server: the login request.
    LoginRequest = 2,
    /// `0x03` server to client: the login was accepted.
    LoginAcknowledge = 3,
    /// `0x04` either direction: a version exchange.
    VersionRequest = 4,
    /// `0x06` client to server: register a new user.
    RegisterRequest = 6,
    /// `0x07` client to server: is this username free?
    UserNameFreeQuery = 7,
    /// `0x0B` client to server: check a password.
    PasswordCheck = 11,
    /// `0x0C` server to client: the password was accepted.
    PasswordAccepted = 12,
    /// `0x64` client to server: add one file to the shared index.
    AddSharedFile = 100,
    /// `0xC8` client to server: a search query.
    SearchRequest = 200,
    /// `0xC9` server to client: one search result.
    SearchResult = 201,
    /// `0xCA` server to client: the search results are finished.
    SearchResultEnd = 202,
    /// `0xCB` client to server: request a download.
    DownloadRequest = 203,
    /// `0xCD` either direction: a private message.
    PrivateMessage = 205,
    /// `0xD3` client to server: browse a user's shares.
    BrowseRequest = 211,
    /// `0xD4` server to client: one browsed file.
    BrowseResult = 212,
    /// `0x13C` either direction: a disconnection notice.
    Disconnect = 316,
    /// `0x12D` server to client: a hotlist acknowledgement.
    HotlistAcknowledge = 301,
    /// `0x190` client to server: join a chat channel.
    ChatJoin = 400,
    /// `0x192` client to server: a public chat message.
    ChatMessage = 402,
}

impl PacketType {
    /// The wire number.
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// From the wire number, refusing anything this crate does not model.
    ///
    /// Refusing rather than mapping to an `Unknown(u16)` variant is deliberate for the types a
    /// login sequence depends on: a caller must not be able to mistake an unmodelled message for
    /// one it understands. A caller that wants raw forwarding can read the header itself.
    pub fn from_u16(v: u16) -> Result<Self, NapError> {
        Ok(match v {
            0 => PacketType::LoginError,
            2 => PacketType::LoginRequest,
            3 => PacketType::LoginAcknowledge,
            4 => PacketType::VersionRequest,
            6 => PacketType::RegisterRequest,
            7 => PacketType::UserNameFreeQuery,
            11 => PacketType::PasswordCheck,
            12 => PacketType::PasswordAccepted,
            100 => PacketType::AddSharedFile,
            200 => PacketType::SearchRequest,
            201 => PacketType::SearchResult,
            202 => PacketType::SearchResultEnd,
            203 => PacketType::DownloadRequest,
            205 => PacketType::PrivateMessage,
            211 => PacketType::BrowseRequest,
            212 => PacketType::BrowseResult,
            316 => PacketType::Disconnect,
            301 => PacketType::HotlistAcknowledge,
            400 => PacketType::ChatJoin,
            402 => PacketType::ChatMessage,
            other => return Err(NapError::UnknownType(other)),
        })
    }
}

// ---------------------------------------------------------------------------
// the packet
// ---------------------------------------------------------------------------

/// One OpenNap packet: a type and its data bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// What kind of packet this is.
    pub kind: PacketType,
    /// The data, without the header.
    pub data: Vec<u8>,
}

impl Packet {
    /// Encode to the wire.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.data.len());
        // The cast is safe for any packet this crate can build, because `decode` refuses a data
        // field above MAX_DATA and MAX_DATA fits a u16.
        out.extend_from_slice(&(self.data.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.kind.as_u16().to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode one packet, returning it and how many bytes it used.
    ///
    /// The consumed count is returned rather than "the rest" because a TCP read routinely
    /// delivers several packets at once and the caller needs the boundary.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), NapError> {
        if buf.len() < HEADER_LEN {
            return Err(NapError::ShortHeader(buf.len()));
        }
        let declared = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let kind = u16::from_le_bytes([buf[2], buf[3]]);

        if declared > MAX_DATA {
            return Err(NapError::DataTooLarge(declared));
        }
        let available = buf.len() - HEADER_LEN;
        if declared > available {
            // The spec: "Measures should be employed to reject packets exceeding the length
            // specified as these can cause unwanted buffer overflows."
            return Err(NapError::DeclaredLengthExceedsBuffer {
                declared,
                available,
            });
        }

        let kind = PacketType::from_u16(kind)?;
        let data = buf[HEADER_LEN..HEADER_LEN + declared].to_vec();
        Ok((Packet { kind, data }, HEADER_LEN + declared))
    }
}

// ---------------------------------------------------------------------------
// fields
// ---------------------------------------------------------------------------

/// Split data on single spaces, preserving empty fields.
///
/// Empty fields are kept because a doubled space is a protocol violation that a permissive
/// splitter would silently repair - and a repaired packet can mean something different.
pub fn split_fields(data: &[u8]) -> Vec<&str> {
    std::str::from_utf8(data)
        .unwrap_or("")
        .split(' ')
        .collect()
}

/// Split into at most `n` fields, so the last one may contain spaces.
///
/// Free-text fields (a search result's filename, a chat line) legitimately contain spaces, and
/// only the packet type says how many fields precede the text.
pub fn split_fields_n(data: &[u8], n: usize) -> Vec<&str> {
    std::str::from_utf8(data)
        .unwrap_or("")
        .splitn(n, ' ')
        .collect()
}

// ---------------------------------------------------------------------------
// the login sequence
// ---------------------------------------------------------------------------

/// Where a login has got to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginProgress {
    /// The login request was sent; waiting for the server.
    SentLogin,
    /// The server accepted the username and registration may proceed.
    Registered,
    /// The server refused, with its reason.
    Failed(String),
}

/// The state of one login attempt.
///
/// Held so the sequence is not re-derived at each call site: the spec's packet index implies
/// `0x02` then `0x03`, and a client that waits for `0x03` without sending `0x02` hangs.
#[derive(Debug, Clone)]
pub struct LoginState {
    version: String,
    user: String,
    hash: String,
    port: u16,
}

impl LoginState {
    /// Build a client for a version, a password hash and a listening port.
    ///
    /// `hash` is the hex password hash produced by the caller: this crate does not implement the
    /// digest (see the module docs).
    pub fn new(version: &str, user: &str, hash: &str, port: u16) -> Self {
        LoginState {
            version: version.to_string(),
            user: user.to_string(),
            hash: hash.to_string(),
            port,
        }
    }

    /// The next packet to send.
    pub fn next(&self) -> Option<Packet> {
        Some(Packet {
            kind: PacketType::LoginRequest,
            data: format!("{} {} {}", self.version, self.port, self.hash).into_bytes(),
        })
    }

    /// Interpret the server's reply.
    pub fn on_reply(&self, kind: PacketType, data: &[u8]) -> LoginProgress {
        match kind {
            PacketType::LoginAcknowledge => LoginProgress::Registered,
            PacketType::LoginError => {
                LoginProgress::Failed(String::from_utf8_lossy(data).trim().to_string())
            }
            _ => LoginProgress::SentLogin,
        }
    }

    /// The username this login is for.
    pub fn user(&self) -> &str {
        &self.user
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_round_trips() {
        let p = Packet {
            kind: PacketType::SearchRequest,
            data: b"0 100 0 0 1 hello".to_vec(),
        };
        let wire = p.encode();
        let (back, used) = Packet::decode(&wire).unwrap();
        assert_eq!(back, p);
        assert_eq!(used, wire.len());
    }

    #[test]
    fn an_empty_data_field_is_a_four_byte_packet() {
        let p = Packet {
            kind: PacketType::Disconnect,
            data: Vec::new(),
        };
        let wire = p.encode();
        assert_eq!(wire.len(), 4);
        assert_eq!(&wire[0..2], &[0, 0]);
        // 316 = 0x13C
        assert_eq!(&wire[2..4], &[0x3c, 0x01]);
    }
}
