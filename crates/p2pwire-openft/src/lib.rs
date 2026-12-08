//! OpenFT's packet framing.
//!
//! OpenFT is the network giFT authored itself - giFT being the daemon that put several
//! file-sharing networks behind one API. OpenFT is fully decentralised: nodes rank each other by
//! uptime and searches flood through per-session bloom filters.
//!
//! # The packet
//!
//! ```text
//!  0      2      4              4+len
//!  +------+------+---------------+
//!  | len  | cmd  |    payload    |
//!  +------+------+---------------+
//!   u16 BE  u16 BE
//! ```
//!
//! `len` **excludes** the 4-byte header: `ft_packet_serialize` writes `htons(len)` then
//! `htons(cmd)`, and reports `s_len = FT_PACKET_HEADER + ft_packet_length(packet)`.
//!
//! # Bit 15 of the command word is a flag
//!
//! `FT_PACKET_STREAM (1 << 15)` marks a packet whose payload belongs to a byte stream rather than
//! a message. `FT_COMMAND_MASK` is `~FT_PACKET_STREAM`, so the command lives in the low 15 bits;
//! [`Packet::command`] returns the command and [`Packet::stream`] the flag.
//!
//! # The ceiling is 65279
//!
//! `FT_PACKET_MAX` is 65279, not 65535 - a deliberate margin the source does not explain, and
//! `ft_packet_unserialize` refuses anything above it. The top 257 values of the 16-bit range are
//! therefore unwritable.
//!
//! # Not implemented
//!
//! The bloom-filter search routing, the node cache and its uptime ranking, the zlib stream
//! compression negotiated by `FT_NODECAP_*`, and every command's payload layout.
//!
//! Sources: `src/ft_packet.c`, `src/ft_packet.h` and `src/ft_protocol.h` from giFT OpenFT 0.2.1.6,
//! read from Debian's source archive (<https://sources.debian.org/src/gift-openft/>):
//! `openft.sourceforge.net` no longer resolves and `github.com/giFT/openft` returns 404.

#![deny(missing_docs)]

use std::fmt;

/// The header's length: a `uint16` length and a `uint16` command.
pub const FT_PACKET_HEADER: usize = 4;

/// `FT_PACKET_MAX`: the largest payload a packet may carry.
///
/// 65279, deliberately short of 65535.
pub const FT_PACKET_MAX: u16 = 65279;

/// The flag bits in the command word, and their masks.
pub mod command {
    /// `FT_PACKET_STREAM`: OR'd with the command when the payload belongs to a stream.
    pub const FT_PACKET_STREAM: u16 = 1 << 15;

    /// `FT_COMMAND_MASK`: everything except the stream flag.
    pub const FT_COMMAND_MASK: u16 = !FT_PACKET_STREAM;

    /// `FT_FLAGS_MASK`: just the stream flag.
    pub const FT_FLAGS_MASK: u16 = !FT_COMMAND_MASK;
}

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a packet could not be built or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenftError {
    /// The payload is larger than [`FT_PACKET_MAX`].
    PayloadTooLarge,
    /// The buffer is shorter than the header, or shorter than the declared length.
    Truncated,
}

impl fmt::Display for OpenftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenftError::PayloadTooLarge => {
                write!(f, "a payload must be at most {FT_PACKET_MAX} bytes")
            }
            OpenftError::Truncated => f.write_str("the buffer is shorter than the packet"),
        }
    }
}

impl std::error::Error for OpenftError {}

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

/// The commands from `ft_protocol.h`, in the source's order and with its values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Command {
    // handshake, 0..=12
    VersionRequest = 0,
    VersionResponse = 1,
    NodeinfoRequest = 2,
    NodeinfoResponse = 3,
    NodelistRequest = 4,
    NodelistResponse = 5,
    NodecapRequest = 6,
    NodecapResponse = 7,
    PingRequest = 8,
    PingResponse = 9,
    SessionRequest = 10,
    SessionResponse = 11,
    AcceptTestResponse = 12,

    // sharing, 100..=112
    ChildRequest = 100,
    ChildResponse = 101,
    ChildProp = 102,
    ShareSyncBegin = 103,
    ShareSyncEnd = 104,
    ShareAddRequest = 105,
    ShareAddError = 106,
    ShareRemoveRequest = 107,
    ShareRemoveError = 108,
    StatsDigestAdd = 109,
    StatsDigestRemove = 110,
    StatsRequest = 111,
    StatsResponse = 112,
    FilterSync = 113,
    PromoteRequest = 114,
    PromoteResponse = 115,

    // querying, 200..=203
    SearchRequest = 200,
    SearchResponse = 201,
    BrowseRequest = 202,
    BrowseResponse = 203,

    // transfers, 300..=302
    PushRequest = 300,
    PushFwdRequest = 301,
    PushFwdResponse = 302,
}

impl Command {
    /// The command's value, without any flags.
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// The command for a value, if the low 15 bits name one this crate knows.
    pub fn from_u16(v: u16) -> Option<Self> {
        let v = v & command::FT_COMMAND_MASK;
        Some(match v {
            0 => Command::VersionRequest,
            1 => Command::VersionResponse,
            2 => Command::NodeinfoRequest,
            3 => Command::NodeinfoResponse,
            4 => Command::NodelistRequest,
            5 => Command::NodelistResponse,
            6 => Command::NodecapRequest,
            7 => Command::NodecapResponse,
            8 => Command::PingRequest,
            9 => Command::PingResponse,
            10 => Command::SessionRequest,
            11 => Command::SessionResponse,
            12 => Command::AcceptTestResponse,
            100 => Command::ChildRequest,
            101 => Command::ChildResponse,
            102 => Command::ChildProp,
            103 => Command::ShareSyncBegin,
            104 => Command::ShareSyncEnd,
            105 => Command::ShareAddRequest,
            106 => Command::ShareAddError,
            107 => Command::ShareRemoveRequest,
            108 => Command::ShareRemoveError,
            109 => Command::StatsDigestAdd,
            110 => Command::StatsDigestRemove,
            111 => Command::StatsRequest,
            112 => Command::StatsResponse,
            113 => Command::FilterSync,
            114 => Command::PromoteRequest,
            115 => Command::PromoteResponse,
            200 => Command::SearchRequest,
            201 => Command::SearchResponse,
            202 => Command::BrowseRequest,
            203 => Command::BrowseResponse,
            300 => Command::PushRequest,
            301 => Command::PushFwdRequest,
            302 => Command::PushFwdResponse,
            _ => return None,
        })
    }
}

// ---------------------------------------------------------------------------
// packets
// ---------------------------------------------------------------------------

/// A parsed packet, borrowing its payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The command, with the stream flag removed.
    pub command: Command,
    /// Whether the packet carried `FT_PACKET_STREAM`.
    pub stream: bool,
    /// The payload.
    pub payload: &'a [u8],
    /// How many bytes of the input this packet used.
    pub consumed: usize,
}

/// Build a packet: a big-endian length, a big-endian command, then the payload.
pub fn serialise_packet(cmd: Command, payload: &[u8]) -> Result<Vec<u8>, OpenftError> {
    serialise_packet_with_flags(cmd, 0, payload)
}

/// Build a packet whose command word carries `flags` in bits 8..16.
///
/// `ft_packet_serialize` writes `htons(cmd | flags)`, so a streamed packet is the same command with
/// `FT_PACKET_STREAM` set.
pub fn serialise_packet_with_flags(
    cmd: Command,
    flags: u16,
    payload: &[u8],
) -> Result<Vec<u8>, OpenftError> {
    if payload.len() > FT_PACKET_MAX as usize {
        return Err(OpenftError::PayloadTooLarge);
    }
    let word = (cmd.as_u16() & command::FT_COMMAND_MASK) | (flags & command::FT_FLAGS_MASK);
    let mut out = Vec::with_capacity(FT_PACKET_HEADER + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&word.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse the first packet in `buf`.
pub fn deserialise_packet(buf: &[u8]) -> Result<Packet<'_>, OpenftError> {
    if buf.len() < FT_PACKET_HEADER {
        return Err(OpenftError::Truncated);
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]);
    let word = u16::from_be_bytes([buf[2], buf[3]]);

    // 'if (len > FT_PACKET_MAX || len + FT_PACKET_HEADER > data_len) return NULL;'
    if len > FT_PACKET_MAX {
        return Err(OpenftError::PayloadTooLarge);
    }
    let total = FT_PACKET_HEADER + len as usize;
    if total > buf.len() {
        return Err(OpenftError::Truncated);
    }

    let command = Command::from_u16(word).ok_or(OpenftError::Truncated)?;
    Ok(Packet {
        command,
        stream: word & command::FT_FLAGS_MASK != 0,
        payload: &buf[FT_PACKET_HEADER..total],
        consumed: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_round_trips() {
        let p = serialise_packet(Command::SearchRequest, b"query").unwrap();
        let parsed = deserialise_packet(&p).unwrap();
        assert_eq!(parsed.command, Command::SearchRequest);
        assert_eq!(parsed.payload, b"query");
        assert_eq!(parsed.consumed, p.len());
    }
}
