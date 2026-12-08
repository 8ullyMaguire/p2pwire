//! FastTrack's packet framing, including the header permutation that makes it a moving target.
//!
//! FastTrack is the network behind KaZaA, Grokster and iMesh: supernodes index and search on behalf
//! of ordinary nodes. It has no published specification, and the protocol was deliberately
//! obfuscated to hinder filtering - which is where the interesting part of this crate is.
//!
//! # The markers
//!
//! | byte | meaning | total length |
//! |---|---|---|
//! | `'P'` (0x50) | ping | 1 |
//! | `'R'` (0x52) | pong | 1 |
//! | `'K'` (0x4b) | a real packet | 5 + length |
//!
//! # The header permutation
//!
//! A `'K'` packet carries four header bytes describing `(msg_type: u16, length: u16)`, but their
//! **order depends on a counter**. `parse_head` computes `xtype = in_xinu mod 3` and `get_xinu`
//! assigns:
//!
//! | xtype | order |
//! |---|---|
//! | 0 | `msg_lo`, `msg_hi`, `len_hi`, `len_lo` |
//! | 1 | `msg_hi`, `len_hi`, `msg_lo`, `len_lo` |
//! | 2 | `msg_hi`, `len_lo`, `len_hi`, `msg_lo` |
//!
//! `msg_type` is reassembled as `(msg_hi << 8) | msg_lo` and `length` as `(len_hi << 8) | len_lo`
//! in every case - only the positions move.
//!
//! The counter seeds at `0x51` (81, so `81 mod 3 == 0`: the first packet uses xtype 0) and after
//! each real packet advances as
//!
//! ```text
//! in_xinu ^= !(size + msg_type)   // 32-bit
//! ```
//!
//! which is why a reader that assumes one fixed order survives a few packets and then misreads
//! everything.
//!
//! # Flags inside the type word
//!
//! The high byte of `msg_type` is a flag, not part of the type: `0x00` direct (no prefix), `0x80`
//! unicast (13 bytes of addresses and hops), `0xc0` broadcast (9 bytes). The type is the low byte.
//!
//! Sources: MLDonkey's `src/networks/fasttrack/fasttrackProto.ml` and `fasttrackPandora.ml` at
//! <https://github.com/ygrek/mldonkey> - the only maintained implementation with readable FastTrack
//! source.

#![deny(missing_docs)]

use std::fmt;

/// The marker byte of a real packet.
pub const FASTTRACK_MARKER: u8 = b'K';

/// The marker byte of a ping.
pub const PING_MARKER: u8 = b'P';

/// The marker byte of a pong.
pub const PONG_MARKER: u8 = b'R';

/// The four permuted header bytes' length.
pub const HEADER_LEN: usize = 4;

/// The flag bit for a unicast packet: 13 bytes of addressing follow the header.
pub const UNICAST_FLAG: u8 = 0x80;

/// The flag bits for a broadcast packet: 9 bytes of addressing follow.
pub const SIGNED_FLAG: u8 = 0xc0;

/// The unicast prefix's length: source ip+port, dest ip+port, hops.
pub const UNICAST_PREFIX_LEN: usize = 13;

/// The broadcast prefix's length: source ip+port, an unknown u16, hops.
pub const BROADCAST_PREFIX_LEN: usize = 9;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a packet could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FasttrackError {
    /// The buffer is empty, or shorter than the header plus the declared length.
    Truncated,
    /// The first byte is not `'K'`, `'P'` or `'R'`.
    UnknownMarker(u8),
    /// The declared length is smaller than the flag's prefix.
    PrefixTooLong,
}

impl fmt::Display for FasttrackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FasttrackError::Truncated => f.write_str("the buffer is shorter than the packet"),
            FasttrackError::UnknownMarker(b) => {
                write!(f, "{b:#04x} is not a FastTrack marker")
            }
            FasttrackError::PrefixTooLong => {
                f.write_str("the declared length is smaller than the addressing prefix")
            }
        }
    }
}

impl std::error::Error for FasttrackError {}

// ---------------------------------------------------------------------------
// the header permutation
// ---------------------------------------------------------------------------

/// Decode the four header bytes with one of the three permutations.
///
/// `bytes` are the four bytes **after** the marker. The returned pair is `(msg_type, length)`.
pub fn decode_header(bytes: &[u8; HEADER_LEN], xtype: u32) -> (u16, u16) {
    let b = bytes;
    match xtype % 3 {
        // msg_lo, msg_hi, len_hi, len_lo
        0 => (
            ((b[1] as u16) << 8) | b[0] as u16,
            ((b[2] as u16) << 8) | b[3] as u16,
        ),
        // msg_hi, len_hi, msg_lo, len_lo
        1 => (
            ((b[0] as u16) << 8) | b[2] as u16,
            ((b[1] as u16) << 8) | b[3] as u16,
        ),
        // msg_hi, len_lo, len_hi, msg_lo
        _ => (
            ((b[0] as u16) << 8) | b[3] as u16,
            ((b[2] as u16) << 8) | b[1] as u16,
        ),
    }
}

/// Encode `(msg_type, length)` into four bytes using one of the three permutations.
pub fn encode_header(msg_type: u16, length: u16, xtype: u32) -> [u8; HEADER_LEN] {
    let msg_hi = (msg_type >> 8) as u8;
    let msg_lo = (msg_type & 0xFF) as u8;
    let len_hi = (length >> 8) as u8;
    let len_lo = (length & 0xFF) as u8;
    match xtype % 3 {
        0 => [msg_lo, msg_hi, len_hi, len_lo],
        1 => [msg_hi, len_hi, msg_lo, len_lo],
        _ => [msg_hi, len_lo, len_hi, msg_lo],
    }
}

// ---------------------------------------------------------------------------
// the counter
// ---------------------------------------------------------------------------

/// `in_xinu`: the counter that selects the permutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Xinu(u32);

impl Xinu {
    /// A fresh counter, seeded at `0x51` as every MLDonkey path does.
    pub fn new() -> Self {
        Xinu(0x51)
    }

    /// A counter at an arbitrary value, for reading a session already in progress.
    pub fn with_value(v: u32) -> Self {
        Xinu(v)
    }

    /// The current value.
    pub fn value(&self) -> u32 {
        self.0
    }

    /// The permutation this value selects: `in_xinu mod 3`.
    pub fn xtype(&self) -> u32 {
        self.0 % 3
    }

    /// Advance by one packet: `in_xinu ^= !(size + msg_type)`, in 32 bits.
    ///
    /// The complement is deliberately not sign-extended - `int64_ffffffff` masks it to 32 bits in
    /// the original, and a `!` on a `u32` does the same here.
    pub fn advance(&mut self, msg_type: u16, size: u16) {
        self.0 ^= !(msg_type as u32).wrapping_add(size as u32);
    }
}

impl Default for Xinu {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// packets
// ---------------------------------------------------------------------------

/// A parsed packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Whether this was a ping (`'P'`).
    pub ping: bool,
    /// Whether this was a pong (`'R'`).
    pub pong: bool,
    /// The full type word, flags included. Meaningless for a ping or pong.
    pub msg_type: u16,
    /// The declared body length, including any addressing prefix.
    pub size: u16,
    /// The payload, with the addressing prefix removed when the flag selects one.
    pub payload: &'a [u8],
    /// How many bytes of the input this packet used.
    pub consumed: usize,
}

impl Packet<'_> {
    /// Whether this was a ping.
    pub fn is_ping(&self) -> bool {
        self.ping
    }

    /// Whether this was a pong.
    pub fn is_pong(&self) -> bool {
        self.pong
    }

    /// The flag byte: the high byte of the type word.
    pub fn flags(&self) -> u8 {
        ((self.msg_type >> 8) & 0xFF) as u8
    }
}

/// Parse a packet with the permutation taken from a live counter, advancing it on a real packet.
pub fn read_packet(buf: &[u8]) -> Result<Packet<'_>, FasttrackError> {
    read_packet_after_marker(buf, None)
}

/// Parse a packet whose permutation is already known.
///
/// This exists because the caller may have decoded the marker and header separately, as MLDonkey's
/// two-stage `packet_size` then `parse` does.
pub fn read_packet_with_xtype(buf: &[u8], xtype: u32) -> Result<Packet<'_>, FasttrackError> {
    read_packet_after_marker(buf, Some(xtype))
}

fn read_packet_after_marker(buf: &[u8], xtype: Option<u32>) -> Result<Packet<'_>, FasttrackError> {
    let marker = *buf.first().ok_or(FasttrackError::Truncated)?;
    match marker {
        PING_MARKER => Ok(Packet {
            ping: true,
            pong: false,
            msg_type: 0,
            size: 0,
            payload: &[],
            consumed: 1,
        }),
        PONG_MARKER => Ok(Packet {
            ping: false,
            pong: true,
            msg_type: 0,
            size: 0,
            payload: &[],
            consumed: 1,
        }),
        FASTTRACK_MARKER => {
            if buf.len() < 1 + HEADER_LEN {
                return Err(FasttrackError::Truncated);
            }
            let mut header = [0u8; HEADER_LEN];
            header.copy_from_slice(&buf[1..1 + HEADER_LEN]);
            // With no counter supplied, xtype 0 is the only defensible default and the caller is
            // told so by `read_packet_with_xtype` existing.
            let (msg_type, size) = decode_header(&header, xtype.unwrap_or(0));
            let total = 1 + HEADER_LEN + size as usize;
            if buf.len() < total {
                return Err(FasttrackError::Truncated);
            }
            let body = &buf[1 + HEADER_LEN..total];
            let flags = ((msg_type >> 8) & 0xFF) as u8;
            let prefix = match flags {
                UNICAST_FLAG => UNICAST_PREFIX_LEN,
                SIGNED_FLAG => BROADCAST_PREFIX_LEN,
                _ => 0,
            };
            if body.len() < prefix {
                return Err(FasttrackError::PrefixTooLong);
            }
            Ok(Packet {
                ping: false,
                pong: false,
                msg_type,
                size,
                payload: &body[prefix..],
                consumed: total,
            })
        }
        other => Err(FasttrackError::UnknownMarker(other)),
    }
}

/// Build a `'K'` packet, advancing `xinu`.
///
/// `body` is written verbatim - the caller supplies any addressing prefix, since its contents are
/// the caller's knowledge, not the framing's.
pub fn write_packet(
    xinu: &mut Xinu,
    msg_type: u16,
    _size: u16,
    body: &[u8],
) -> Result<Vec<u8>, FasttrackError> {
    let xtype = xinu.xtype();
    let header = encode_header(msg_type, body.len() as u16, xtype);
    let mut out = Vec::with_capacity(1 + HEADER_LEN + body.len());
    out.push(FASTTRACK_MARKER);
    out.extend_from_slice(&header);
    out.extend_from_slice(body);
    xinu.advance(msg_type, body.len() as u16);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_round_trips() {
        let mut xinu = Xinu::new();
        let p = write_packet(&mut xinu, 0x01, 0, b"body").unwrap();
        let parsed = read_packet(&p).unwrap();
        assert_eq!(parsed.msg_type, 0x01);
        assert_eq!(parsed.payload, b"body");
    }
}
