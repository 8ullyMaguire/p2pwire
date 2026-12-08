//! The request/response correlator, and the transfer frame envelope.
//!
//! Both measured over `captures/download-net.jsonl` -- 42,706 plaintexts from one
//! live download session (21,217 inbound, 21,489 outbound).
//!
//! # The 8-byte echo token
//!
//! Every inbound `c52d` frame begins with an 8-byte value that the reply copies
//! verbatim into its own body:
//!
//! ```text
//! inbound:  c5 2d <2 bytes> <8-byte token> <lead a3/a4> 18 52 ...
//! reply:    c5 2d 25 10      <8-byte token> a3|a4 18 52 ...
//! ```
//!
//! Measured: **2,902 of 2,969** outbound `c52d` frames carry an 8-byte value at
//! offset 4 that appears as the first 8 bytes of some inbound frame. That is 97.7 %,
//! and it is how the original correlates a reply with its request. This is the
//! "8 opaque bytes" the search frame also carries (`c0de404355f5d4eb`) -- it is not
//! an opaque constant, it is the peer's token.
//!
//! # The transfer frame
//!
//! 1,103 bytes, fixed, every piece the same size:
//!
//! ```text
//! 0..6    642459f3d65f      per-session constant (1 distinct value in 14,180)
//! 6..8    piece index       little-endian u16, 1..61109, no duplicates
//! 8..12   a705fd3e          constant, 14,180 of 14,180
//! 12..16  varies            168 distinct values, NOT derived from the index
//! 16..1087  payload          1071 bytes
//! 1087..1103 trailer        16 bytes, distinct in all 14,180
//! ```
//!
//! # What is not claimed
//!
//! * The 4 bytes at 12..16 are **not** `index - 9`. That was my first hypothesis and
//!   it matches only 9 of 14,180; recording it because it looks right on the first
//!   ten frames and is wrong. The field has 168 distinct values, six of them
//!   `ffffffff` on the first frames.
//! * The payload is **not** cleartext. Piece 9 onward is low-entropy (2.1-2.7 bits)
//!   and contains MP4 structure with corrupted literals -- `FtyphsoKP`, `so2\`vc-`,
//!   `Hanele|`, `VideoHandler` / `VidFGHandler` at a fixed offset 372. That is
//!   structure under a keystream, not a readable file.

/// The 8-byte token at offset 4 of an outbound `c52d` reply.
pub fn reply_token(buf: &[u8]) -> Option<[u8; 8]> {
    if buf.len() < 12 || buf[0..2] != [0xc5, 0x2d] {
        return None;
    }
    let mut t = [0u8; 8];
    t.copy_from_slice(&buf[4..12]);
    Some(t)
}

/// The token an inbound frame opens with.
pub fn request_token(buf: &[u8]) -> Option<[u8; 8]> {
    if buf.len() < 8 {
        return None;
    }
    let mut t = [0u8; 8];
    t.copy_from_slice(&buf[0..8]);
    Some(t)
}

/// A 1,103-byte transfer piece.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferPiece<'a> {
    /// The per-session 6-byte constant.
    pub session: [u8; 6],
    /// Piece index, little-endian u16.
    pub index: u16,
    /// The 4 bytes at 12..16.
    pub field: [u8; 4],
    /// The 1,071 payload bytes.
    pub payload: &'a [u8],
    /// The 16-byte trailer.
    pub trailer: &'a [u8],
}

/// The fixed size of a transfer piece.
pub const PIECE_LEN: usize = 1103;
/// Payload bytes per piece.
pub const PIECE_PAYLOAD: usize = 1071;
/// Trailer bytes per piece.
pub const PIECE_TRAILER: usize = 16;
/// The constant at 8..12.
pub const PIECE_MID: [u8; 4] = [0xa7, 0x05, 0xfd, 0x3e];

impl<'a> TransferPiece<'a> {
    /// Parse a 1,103-byte piece. Returns `None` for any other size, or when the
    /// 8..12 constant does not match.
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() != PIECE_LEN || buf[8..12] != PIECE_MID {
            return None;
        }
        let mut session = [0u8; 6];
        session.copy_from_slice(&buf[0..6]);
        let mut field = [0u8; 4];
        field.copy_from_slice(&buf[12..16]);
        Some(TransferPiece {
            session,
            index: u16::from_le_bytes([buf[6], buf[7]]),
            field,
            payload: &buf[16..16 + PIECE_PAYLOAD],
            trailer: &buf[16 + PIECE_PAYLOAD..],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece(index: u16, field: [u8; 4]) -> Vec<u8> {
        let mut b = Vec::with_capacity(PIECE_LEN);
        b.extend_from_slice(&[0x64, 0x24, 0x59, 0xf3, 0xd6, 0x5f]);
        b.extend_from_slice(&index.to_le_bytes());
        b.extend_from_slice(&PIECE_MID);
        b.extend_from_slice(&field);
        b.extend(std::iter::repeat(0xaa).take(PIECE_PAYLOAD));
        b.extend(std::iter::repeat(0xbb).take(PIECE_TRAILER));
        b
    }

    #[test]
    fn a_piece_parses_into_its_five_fields() {
        let b = piece(42, [1, 2, 3, 4]);
        let p = TransferPiece::parse(&b).expect("parses");
        assert_eq!(p.session, [0x64, 0x24, 0x59, 0xf3, 0xd6, 0x5f]);
        assert_eq!(p.index, 42);
        assert_eq!(p.field, [1, 2, 3, 4]);
        assert_eq!(p.payload.len(), 1071);
        assert_eq!(p.trailer.len(), 16);
        assert!(p.payload.iter().all(|x| *x == 0xaa));
        assert!(p.trailer.iter().all(|x| *x == 0xbb));
    }

    #[test]
    fn any_other_length_is_refused() {
        assert!(TransferPiece::parse(&[0u8; 1102]).is_none());
        assert!(TransferPiece::parse(&[0u8; 1104]).is_none());
    }

    #[test]
    fn the_mid_constant_is_required() {
        let mut b = piece(1, [0; 4]);
        b[8] ^= 0xff;
        assert!(TransferPiece::parse(&b).is_none(), "8..12 must be a705fd3e");
    }

    #[test]
    fn the_token_round_trips() {
        let mut inbound = vec![0x11; 8];
        inbound.extend_from_slice(&[0xa3, 0x18, 0x52]);
        assert_eq!(request_token(&inbound), Some([0x11; 8]));

        let mut reply = vec![0xc5, 0x2d, 0x25, 0x10];
        reply.extend_from_slice(&[0x11; 8]);
        reply.extend_from_slice(&[0xa3, 0x18, 0x52]);
        assert_eq!(reply_token(&reply), Some([0x11; 8]));
        assert_eq!(reply_token(&inbound), None, "an inbound frame is not a reply");
    }
}
