//! The transfer layer's two positive cases, which nothing asserted: a token needs the
//! `c52d` head, and a well-formed 1,103-byte piece must actually parse.

use p2pwire_fopnu::transfer::{
    reply_token, TransferPiece, PIECE_LEN, PIECE_MID, PIECE_PAYLOAD, PIECE_TRAILER,
};

#[test]
fn a_twelve_byte_buffer_without_the_c52d_head_has_no_token() {
    let mut b = vec![0u8; 12];
    b[0] = 0xc5;
    b[1] = 0x2c;
    assert_eq!(reply_token(&b), None, "the head is part of the test, not decoration");
    b[1] = 0x2d;
    assert_eq!(reply_token(&b), Some([0u8; 8]));
}

#[test]
fn a_well_formed_piece_parses_and_splits_where_the_constants_say() {
    let mut p = vec![0u8; PIECE_LEN];
    p[0..6].copy_from_slice(b"ABCDEF");
    p[6..8].copy_from_slice(&7u16.to_le_bytes());
    // Literal bytes, not `PIECE_MID`: a fixture built from the constant moves with it.
    p[8..12].copy_from_slice(&[0xa7, 0x05, 0xfd, 0x3e]);
    let piece = TransferPiece::parse(&p).expect("a whole piece with the right mid");
    assert_eq!(piece.session, *b"ABCDEF");
    assert_eq!(piece.index, 7, "little-endian");
    assert_eq!(piece.payload.len(), PIECE_PAYLOAD);
    assert_eq!(piece.trailer.len(), PIECE_TRAILER);
}

#[test]
fn a_piece_with_one_wrong_mid_byte_is_refused() {
    let mut p = vec![0u8; PIECE_LEN];
    p[8..12].copy_from_slice(&PIECE_MID);
    p[10] ^= 0xff;
    assert!(TransferPiece::parse(&p).is_none());
}
