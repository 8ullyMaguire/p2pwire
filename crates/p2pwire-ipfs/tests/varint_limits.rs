//! The multiformats varint's two length limits: ten bytes, and a tenth byte of at most 1.
//!
//! The ten-byte guard is what keeps `shift` below 64. Without it an eleventh continuation
//! byte makes `low << 70`, which panics instead of returning an error.

use p2pwire_ipfs::{varint_decode, BitswapError};

#[test]
fn eleven_continuation_bytes_are_refused_not_shifted() {
    let buf = [0x80u8; 11];
    assert_eq!(varint_decode(&buf), Err(BitswapError::BadVarint));
}

#[test]
fn ten_continuation_bytes_are_refused_because_the_tenth_must_end_it() {
    let buf = [0x80u8; 10];
    assert_eq!(varint_decode(&buf), Err(BitswapError::BadVarint));
}

#[test]
fn the_largest_legal_ten_byte_varint_decodes() {
    // 0x80 x9 then 0x01: 2^63, the largest value ten bytes can carry.
    let mut buf = [0x80u8; 10];
    buf[9] = 0x01;
    let (v, used) = varint_decode(&buf).expect("ten bytes ending in 1 is canonical");
    assert_eq!(v, 1u64 << 63);
    assert_eq!(used, 10);
}
