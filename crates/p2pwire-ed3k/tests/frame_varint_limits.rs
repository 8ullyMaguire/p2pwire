//! The varint's exact ten-byte boundary, and the `z` bit on the write side.
//!
//! §5.1 says a header fails when "tag or len is a varint > 10 bytes". That makes ten bytes
//! legal, and the tenth byte able to contribute only bit 63 — a `uint64` has 64 bits and
//! nine bytes carry 63 of them.

use p2pwire_ed3k::frame::{parse_header, read_varint, write_header, FrameError, FrameHeader};

#[test]
fn a_legal_ten_byte_varint_decodes() {
    // 0x80 x9 then 0x01: 2^63 exactly.
    let mut buf = [0x80u8; 10];
    buf[9] = 0x01;
    let (v, used) = read_varint(&buf).expect("ten bytes ending in 1 is the longest legal varint");
    assert_eq!(v, 1u64 << 63);
    assert_eq!(used, 10);
}

#[test]
fn the_largest_varint_of_all_decodes() {
    // u64::MAX: nine 0xff bytes then 0x01.
    let mut buf = [0xffu8; 10];
    buf[9] = 0x01;
    let (v, used) = read_varint(&buf).expect("u64::MAX is representable");
    assert_eq!(v, u64::MAX);
    assert_eq!(used, 10);
}

#[test]
fn a_tenth_byte_of_two_would_overflow_and_is_refused() {
    // 0x80 x9 then 0x02 asks for bit 64, which a u64 does not have.
    let mut buf = [0x80u8; 10];
    buf[9] = 0x02;
    assert_eq!(read_varint(&buf), Err(FrameError::BadVarint));
}

#[test]
fn the_z_bit_is_written() {
    let mut buf = Vec::new();
    write_header(FrameHeader { msg_type: 8, zstd: true, len: 1024 }, &mut buf);
    // tag = (8 << 1) | 1 = 17 = 0x11, len 1024 = varint 0x80 0x08.
    assert_eq!(buf, vec![0x11, 0x80, 0x08], "§5.1's layout, byte for byte");
    let (h, used) = parse_header(&buf).expect("our own header parses");
    assert_eq!(h.msg_type, 8);
    assert!(h.zstd);
    assert_eq!(h.len, 1024);
    assert_eq!(used, 3);
}
