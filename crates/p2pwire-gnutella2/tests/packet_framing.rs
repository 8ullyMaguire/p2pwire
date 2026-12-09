//! The parts of the framing that only a large packet exercises: the three-byte length, in both
//! byte orders, and the largest length the field can hold.

use p2pwire_gnutella2::{G2Error, Packet, MAX_LENGTH};

#[test]
fn a_three_byte_length_is_written_least_significant_byte_first() {
    // A body of 0x010203 bytes needs three length bytes whose order is visible: a big-endian
    // writer puts 01 02 03, and this format puts 03 02 01 unless the packet asks otherwise.
    let body = vec![0u8; 0x01_02_03];
    let packet = Packet::with_payload("Q2", body);
    let bytes = packet.encode().expect("encodes");
    assert_eq!(bytes[0] >> 6, 3, "three length bytes");
    assert_eq!(
        &bytes[1..4],
        &[0x03, 0x02, 0x01],
        "little endian by default"
    );
    assert_eq!(&bytes[4..6], b"Q2");
    assert_eq!(bytes.len(), 1 + 3 + 2 + 0x01_02_03);

    // And it round-trips, which is the claim that matters.
    let (back, used) = Packet::parse(&bytes, false).expect("parses");
    assert_eq!(used, bytes.len());
    assert_eq!(back.payload.len(), 0x01_02_03);
}

#[test]
fn a_three_byte_length_is_read_least_significant_byte_first() {
    let body = vec![0u8; 0x01_02_03];
    let big = Packet::with_payload("Q2", body).be();
    let bytes = big.encode().expect("encodes");
    assert_eq!(&bytes[1..4], &[0x01, 0x02, 0x03], "big endian when asked");
    let (back, used) = Packet::parse(&bytes, true).expect("parses");
    assert_eq!(used, bytes.len());
    assert_eq!(back.payload.len(), 0x01_02_03);
}

#[test]
fn the_largest_length_field_is_a_length_and_not_an_error() {
    // 0xFFFFFF is the largest body the field can express and the largest Shareaza will frame, so
    // a packet whose length is exactly that is truncated, not refused as too long. The bound is
    // inclusive, and the distinction is the whole point of it: a parser that refuses 0xFFFFFF
    // rejects a packet a conforming writer is allowed to send.
    assert_eq!(MAX_LENGTH, 0xff_ffff);
    let head = vec![0xc0, 0xff, 0xff, 0xff, b'A'];
    assert!(matches!(
        Packet::parse(&head, false),
        Err(G2Error::Truncated)
    ));
}
