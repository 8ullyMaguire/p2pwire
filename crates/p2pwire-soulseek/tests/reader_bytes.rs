//! The reader's byte order and its idea of true.

use p2pwire_soulseek::read::Reader;

#[test]
fn the_reader_is_little_endian() {
    // Soulseek is little-endian throughout, unlike I2P and FastTrack. These four words would all
    // read differently big-endian, so the assertion pins the order rather than a round trip.
    let buf = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let mut r = Reader::new(&buf);
    assert_eq!(r.u16().unwrap(), 0x0201);
    assert_eq!(r.u16().unwrap(), 0x0403);
    assert_eq!(r.u16().unwrap(), 0x0605);
    assert_eq!(r.u16().unwrap(), 0x0807);

    let mut r = Reader::new(&[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(r.u32().unwrap(), 0x0403_0201);

    let mut r = Reader::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(r.u64().unwrap(), 0x0807_0605_0403_0201);
}

#[test]
fn any_non_zero_byte_is_true() {
    // A bool is one byte and any non-zero value is true, not just 1: the spec says so and a
    // client that only accepts 1 would misread a peer that sends 0x02.
    for b in [1u8, 2, 0x80, 0xff] {
        assert!(Reader::new(&[b]).bool().unwrap(), "{b:#04x} is true");
    }
    assert!(!Reader::new(&[0]).bool().unwrap());
}
