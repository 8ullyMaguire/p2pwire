//! The datagram layout, measured: `nonce` (4) then one opaque byte then the ciphertext.
//!
//! There is no length prefix at this layer — the UDP datagram length is the frame length — so a
//! datagram of exactly five bytes is a header with an empty body, not a truncation.

use p2pwire_fopnu::frame::{seal, Datagram, HEADER_LEN};
use p2pwire_fopnu::{NONCE_LEN, SECRET_LEN};

#[test]
fn a_header_with_no_body_is_a_datagram() {
    let buf = [0xde, 0xad, 0xbe, 0xef, 0x42];
    assert_eq!(buf.len(), HEADER_LEN);
    let d = Datagram::parse(&buf).expect("five bytes is a whole header");
    assert_eq!(d.nonce, [0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(d.opaque, 0x42);
    assert!(d.body.is_empty());
    assert_eq!(d.to_vec(), buf);
}

#[test]
fn four_bytes_is_not_a_datagram() {
    assert_eq!(Datagram::parse(&[1, 2, 3, 4]), None);
    assert_eq!(Datagram::parse(&[]), None);
}

#[test]
fn the_write_order_is_nonce_then_opaque_then_body() {
    let buf = [0x01, 0x02, 0x03, 0x04, 0xff, 0xaa, 0xbb];
    let d = Datagram::parse(&buf).expect("parse");
    assert_eq!(d.opaque, 0xff, "the fifth byte, not the first");
    assert_eq!(d.body, &buf[HEADER_LEN..]);
    assert_eq!(d.to_vec(), buf, "re-emitting must not reorder the header");
}

#[test]
fn seal_and_open_round_trip_under_the_nonce() {
    let secret = [7u8; SECRET_LEN];
    let nonce = [9u8; NONCE_LEN];
    let plain = b"a fopnu payload";
    let wire = seal(nonce, 0x33, &secret, plain);
    assert_eq!(
        wire.len(),
        plain.len() + HEADER_LEN,
        "no length prefix, no padding"
    );
    assert_eq!(&wire[..NONCE_LEN], &nonce);
    assert_eq!(wire[NONCE_LEN], 0x33);

    let d = Datagram::parse(&wire).expect("parse");
    assert_eq!(d.open(&secret), plain);
}
