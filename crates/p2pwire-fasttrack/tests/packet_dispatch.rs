//! The dispatch around the four-byte header, and the counter's independence from the caller.
//!
//! A `'K'` packet is marker, header, body. The marker is part of the frame, so it is part of what
//! a packet consumes — and the header is four bytes whether or not a body follows it, which is
//! the difference between a `Truncated` and an index out of bounds.

use p2pwire_fasttrack::{
    read_packet, write_packet, FasttrackError, Xinu, BROADCAST_PREFIX_LEN, HEADER_LEN,
    UNICAST_PREFIX_LEN,
};

#[test]
fn a_marker_without_its_header_is_truncated_not_a_panic() {
    for buf in [
        &b"K"[..],
        &b"K\x00"[..],
        &b"K\x01\x02"[..],
        &b"K\x01\x02\x03"[..],
    ] {
        assert_eq!(
            read_packet(buf),
            Err(FasttrackError::Truncated),
            "{:02x?} has no room for a header",
            buf
        );
    }
    // Five bytes is a header and an empty body: legal, empty, and five consumed.
    let p = read_packet(b"K\x01\x00\x00\x00").expect("bare header");
    assert_eq!(p.msg_type, 0x01);
    assert_eq!(p.size, 0);
    assert!(p.payload.is_empty());
    assert_eq!(p.consumed, 1 + HEADER_LEN);
}

#[test]
fn a_marker_that_is_not_one_is_named() {
    assert_eq!(read_packet(&[]), Err(FasttrackError::Truncated));
    assert_eq!(
        read_packet(b"X\x01\x00\x00\x00"),
        Err(FasttrackError::UnknownMarker(b'X'))
    );
    assert_eq!(
        read_packet(b"P"),
        Ok(p2pwire_fasttrack::Packet {
            ping: true,
            pong: false,
            msg_type: 0,
            size: 0,
            payload: &[],
            consumed: 1,
        })
    );
}

#[test]
fn the_prefixes_are_skipped_and_a_body_exactly_their_length_is_legal() {
    // flags 0x80 is the unicast prefix; the message type's low byte is the type itself.
    let mut buf = vec![b'K'];
    // permutation zero: type little endian from bytes 0 and 1, length big endian from 2 and 3
    buf.extend_from_slice(&[0x05, 0x80, 0x00, 13]); // a unicast prefix and no payload
    buf.extend_from_slice(&[0xaa; UNICAST_PREFIX_LEN]);
    let p = read_packet(&buf).expect("unicast with no payload");
    assert_eq!(p.msg_type, 0x8005);
    assert_eq!(p.flags(), 0x80, "the high byte of the type is the flags");
    assert!(p.payload.is_empty(), "exactly the prefix, no payload");

    let mut buf = vec![b'K'];
    buf.extend_from_slice(&[0x05, 0xc0, 0x00, 16]); // type 0xc005, nine prefix bytes and seven payload
    buf.extend_from_slice(&[0xbb; BROADCAST_PREFIX_LEN]);
    buf.extend_from_slice(b"payload");
    let p = read_packet(&buf).expect("signed");
    assert_eq!(p.payload, b"payload");

    // One byte short of the prefix is an error, not a short payload.
    let mut buf = vec![b'K'];
    buf.extend_from_slice(&[0x05, 0x80, 0x00, 12]); // size 12, the prefix needs 13
    buf.extend_from_slice(&[0xcc; 12]);
    assert_eq!(read_packet(&buf), Err(FasttrackError::PrefixTooLong));
}

#[test]
fn an_unflagged_packet_has_no_prefix() {
    let mut buf = vec![b'K'];
    buf.extend_from_slice(&[0x00, 0x00, 0x00, 4]);
    buf.extend_from_slice(b"body");
    let p = read_packet(&buf).expect("unflagged");
    assert_eq!(p.payload, b"body", "nothing is skipped");
    assert_eq!(p.msg_type, 0x0000);
    assert_eq!(p.flags(), 0x00);
}

#[test]
fn the_counter_advances_by_the_real_body_not_the_callers_size() {
    // `write_packet` takes a size for signature compatibility and must ignore it: the length on
    // the wire is the body's, so the counter has to match the length it actually wrote.
    let body = b"12345";
    let mut a = Xinu::new();
    let mut b = Xinu::new();
    let wa = write_packet(&mut a, 0x01, 0, body).expect("a");
    let wb = write_packet(&mut b, 0x01, 999, body).expect("b");
    assert_eq!(wa, wb, "the caller's size never reaches the wire");
    assert_eq!(a.value(), b.value(), "nor the counter");

    // And the counter does move.
    assert_ne!(a.value(), Xinu::new().value());
}
