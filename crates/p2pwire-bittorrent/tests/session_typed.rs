//! The typed messages' ids and field order, where a round trip cannot help.
//!
//! `cancel` and `request` share a twelve-byte shape, so a swapped pair is still twelve bytes and
//! still parses — only the named fields tell you which is which. And `interested` is a bare id
//! with no payload, so nothing but the id itself says what it means.

use p2pwire_bittorrent::session::{
    cancel, choke, interested, parse_piece, parse_request, piece, request, unchoke,
};
use p2pwire_bittorrent::wire::Message;

fn typed(m: Message) -> (u8, Vec<u8>) {
    match m {
        Message::Typed { id, payload } => (id, payload),
        Message::KeepAlive => panic!("not a keep-alive"),
    }
}

#[test]
fn a_request_and_a_cancel_are_index_then_offset_then_length() {
    let (id, payload) = typed(request(0x0102_0304, 0x0506_0708, 0x0000_4000));
    assert_eq!(id, 6, "request");
    assert_eq!(
        payload,
        &[1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x40, 0],
        "index, then offset, then length, each big endian"
    );
    assert_eq!(
        parse_request(&request(0x0102_0304, 0x0506_0708, 0x0000_4000)),
        Some((0x0102_0304, 0x0506_0708, 0x0000_4000))
    );

    let (id, payload) = typed(cancel(0x0102_0304, 0x0506_0708, 0x0000_4000));
    assert_eq!(id, 8, "cancel");
    assert_eq!(
        payload,
        &[1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x40, 0],
        "the same shape as a request, and in the same order"
    );
}

#[test]
fn a_piece_is_index_then_offset_then_the_block() {
    let (id, payload) = typed(piece(7, 0x2000, b"abc"));
    assert_eq!(id, 7);
    assert_eq!(payload, &[0, 0, 0, 7, 0, 0, 0x20, 0, b'a', b'b', b'c']);
    assert_eq!(
        parse_piece(&piece(7, 0x2000, b"abc")),
        Some((7, 0x2000, &b"abc"[..]))
    );
    // A piece with no block at all is still a legal message: eight bytes of header.
    assert_eq!(
        parse_piece(&piece(7, 0x2000, b"")),
        Some((7, 0x2000, &[][..]))
    );
}

#[test]
fn the_bare_ids_are_what_they_say() {
    for (m, want, name) in [
        (choke(), 0u8, "choke"),
        (unchoke(), 1, "unchoke"),
        (interested(), 2, "interested"),
    ] {
        let (id, payload) = typed(m);
        assert_eq!(id, want, "{name}");
        assert!(payload.is_empty(), "{name} has no payload");
    }
}
