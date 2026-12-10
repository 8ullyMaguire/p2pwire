//! The peer-wire message ids, including the two that are not `0..=9`.

use p2pwire_bittorrent::wire::{encode_message, msg, parse_message, Message};

#[test]
fn the_message_id_table_is_the_one_bep_3_and_bep_5_publish() {
    assert_eq!(msg::CHOKE, 0);
    assert_eq!(msg::UNCHOKE, 1);
    assert_eq!(msg::INTERESTED, 2);
    assert_eq!(msg::NOT_INTERESTED, 3);
    assert_eq!(msg::HAVE, 4);
    assert_eq!(msg::BITFIELD, 5);
    assert_eq!(msg::REQUEST, 6);
    assert_eq!(msg::PIECE, 7);
    assert_eq!(msg::CANCEL, 8);
    // BEP 5's DHT port message, which sits in the gap after CANCEL.
    assert_eq!(msg::PORT, 9);
    // BEP 10's extended message, the only id above 9 that is not an assignment.
    assert_eq!(msg::EXTENDED, 20);
}

#[test]
fn an_extended_message_keeps_its_id_through_the_frame() {
    // 20 is the id every libtorrent, qBittorrent and Transmission sends for `ut_metadata`,
    // so a frame that mangles it speaks to nobody.
    let m = Message::Typed {
        id: msg::EXTENDED,
        payload: vec![0, 0, 0, 1, 0x64],
    };
    let wire = encode_message(&m);
    assert_eq!(wire[0..4], [0, 0, 0, 6], "length includes the type byte");
    assert_eq!(wire[4], 20);
    let (back, used) = parse_message(&wire).unwrap().unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(back, m);

    let port = Message::Typed {
        id: msg::PORT,
        payload: vec![0x1f, 0x90],
    };
    let wire = encode_message(&port);
    assert_eq!(wire[4], 9);
    assert_eq!(parse_message(&wire).unwrap().unwrap().0, port);
}

#[test]
fn a_keep_alive_has_no_type_byte() {
    let wire = encode_message(&Message::KeepAlive);
    assert_eq!(wire, [0, 0, 0, 0]);
    let (m, used) = parse_message(&wire).unwrap().unwrap();
    assert_eq!(m, Message::KeepAlive);
    assert_eq!(used, 4);
}
