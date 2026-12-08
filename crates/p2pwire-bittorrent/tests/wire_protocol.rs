//! The peer wire handshake and framing, with the two off-by-one traps pinned.

use p2pwire_bittorrent::wire::{
    encode_message, parse_message, parse_messages, FrameError, Handshake, HandshakeError, Message,
    Reserved, HANDSHAKE_LEN, MAX_MESSAGE,
};

const INFO_HASH: [u8; 20] = [0x11; 20];
const PEER_ID: [u8; 20] = *b"-PW0100-abcdefghijkl";

// ---------------------------------------------------------------------------
// The handshake is a fixed 68 bytes, NOT length-prefixed
// ---------------------------------------------------------------------------

#[test]
fn the_handshake_is_sixty_eight_bytes() {
    let h = Handshake::new(Reserved::NONE, INFO_HASH, PEER_ID);
    let bytes = h.to_bytes();
    assert_eq!(bytes.len(), HANDSHAKE_LEN);
    assert_eq!(HANDSHAKE_LEN, 68);
    // The first byte is the length of the protocol string, not a message length.
    assert_eq!(bytes[0], 19);
    assert_eq!(&bytes[1..20], b"BitTorrent protocol");
}

#[test]
fn the_handshake_round_trips() {
    let h = Handshake::new(
        Reserved::EXTENSION.union(Reserved::DHT),
        INFO_HASH,
        PEER_ID,
    );
    let bytes = h.to_bytes();
    assert_eq!(Handshake::parse(&bytes), Ok(h));
}

#[test]
fn the_handshake_fields_sit_at_the_documented_offsets() {
    let h = Handshake::new(Reserved::EXTENSION, [0x22; 20], [0x33; 20]);
    let b = h.to_bytes();
    assert_eq!(&b[20..28], &Reserved::EXTENSION.0, "reserved at 20..28");
    assert_eq!(&b[28..48], &[0x22; 20], "info_hash at 28..48");
    assert_eq!(&b[48..68], &[0x33; 20], "peer_id at 48..68");
}

#[test]
fn a_short_handshake_needs_more_bytes_and_is_not_an_error() {
    let h = Handshake::new(Reserved::NONE, INFO_HASH, PEER_ID);
    let bytes = h.to_bytes();
    for cut in 0..HANDSHAKE_LEN {
        assert_eq!(
            Handshake::parse(&bytes[..cut]),
            Err(HandshakeError::TooShort(cut)),
            "cut at {cut}"
        );
    }
}

#[test]
fn a_wrong_protocol_string_is_refused() {
    let mut bytes = Handshake::new(Reserved::NONE, INFO_HASH, PEER_ID).to_bytes();
    bytes[1] = b'b'; // "bitTorrent protocol"
    assert_eq!(Handshake::parse(&bytes), Err(HandshakeError::WrongProtocol));
}

#[test]
fn a_wrong_protocol_length_is_refused() {
    let mut bytes = Handshake::new(Reserved::NONE, INFO_HASH, PEER_ID).to_bytes();
    bytes[0] = 20;
    assert_eq!(
        Handshake::parse(&bytes),
        Err(HandshakeError::WrongProtocolLength(20)),
        "a peer speaking a different protocol must be named, not desynchronise the stream"
    );
}

#[test]
fn extra_trailing_bytes_do_not_break_a_handshake() {
    // A peer may send its first message in the same TCP segment; parse must consume
    // exactly 68 bytes and leave the rest.
    let h = Handshake::new(Reserved::NONE, INFO_HASH, PEER_ID);
    let mut buf = h.to_bytes().to_vec();
    buf.extend_from_slice(&encode_message(&Message::new(2, vec![])));
    assert_eq!(Handshake::parse(&buf), Ok(h));
}

// ---------------------------------------------------------------------------
// Reserved bits
// ---------------------------------------------------------------------------

#[test]
fn reserved_bits_are_read_from_the_right_places() {
    assert!(Reserved::EXTENSION.supports_extensions());
    assert!(!Reserved::EXTENSION.supports_dht());
    assert!(Reserved::DHT.supports_dht());
    assert!(!Reserved::DHT.supports_extensions());
    assert!(Reserved::FAST.supports_fast());

    // The bit positions themselves, so a reader can check them against BEP 10.
    assert_eq!(Reserved::EXTENSION.0[5], 0x10);
    assert_eq!(Reserved::DHT.0[7], 0x01);
    assert_eq!(Reserved::FAST.0[7], 0x04);

    // A real peer that sets everything must read as supporting all three.
    let all = Reserved::EXTENSION.union(Reserved::DHT).union(Reserved::FAST);
    assert!(all.supports_extensions() && all.supports_dht() && all.supports_fast());
}

#[test]
fn a_reserved_field_of_zero_supports_nothing() {
    let r = Reserved::NONE;
    assert!(!r.supports_extensions());
    assert!(!r.supports_dht());
    assert!(!r.supports_fast());
    assert!(r.0.iter().all(|b| *b == 0));
}

// ---------------------------------------------------------------------------
// Messages: length-prefixed, and length 0 is a keep-alive
// ---------------------------------------------------------------------------

#[test]
fn a_keep_alive_is_four_zero_bytes_and_has_no_type_byte() {
    let bytes = encode_message(&Message::KeepAlive);
    assert_eq!(bytes, vec![0, 0, 0, 0]);

    let (m, used) = parse_message(&bytes).unwrap().unwrap();
    assert_eq!(m, Message::KeepAlive);
    assert_eq!(used, 4, "exactly the four length bytes");
}

#[test]
fn a_keep_alive_does_not_eat_the_next_messages_length() {
    // The trap: a parser that always reads a type byte after the length reads the
    // next message's first length byte as its type.
    let mut buf = encode_message(&Message::KeepAlive);
    buf.extend_from_slice(&encode_message(&Message::new(2, vec![])));

    let (msgs, used) = parse_messages(&buf).unwrap();
    assert_eq!(used, buf.len());
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0], Message::KeepAlive);
    assert!(msgs[1].is(2), "the second message must be Interested");
}

#[test]
fn the_length_field_counts_the_type_byte() {
    // A 0-length payload message is length 1, not 0.
    let bytes = encode_message(&Message::new(2, vec![]));
    assert_eq!(bytes, vec![0, 0, 0, 1, 2]);

    let bytes = encode_message(&Message::new(6, vec![1, 2, 3, 4]));
    assert_eq!(bytes[0..4], [0, 0, 0, 5], "1 type + 4 payload = 5");
}

#[test]
fn a_message_round_trips() {
    for (id, payload) in [
        (0u8, vec![]),
        (1, vec![]),
        (4, vec![0, 0, 0, 7]),          // have
        (5, vec![0xff, 0x00, 0xf0]),    // bitfield
        (6, vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0]), // request
        (7, vec![9u8; 32]),             // piece
        (20, vec![0, 0, 0, 0]),         // extended
    ] {
        let m = Message::new(id, payload);
        let bytes = encode_message(&m);
        let (back, used) = parse_message(&bytes).unwrap().expect("whole message");
        assert_eq!(back, m);
        assert_eq!(used, bytes.len());
    }
}

#[test]
fn a_partial_message_needs_more_bytes() {
    let bytes = encode_message(&Message::new(7, vec![1, 2, 3, 4, 5]));
    for cut in 0..bytes.len() {
        assert_eq!(parse_message(&bytes[..cut]).unwrap(), None, "cut at {cut}");
    }
    assert!(parse_message(&bytes).unwrap().is_some());
}

#[test]
fn an_absurd_length_is_refused_before_allocating() {
    // 0x7FFFFFFF: without a bound a parser reserves 2 GiB.
    let buf = [0x7f, 0xff, 0xff, 0xff];
    assert_eq!(parse_message(&buf), Err(FrameError::LengthTooLarge(0x7fff_ffff)));
}

#[test]
fn the_bound_itself_is_accepted() {
    // Only the header is present, so no allocation happens; this checks the
    // comparison is not off by one in the safe direction.
    let mut buf = ((MAX_MESSAGE + 1) as u32).to_be_bytes().to_vec();
    buf.extend_from_slice(&[0u8; 4]);
    assert!(matches!(parse_message(&buf), Err(FrameError::LengthTooLarge(_))));

    let buf = (MAX_MESSAGE as u32).to_be_bytes().to_vec();
    assert_eq!(parse_message(&buf).unwrap(), None, "header ok, payload missing");
}

#[test]
fn messages_parse_back_to_back() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&encode_message(&Message::new(0, vec![]))); // choke
    buf.extend_from_slice(&encode_message(&Message::new(1, vec![]))); // unchoke
    buf.extend_from_slice(&encode_message(&Message::KeepAlive));
    buf.extend_from_slice(&encode_message(&Message::new(2, vec![]))); // interested

    let (msgs, used) = parse_messages(&buf).unwrap();
    assert_eq!(used, buf.len());
    assert_eq!(msgs.len(), 4);
    assert!(msgs[0].is(0) && msgs[1].is(1));
    assert_eq!(msgs[2], Message::KeepAlive);
    assert!(msgs[3].is(2));
}

#[test]
fn a_trailing_partial_message_is_left_unconsumed() {
    let mut buf = encode_message(&Message::new(4, vec![0, 0, 0, 1]));
    let partial = encode_message(&Message::new(7, vec![9u8; 10]));
    buf.extend_from_slice(&partial[..6]);
    let (msgs, used) = parse_messages(&buf).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(used, 9, "one whole message: 4 length + 1 type + 4 payload");
}

#[test]
fn every_message_type_round_trips() {
    for id in 0..=255u8 {
        let m = Message::new(id, vec![id; 3]);
        let bytes = encode_message(&m);
        let (back, _) = parse_message(&bytes).unwrap().unwrap();
        assert_eq!(back, m, "type {id}");
    }
}
