//! RetroShare's `RsItem` packet framing and the serialiser's primitive encodings.
//!
//! RetroShare is friend-to-friend: you only connect to peers you have exchanged certificates with,
//! and file sharing, chat and forums all travel over that authenticated mesh. Every message on the
//! wire is an `RsItem`: an 8-byte header and a payload.
//!
//! # The header
//!
//! | bytes | field |
//! |---|---|
//! | 0..4 | the type word, **big-endian** |
//! | 4..8 | the packet size, **big-endian**, **including these 8 bytes** |
//!
//! The type word packs four bytes: `version << 24 | class << 16 | type << 8 | subtype`.
//!
//! # The traps
//!
//! * The size **includes the header**. `setRsItemHeader(data, tlvsize, type, tlvsize)` passes the
//!   same value for the buffer size and the declared size, and `deserialise` compares the declared
//!   size against the bytes available - so a packet declaring only its payload would be rejected
//!   by every peer, and one that declared the payload but was read as though including it would
//!   drop 8 bytes off the end.
//! * Integers are **big-endian**: `setRawUInt32` calls `htonl`.
//! * `MAX_SERIAL_SIZE` is **262143** (2^18 - 1), and `deserialise` rejects anything larger before
//!   looking at it - so a crate that happily produced a 1 MiB item would produce a packet no peer
//!   accepts.
//! * A type is matched to its serialiser by **masking progressively**: `& 0xFFFFFF00`, then
//!   `& 0xFFFF0000`, then `& 0xFF000000`. A serialiser registered for a whole service catches every
//!   subtype under it, which is why the subtype is not part of the first lookup.
//!
//! # Not implemented
//!
//! PGP certificate exchange, the TLS-over-UDP transport, the GXS group/topic layers, and the
//! individual file-transfer and chat item types.
//!
//! Sources: libretroshare's `serialiser/rsserial.cc`, `rsserial.h`, `rsbaseserial.cc` and
//! `rsitems/rsitem.h`, from <https://github.com/RetroShare/libretroshare>.

use p2pwire_retroshare::{
    parse_packet, serialise_packet, RsItemHeader, RsSerializeError, MAX_SERIAL_SIZE,
    RS_HEADER_LEN,
};

// ---------------------------------------------------------------------------
// the header
// ---------------------------------------------------------------------------

#[test]
fn the_header_is_eight_bytes_type_then_size_both_big_endian() {
    // setRsItemHeader writes type at offset 0 and size at offset 4, each through setRawUInt32,
    // which is `htonl`. Big-endian is worth asserting because the size field's byte order is the
    // difference between a 128-byte packet and a 2 GiB one.
    let h = RsItemHeader::new(0x01020304, 16);
    let bytes = h.to_bytes();
    assert_eq!(bytes.len(), RS_HEADER_LEN);
    assert_eq!(bytes, [0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x10]);

    let back = RsItemHeader::from_bytes(&bytes).unwrap();
    assert_eq!(back.type_id, 0x01020304);
    assert_eq!(back.size, 16);
}

#[test]
fn the_type_word_packs_version_class_type_and_subtype() {
    // rsitem.h: "type = (ver << 24) + (cls << 16) + (t << 8) + subtype", and PacketVersion is
    // `type >> 24`, PacketClass `(type >> 16) & 0xFF`, PacketType `(type >> 8) & 0xFF`,
    // PacketSubType `type & 0xFF`.
    let t = RsItemHeader::pack_type(0xAB, 0xCD, 0xEF, 0x12);
    assert_eq!(t, 0xABCDEF12);
    let h = RsItemHeader::new(t, 8);
    assert_eq!(h.version(), 0xAB);
    assert_eq!(h.class(), 0xCD);
    assert_eq!(h.kind(), 0xEF);
    assert_eq!(h.subtype(), 0x12);
    // PacketService is the middle 16 bits: class and type together.
    assert_eq!(h.service(), 0xCDEF);
}

#[test]
fn the_declared_size_includes_the_header() {
    // This is the single most load-bearing rule here. `setRsItemHeader(data, tlvsize, id, tlvsize)`
    // passes one value for both, and `deserialise` rejects a packet whose declared size exceeds the
    // bytes available. So a 100-byte payload is a 108-byte packet.
    let payload = vec![0xAAu8; 100];
    let packet = serialise_packet(0x00010001, &payload).unwrap();
    assert_eq!(packet.len(), 108, "8 header + 100 payload");
    assert_eq!(
        RsItemHeader::from_bytes(&packet[..8]).unwrap().size,
        108,
        "the size field counts the header"
    );

    // And parsing gives back the payload without the header.
    let (h, body) = parse_packet(&packet).unwrap();
    assert_eq!(h.size as usize, packet.len());
    assert_eq!(body, &payload[..]);
}

#[test]
fn an_empty_payload_is_an_eight_byte_packet() {
    let packet = serialise_packet(0x00010001, &[]).unwrap();
    assert_eq!(packet.len(), 8);
    assert_eq!(packet[4..], [0, 0, 0, 8]);
    let (h, body) = parse_packet(&packet).unwrap();
    assert_eq!(h.size, 8);
    assert!(body.is_empty());
}

#[test]
fn a_packet_above_max_serial_size_is_refused() {
    // rsserial.h: `static constexpr uint32_t MAX_SERIAL_SIZE = 262143; /* 2^18 -1 */`, and
    // deserialise rejects anything larger outright. Producing one would be a packet no peer takes.
    assert_eq!(MAX_SERIAL_SIZE, 262_143);
    let biggest = vec![0u8; MAX_SERIAL_SIZE as usize - RS_HEADER_LEN];
    assert!(
        serialise_packet(0x00010001, &biggest).is_ok(),
        "exactly MAX_SERIAL_SIZE is legal"
    );

    let too_big = vec![0u8; MAX_SERIAL_SIZE as usize - RS_HEADER_LEN + 1];
    assert_eq!(
        serialise_packet(0x00010001, &too_big),
        Err(RsSerializeError::TooLarge)
    );

    // And the decode side: a header declaring more than the limit is refused before allocation.
    let mut raw = vec![0u8; 8];
    raw[..4].copy_from_slice(&0x00010001u32.to_be_bytes());
    raw[4..].copy_from_slice(&(MAX_SERIAL_SIZE + 1).to_be_bytes());
    assert_eq!(parse_packet(&raw), Err(RsSerializeError::TooLarge));
}

#[test]
fn a_truncated_packet_is_refused_rather_than_partially_read() {
    // deserialise compares the declared size against the bytes available; a short buffer is not a
    // packet with a missing tail, it is not a packet.
    let packet = serialise_packet(0x00010001, &[7u8; 50]).unwrap();
    assert_eq!(
        parse_packet(&packet[..packet.len() - 1]),
        Err(RsSerializeError::Truncated)
    );
    // A buffer shorter than the header at all.
    assert_eq!(parse_packet(&[0u8; 7]), Err(RsSerializeError::Truncated));
    // And trailing bytes past the declared size are not silently consumed: the packet says where
    // it ends.
    let mut longer = packet.clone();
    longer.extend_from_slice(&[0xFF; 20]);
    let (_, body) = parse_packet(&longer).unwrap();
    assert_eq!(body.len(), 50, "the payload, not the padding after it");
}

#[test]
fn a_declared_size_smaller_than_the_header_is_refused() {
    // setRsItemHeader refuses `size < 8`, so a peer sending 0 or 7 is malformed. Treating it as an
    // empty payload would underflow the payload length.
    let mut raw = vec![0u8; 8];
    raw[..4].copy_from_slice(&0x00010001u32.to_be_bytes());
    for bad in [0u32, 1, 7] {
        raw[4..].copy_from_slice(&bad.to_be_bytes());
        assert_eq!(
            parse_packet(&raw),
            Err(RsSerializeError::SizeBelowHeader),
            "a declared size of {bad}"
        );
    }
    // 8 is the minimum legal packet.
    raw[4..].copy_from_slice(&8u32.to_be_bytes());
    assert!(parse_packet(&raw).is_ok());
}

// ---------------------------------------------------------------------------
// the primitive encodings
// ---------------------------------------------------------------------------

#[test]
fn integers_are_big_endian_at_each_width() {
    // rsbaseserial.cc's setRawUInt32 calls htonl; the 16- and 64-bit forms follow it.
    assert_eq!(p2pwire_retroshare::put_u16(0x1234), [0x12, 0x34]);
    assert_eq!(p2pwire_retroshare::put_u32(0x12345678), [0x12, 0x34, 0x56, 0x78]);
    assert_eq!(
        p2pwire_retroshare::put_u64(0x0102030405060708),
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
}

#[test]
fn a_string_is_a_16_bit_length_then_its_bytes() {
    // RsTlvStringBase serialises the length as a uint16 followed by the bytes, with no NUL - the
    // length carries the size, so an embedded NUL is data.
    let s = p2pwire_retroshare::put_string(b"hello").unwrap();
    assert_eq!(s, [0x00, 0x05, b'h', b'e', b'l', b'l', b'o']);

    // An empty string is a zero length and nothing else.
    assert_eq!(p2pwire_retroshare::put_string(b"").unwrap(), [0x00, 0x00]);

    // A string longer than a uint16 can describe is refused rather than truncated.
    let huge = vec![b'x'; 65_536];
    assert_eq!(
        p2pwire_retroshare::put_string(&huge),
        Err(RsSerializeError::StringTooLong)
    );
}

#[test]
fn a_string_whose_length_prefix_overruns_the_buffer_is_refused() {
    // A uint16 length of 5 with only 3 bytes behind it. Reading it anyway would hand the caller a
    // string built from whatever followed in the stream - the classic length-prefix overread.
    assert_eq!(
        p2pwire_retroshare::get_string(&[0x00, 0x05, b'a', b'b', b'c']),
        Err(RsSerializeError::Truncated)
    );
    // A buffer too short even for the length prefix.
    assert_eq!(
        p2pwire_retroshare::get_string(&[0x00]),
        Err(RsSerializeError::Truncated)
    );
    // And an empty buffer.
    assert_eq!(
        p2pwire_retroshare::get_string(&[]),
        Err(RsSerializeError::Truncated)
    );
}

#[test]
fn a_string_with_an_embedded_nul_round_trips_intact() {
    // The reason the length prefix exists: an NUL inside the value is data, not a terminator.
    let raw = p2pwire_retroshare::put_string(b"a\x00b").unwrap();
    assert_eq!(raw, [0x00, 0x03, b'a', 0x00, b'b']);
    let (s, used) = p2pwire_retroshare::get_string(&raw).unwrap();
    assert_eq!(s, b"a\x00b");
    assert_eq!(used, raw.len());
}

// ---------------------------------------------------------------------------
// serialiser matching
// ---------------------------------------------------------------------------

#[test]
fn a_type_is_matched_by_progressive_masking() {
    // RsSerialiser::serialise tries `& 0xFFFFFF00`, then `& 0xFFFF0000`, then `& 0xFF000000`. So a
    // serialiser registered for 0xFFFF0000 catches every subtype and type under that service, and
    // the subtype is never part of the first lookup. Getting the order wrong means a service
    // serialiser never matches a specific subtype.
    assert_eq!(p2pwire_retroshare::match_key(0xABCDEF12, 0), 0xABCDEF00);
    assert_eq!(p2pwire_retroshare::match_key(0xABCDEF12, 1), 0xABCD0000);
    assert_eq!(p2pwire_retroshare::match_key(0xABCDEF12, 2), 0xAB000000);
    // The subtypes of one service all collapse to the same first key.
    assert_eq!(
        p2pwire_retroshare::match_key(0xABCDEF01, 0),
        p2pwire_retroshare::match_key(0xABCDEFFF, 0)
    );
}
