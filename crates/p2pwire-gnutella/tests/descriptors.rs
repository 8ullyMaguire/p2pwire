//! Gnutella's header arithmetic and descriptors, pinned to the drafts' byte offsets.
//!
//! The 23-versus-22 header question is settled by arithmetic on the drafts' own offset
//! table rather than by counting from memory, and the test says so.

use p2pwire_gnutella::{
    ggep::{GgepBlock, GgepError, GgepItem},
    kind, make_id, Descriptor, GnuError, Message, Pong, Query, HEADER_LEN,
};

const ID: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xff, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x00,
];

fn msg(kind: u8, payload: Vec<u8>) -> Message {
    Message::new(ID, kind, 7, 0, payload)
}

// ---------------------------------------------------------------------------
// The header is 23 bytes, proven from the offset table
// ---------------------------------------------------------------------------

#[test]
fn the_header_is_twenty_three_bytes_by_the_drafts_own_offsets() {
    // The Gnutella 0.4 and 0.6 drafts both give: Descriptor ID at 0, Payload Descriptor
    // at 16, TTL at 17, Hops at 18, Payload Length at 19 through 22. Those ranges are
    // inclusive, so the header ends at byte 22 and is therefore 23 bytes long:
    //   16 (ID) + 1 (type) + 1 (TTL) + 1 (Hops) + 4 (length) = 23
    // "22-byte header" is a common miscount that puts the length's last byte in the
    // following message.
    assert_eq!(16 + 1 + 1 + 1 + 4, 23);
    assert_eq!(HEADER_LEN, 23);
    assert_eq!(HEADER_LEN, 16 + 1 + 1 + 1 + 4);
}

#[test]
fn the_header_fields_sit_at_the_documented_offsets() {
    let m = Message::new(ID, kind::PING, 7, 2, vec![]);
    let bytes = m.encode();
    assert_eq!(&bytes[0..16], &ID, "ID at 0..16");
    assert_eq!(bytes[16], kind::PING, "type at 16");
    assert_eq!(bytes[17], 7, "TTL at 17");
    assert_eq!(bytes[18], 2, "Hops at 18");
    assert_eq!(&bytes[19..23], &0u32.to_le_bytes(), "length at 19..23");
    assert_eq!(bytes.len(), HEADER_LEN);
}

#[test]
fn the_payload_length_is_little_endian() {
    // The drafts' Note 2: header fields are little-endian. A servent that reads the
    // length big-endian works until a payload crosses 256 bytes, then reads a length of
    // 0x0100 as 65536 and waits forever.
    let m = msg(kind::QUERY, vec![0xaa; 0x0102]);
    let bytes = m.encode();
    assert_eq!(&bytes[19..23], &[0x02, 0x01, 0x00, 0x00], "little-endian");
}

#[test]
fn a_message_round_trips() {
    let m = msg(kind::QUERY, b"payload".to_vec());
    let bytes = m.encode();
    let (back, used) = Message::parse(&bytes).unwrap().unwrap();
    assert_eq!(used, bytes.len());
    assert_eq!(back, m);
}

#[test]
fn a_partial_message_needs_more_bytes() {
    let bytes = msg(kind::PING, vec![]).encode();
    for cut in 0..bytes.len() {
        assert_eq!(Message::parse(&bytes[..cut]).unwrap(), None, "cut at {cut}");
    }
}

#[test]
fn several_messages_parse_back_to_back() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&msg(kind::PING, vec![]).encode());
    buf.extend_from_slice(&msg(kind::QUERY, b"abc".to_vec()).encode());
    buf.extend_from_slice(&msg(kind::BYE, vec![]).encode());
    let (msgs, used) = Message::parse_all(&buf).unwrap();
    assert_eq!(used, buf.len());
    assert_eq!(msgs.len(), 3);
    assert_eq!(msgs[0].kind, kind::PING);
    assert_eq!(msgs[1].payload, b"abc");
    assert_eq!(msgs[2].kind, kind::BYE);
}

#[test]
fn a_trailing_partial_message_is_left_unconsumed() {
    let mut buf = msg(kind::PING, vec![]).encode();
    let partial = msg(kind::QUERY, b"tail".to_vec()).encode();
    buf.extend_from_slice(&partial[..10]);
    let (msgs, used) = Message::parse_all(&buf).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(used, HEADER_LEN);
}

// ---------------------------------------------------------------------------
// TTL and Hops
// ---------------------------------------------------------------------------

#[test]
fn ttl_plus_hops_is_invariant_across_forwarding() {
    // TTL(0) = TTL(i) + Hops(i). Forwarding decrements TTL and increments Hops, so the
    // sum must not change. A servent that increments both (or neither) leaks messages
    // past their intended depth - and keeps forwarding ones whose TTL already hit 0.
    let mut m = msg(kind::QUERY, b"x".to_vec());
    m.ttl = 7;
    m.hops = 0;
    let life = m.life();
    for _ in 0..7 {
        if m.ttl == 0 {
            break;
        }
        m.ttl -= 1;
        m.hops += 1;
        assert_eq!(m.life(), life, "forwarding must preserve TTL + Hops");
    }
    assert_eq!(m.ttl, 0, "after 7 hops the TTL is spent");
    assert_eq!(m.hops, 7);
    assert_eq!(m.life(), 7);
}

#[test]
fn a_message_with_ttl_zero_must_not_be_forwarded() {
    // The drafts: "When the TTL reaches 0, the message will no longer be forwarded (and
    // MUST not)". The codec exposes the value; this documents the rule the caller owes.
    let m = Message::new(ID, kind::QUERY, 0, 7, b"x".to_vec());
    assert_eq!(m.ttl, 0);
    assert_eq!(m.life(), 7);
}

// ---------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------

#[test]
fn a_ping_has_no_payload_and_any_payload_is_refused() {
    assert_eq!(
        Descriptor::parse(kind::PING, &[]).unwrap(),
        Descriptor::Ping
    );
    assert_eq!(
        Descriptor::parse(kind::PING, &[1]),
        Err(GnuError::WrongSize {
            what: "Ping",
            want: 0,
            got: 1
        })
    );
}

#[test]
fn a_pong_carries_a_big_endian_ip_among_little_endian_ints() {
    // The drafts' own example: the IPv4 byte array D0 11 32 04 is 208.17.50.4, i.e. the
    // address is stored big-endian while port, file count and kilobyte count are
    // little-endian. A reader that "fixes" the IP to little-endian logs it backwards.
    let pong = Pong {
        port: 6346,
        ip: [0xd0, 0x11, 0x32, 0x04],
        shared_files: 0x0000_0100,
        shared_kilobytes: 0x0001_0000,
        ggep: None,
    };
    let payload = Descriptor::Pong(pong.clone()).encode();
    assert_eq!(&payload[2..6], &[0xd0, 0x11, 0x32, 0x04], "IP verbatim");
    assert_eq!(
        &payload[6..10],
        &[0x00, 0x01, 0x00, 0x00],
        "files little-endian"
    );
    assert_eq!(
        &payload[10..14],
        &[0x00, 0x00, 0x01, 0x00],
        "kilobytes little-endian"
    );

    let back = Descriptor::parse(kind::PONG, &payload).unwrap();
    assert_eq!(back, Descriptor::Pong(pong));
}

#[test]
fn a_pong_shorter_than_fourteen_bytes_is_refused() {
    assert_eq!(
        Descriptor::parse(kind::PONG, &[0; 13]),
        Err(GnuError::WrongSize {
            what: "Pong",
            want: 14,
            got: 13
        })
    );
}

#[test]
fn a_pong_may_carry_a_ggep_block_from_byte_fourteen() {
    let ggep = GgepBlock {
        items: vec![GgepItem {
            id: b"x".to_vec(),
            value: vec![1, 2, 3],
            cobs: false,
            deflate: false,
        }],
    };
    let mut payload = vec![0u8; 14];
    payload.extend_from_slice(&ggep.encode().unwrap());
    payload[0..2].copy_from_slice(&6346u16.to_le_bytes());

    match Descriptor::parse(kind::PONG, &payload).unwrap() {
        Descriptor::Pong(p) => {
            assert_eq!(p.port, 6346);
            assert_eq!(p.ggep, Some(ggep));
        }
        other => panic!("expected a Pong, got {other:?}"),
    }
}

#[test]
fn a_query_is_a_speed_then_a_nul_terminated_string() {
    let q = Query {
        min_speed: 3,
        criteria: "beatles mp3".into(),
        extensions: vec![],
    };
    let payload = Descriptor::Query(q.clone()).encode();
    assert_eq!(&payload[0..2], &3u16.to_le_bytes());
    assert_eq!(&payload[2..], b"beatles mp3\0");
    assert_eq!(
        Descriptor::parse(kind::QUERY, &payload).unwrap(),
        Descriptor::Query(q)
    );
}

#[test]
fn a_query_without_a_terminating_nul_is_refused() {
    // The NUL is the only boundary: without it, everything that follows would be read
    // as part of the search string.
    let mut payload = 3u16.to_le_bytes().to_vec();
    payload.extend_from_slice(b"no terminator");
    assert_eq!(
        Descriptor::parse(kind::QUERY, &payload),
        Err(GnuError::MissingNul)
    );
}

#[test]
fn a_query_keeps_its_extension_bytes_verbatim() {
    // A servent must forward extensions it does not understand, so the bytes after the
    // NUL are preserved rather than parsed away.
    let ggep = GgepBlock {
        items: vec![GgepItem {
            id: b"x".to_vec(),
            value: Vec::new(),
            cobs: false,
            deflate: false,
        }],
    }
    .encode()
    .unwrap();
    let query = Query {
        min_speed: 0,
        criteria: "ab".into(),
        extensions: ggep.clone(),
    };
    let payload = Descriptor::Query(query.clone()).encode();
    let back = Descriptor::parse(kind::QUERY, &payload).unwrap();
    assert_eq!(back, Descriptor::Query(query));
    match back {
        Descriptor::Query(q) => assert_eq!(q.extensions, ggep),
        _ => unreachable!(),
    }
}

#[test]
fn an_empty_search_string_is_valid() {
    let query = Query {
        min_speed: 0,
        criteria: String::new(),
        extensions: vec![],
    };
    let payload = Descriptor::Query(query.clone()).encode();
    assert_eq!(payload, vec![0, 0, 0], "speed then just the NUL");
    assert_eq!(
        Descriptor::parse(kind::QUERY, &payload).unwrap(),
        Descriptor::Query(query)
    );
}

#[test]
fn a_query_hit_is_parsed_rather_than_forwarded_as_raw_bytes() {
    // This test used to assert the opposite: that QueryHit's payload stayed `Unknown` and
    // round-tripped as opaque bytes, because the result set was not modelled. It is modelled
    // now (`descriptor_bodies.rs`), so the assertion is inverted: a well-formed QueryHit must
    // come back as `Descriptor::QueryHit`, and its re-encoded bytes must match the input.
    //
    // The forwarding guarantee it was protecting is kept: a QueryHit this crate CAN parse
    // still re-encodes to the same bytes, so a relay is unaffected. Only descriptors the
    // crate still does not model (e.g. a vendor type) remain `Unknown`.
    let mut payload = vec![1u8];
    payload.extend_from_slice(&6346u16.to_le_bytes());
    payload.extend_from_slice(&[10, 1, 2, 3]);
    payload.extend_from_slice(&1000u32.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&99u32.to_le_bytes());
    payload.extend_from_slice(b"f.mp3\0\0");
    payload.extend_from_slice(&[7u8; 16]);

    let d = Descriptor::parse(kind::QUERY_HIT, &payload).unwrap();
    assert!(
        matches!(d, Descriptor::QueryHit(_)),
        "a well-formed QueryHit must be parsed, not forwarded blind"
    );
    assert_eq!(d.kind(), kind::QUERY_HIT);
    assert_eq!(d.encode(), payload, "and must re-encode to the same bytes");

    // A descriptor this crate genuinely does not model is still preserved verbatim.
    let other = Descriptor::parse(0x55, b"vendor bytes").unwrap();
    assert_eq!(
        other,
        Descriptor::Unknown {
            kind: 0x55,
            payload: b"vendor bytes".to_vec()
        }
    );
    assert_eq!(other.encode(), b"vendor bytes");
}

#[test]
fn a_ping_message_round_trips_through_a_whole_frame() {
    let m = msg(kind::PING, Descriptor::Ping.encode());
    let framed = m.encode();
    let (back, _) = Message::parse(&framed).unwrap().unwrap();
    assert_eq!(back.descriptor().unwrap(), Descriptor::Ping);
}

#[test]
fn the_id_convention_marks_a_modern_servent() {
    let seed = [0xab; 15];
    let id = make_id(seed);
    assert_eq!(id[8], 0xff, "byte 8 tags a modern servent");
    assert_eq!(id[15], 0x00, "byte 15 is reserved and must be 0");
    assert_eq!(id[..8], seed[..8]);
}

// ---------------------------------------------------------------------------
// GGEP
// ---------------------------------------------------------------------------

#[test]
fn ggep_stops_at_the_last_item_bit_not_at_the_end_of_the_buffer() {
    // The last-item bit is the only block boundary. A parser that reads until the buffer
    // ends consumes whatever follows the GGEP block - in a Pong that is nothing, but in
    // a Query it is another extension block.
    let block = GgepBlock {
        items: vec![GgepItem {
            id: b"a".to_vec(),
            value: Vec::new(),
            cobs: false,
            deflate: false,
        }],
    };
    let mut buf = block.encode().unwrap();
    assert_eq!(buf[0] & 0x80, 0x80);
    buf.extend_from_slice(b"TRAILING GARBAGE");
    // Still parses one item: the flag said stop.
    assert_eq!(GgepBlock::parse(&buf).unwrap(), block);
}

#[test]
fn a_ggep_block_with_no_last_item_bit_is_refused() {
    // Without the terminator the block's length is unknowable, so guessing is worse than
    // refusing.
    let mut bytes = GgepBlock {
        items: vec![GgepItem {
            id: b"a".to_vec(),
            value: Vec::new(),
            cobs: false,
            deflate: false,
        }],
    }
    .encode()
    .unwrap();
    bytes[0] &= 0x7f; // clear the last-item bit
    assert_eq!(GgepBlock::parse(&bytes), Err(GgepError::UnsingalledEnd));
}

#[test]
fn a_reserved_ggep_flag_is_refused() {
    let mut bytes = GgepBlock {
        items: vec![GgepItem {
            id: b"a".to_vec(),
            value: Vec::new(),
            cobs: false,
            deflate: false,
        }],
    }
    .encode()
    .unwrap();
    bytes[0] |= 0x10; // the reserved bit; the low nibble is the id length
    assert_eq!(
        GgepBlock::parse(&bytes),
        Err(GgepError::ReservedFlag(bytes[0]))
    );
}

#[test]
fn an_empty_extension_has_no_absent_variant() {
    // The draft has no has-value bit: the data length is always present, and zero is written
    // as the single chunk 0x40. An item built with no value and one built with an empty value
    // are therefore the same extension on the wire, which is why the struct has one field.
    let plain = GgepBlock {
        items: vec![GgepItem::new(b"a".to_vec(), Vec::new())],
    };
    assert_eq!(plain.encode().unwrap(), vec![0x81, b'a', 0x40]);
    assert_eq!(GgepBlock::parse(&[0x81, b'a', 0x40]).unwrap(), plain);
}

#[test]
fn an_id_length_of_zero_is_refused_because_the_flags_byte_would_be_zero() {
    // The low nibble carries the ID length, so zero means the flags byte is (at most) the
    // last-item bit with no length: "Since this will not be zero, it ensures this byte will
    // not be 0x0". Sixteen cannot be written at all.
    assert_eq!(
        GgepBlock::parse(&[0x80, b'a', 0x40]),
        Err(GgepError::BadIdLength(0))
    );
    assert_eq!(
        GgepBlock {
            items: vec![GgepItem::new(vec![b'a'; 16], Vec::new())]
        }
        .encode(),
        Err(GgepError::BadIdLength(16))
    );
}

#[test]
fn a_cobs_and_a_deflate_flag_are_reported_not_dropped() {
    // Bits 6 and 5 say how the data is encoded, and this crate does not decode either, so the
    // only honest thing it can do is hand the bytes on with the flags attached.
    let bytes = [0xe1, b'a', 0x40 | 2, 0xaa, 0xbb];
    let block = GgepBlock::parse(&bytes).unwrap();
    assert!(block.items[0].cobs);
    assert!(block.items[0].deflate);
    assert_eq!(block.items[0].value, vec![0xaa, 0xbb]);
    assert_eq!(block.encode().unwrap(), bytes.to_vec());
}

#[test]
fn several_ggep_items_round_trip_in_order() {
    let block = GgepBlock {
        items: vec![
            GgepItem {
                id: b"a".to_vec(),
                value: vec![1],
                cobs: false,
                deflate: false,
            },
            GgepItem {
                id: b"bb".to_vec(),
                value: Vec::new(),
                cobs: false,
                deflate: false,
            },
            GgepItem {
                id: b"ccc".to_vec(),
                value: vec![9; 300],
                cobs: false,
                deflate: false,
            },
        ],
    };
    let bytes = block.encode().unwrap();
    assert!(bytes.last().is_some());
    let back = GgepBlock::parse(&bytes).unwrap();
    assert_eq!(back, block);
    assert_eq!(back.items.len(), 3);
    assert_eq!(back.get(b"bb").unwrap().value, Vec::<u8>::new());
    assert_eq!(back.get(b"ccc").unwrap().value.len(), 300);
}
