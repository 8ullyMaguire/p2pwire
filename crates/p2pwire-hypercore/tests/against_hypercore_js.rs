//! Hypercore's wire codec against the real implementation.
//!
//! Every hex string was produced on this host by `hypercore@11` from npm via
//! `/home/alvaro/.hermes/profiles/coding/cache/scratch/hcnode/gen.js`, which calls
//! `compact-encoding`'s encoder on `hypercore/messages`. The output, verbatim:
//!
//! ```text
//! uint:0 00                                  uint:1 01
//! uint:251 fb                                uint:252 fc
//! uint:253 fdfd00                            uint:255 fdff00
//! uint:256 fd0001                            uint:65534 fdfeff
//! uint:65535 fdffff                          uint:65536 fe00000100
//! uint:4294967295 feffffffff
//! handshake 001111111111111111111111111111111111111111111111111111111111111111
//! handshake_seeks 012222222222222222222222222222222222222222222222222222222222222222
//! request_block 0101000000
//! request_all 3ffd2c010207030901fd000402052804
//! data_block 010100000568656c6c6f00
//! no_data 0500
//! no_data_reason 060103
//! want 0064
//! want_any 030101
//! unwant 0064
//! range_one 0209
//! range_many 000904
//! range_drop 010904
//! bitfield 0202ffffffff01000000
//! sync 06000a0c
//! sync_all 1f010000
//! cancel 2a
//! reorg_hint 010203
//! extension 0474657374dead
//! ```
//!
//! The 253/252 discontinuity is visible there: `fc` is one byte, `fd fd 00` is three.

use p2pwire_hypercore::{
    decode_uint, encode_uint, Bitfield, Cancel, Data, DataBlock, Extension, Handshake, NoData, Range,
    ReorgHint, Request, RequestBlock, RequestSeek, RequestUpgrade, Sync, Want,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn uint(n: u64) -> String {
    let mut out = Vec::new();
    encode_uint(n, &mut out);
    hex(&out)
}

// ---------------------------------------------------------------------------
// The varint, against compact-encoding
// ---------------------------------------------------------------------------

#[test]
fn every_varint_boundary_matches_compact_encoding_byte_for_byte() {
    // The vectors are the whole width ladder, including the discontinuity at 253 where the
    // encoding jumps from one byte to three.
    for (n, want) in [
        (0u64, "00"),
        (1, "01"),
        (251, "fb"),
        (252, "fc"),
        (253, "fdfd00"),
        (255, "fdff00"),
        (256, "fd0001"),
        (65534, "fdfeff"),
        (65535, "fdffff"),
        (65536, "fe00000100"),
        (4294967295, "feffffffff"),
    ] {
        assert_eq!(uint(n), want, "encoding {n}");
        let bytes = unhex(want);
        assert_eq!(
            decode_uint(&bytes, 0).unwrap(),
            (n, bytes.len()),
            "decoding {n}"
        );
    }
}

#[test]
fn the_value_252_costs_one_byte_and_253_costs_three() {
    // The trap made explicit: a decoder that assumes "prefix means the value is in the
    // tail" is wrong for the common case, and one that assumes "one byte is enough" is
    // wrong above 252.
    assert_eq!(uint(252).len(), 2);
    assert_eq!(uint(253).len(), 6);
    assert_eq!(decode_uint(&unhex("fc"), 0).unwrap().0, 252);
    assert_eq!(decode_uint(&unhex("fdfd00"), 0).unwrap().0, 253);
}

#[test]
fn the_largest_u64_round_trips() {
    assert_eq!(uint(u64::MAX), "ffffffffffffffffff");
    assert_eq!(decode_uint(&unhex("ffffffffffffffffff"), 0).unwrap().0, u64::MAX);
}

#[test]
fn a_truncated_varint_is_refused_at_every_width() {
    for (bytes, at) in [("fd", 0usize), ("fdff", 0), ("fe", 0), ("feffffff", 0), ("ff", 0), ("ffffffffffffffff", 0)]
    {
        assert_eq!(
            decode_uint(&unhex(bytes), at),
            Err(p2pwire_hypercore::VarintError::Truncated),
            "{bytes} must be truncated"
        );
    }
    assert_eq!(
        decode_uint(&[], 0),
        Err(p2pwire_hypercore::VarintError::Truncated)
    );
}

#[test]
fn a_value_written_in_a_wider_form_than_it_needs_is_refused() {
    // compact-encoding never writes 253 as a 5-byte or 9-byte value, so accepting those
    // would decode bytes the encoder cannot produce - the definition of a non-canonical
    // input, and the thing that makes `encode(decode(x)) == x` fail silently.
    // NOTE: 253 legitimately uses the u16 form, so `fdfd00` is canonical and must parse.
    assert_eq!(decode_uint(&unhex("fdfd00"), 0).unwrap(), (253, 3));

    // A u16 form holding anything <= 0xfc, which the encoder would have written in one
    // byte. `fd fc 00` is 252 in three bytes.
    assert_eq!(
        decode_uint(&unhex("fdfc00"), 0),
        Err(p2pwire_hypercore::VarintError::NonCanonical),
        "a u16 form holding 252"
    );
    assert_eq!(
        decode_uint(&unhex("fd0000"), 0),
        Err(p2pwire_hypercore::VarintError::NonCanonical),
        "a u16 form holding 0"
    );
    assert_eq!(
        decode_uint(&unhex("fefd000000"), 0),
        Err(p2pwire_hypercore::VarintError::NonCanonical),
        "a u32 form holding 253, which the encoder would have written as fd fd 00"
    );
    assert_eq!(
        decode_uint(&unhex("feffff000000"), 0),
        Err(p2pwire_hypercore::VarintError::NonCanonical),
        "a u32 form holding 65535"
    );
    assert_eq!(
        decode_uint(&unhex("ffffffffff00000000"), 0),
        Err(p2pwire_hypercore::VarintError::NonCanonical),
        "a u64 form holding 0xffffffff"
    );
}

// ---------------------------------------------------------------------------
// handshake
// ---------------------------------------------------------------------------

#[test]
fn the_handshake_is_a_flags_varint_and_a_32_byte_capability() {
    let h = Handshake {
        seeks: false,
        capability: [0x11; 32],
    };
    assert_eq!(
        hex(&h.encode()),
        "001111111111111111111111111111111111111111111111111111111111111111"
    );
    assert_eq!(h.encode().len(), 33);
    assert_eq!(Handshake::parse(&h.encode()).unwrap(), (h, 33));

    let seeks = Handshake {
        seeks: true,
        capability: [0x22; 32],
    };
    assert_eq!(
        hex(&seeks.encode()),
        "012222222222222222222222222222222222222222222222222222222222222222"
    );
    assert_eq!(Handshake::parse(&seeks.encode()).unwrap().0, seeks);
}

#[test]
fn a_handshake_missing_capability_bytes_is_refused() {
    assert_eq!(
        Handshake::parse(&[0x00]),
        Err(p2pwire_hypercore::HyperError::Truncated)
    );
    let mut short = vec![0x00];
    short.extend_from_slice(&[0x11; 31]);
    assert_eq!(
        Handshake::parse(&short),
        Err(p2pwire_hypercore::HyperError::Truncated)
    );
}

// ---------------------------------------------------------------------------
// request
// ---------------------------------------------------------------------------

fn empty_request() -> Request {
    Request {
        id: 0,
        fork: 0,
        block: None,
        hash: None,
        seek: None,
        upgrade: None,
        manifest: false,
        priority: 0,
    }
}

#[test]
fn a_request_for_one_block_matches_the_reference_bytes() {
    let r = Request {
        id: 1,
        block: Some(RequestBlock { index: 0, nodes: 0 }),
        ..empty_request()
    };
    assert_eq!(hex(&r.encode()), "0101000000");
    // flags 1, id 1, fork 0, index 0, nodes 0
    assert_eq!(r.encode(), vec![0x01, 0x01, 0x00, 0x00, 0x00]);
    assert_eq!(Request::parse(&r.encode()).unwrap(), (r, 5));
}

#[test]
fn a_request_carrying_every_optional_field_matches_the_reference_bytes() {
    let r = Request {
        id: 300,
        fork: 2,
        block: Some(RequestBlock { index: 7, nodes: 3 }),
        hash: Some(RequestBlock { index: 9, nodes: 1 }),
        seek: Some(RequestSeek {
            bytes: 1024,
            padding: 2,
        }),
        upgrade: Some(RequestUpgrade {
            start: 5,
            length: 40,
        }),
        manifest: true,
        priority: 4,
    };
    let bytes = r.encode();
    assert_eq!(hex(&bytes), "3ffd2c010207030901fd000402052804");

    // flags 0x3f = block|hash|seek|upgrade|manifest|priority, all six bits.
    assert_eq!(bytes[0], 0x3f);
    assert_eq!(Request::parse(&bytes).unwrap(), (r, bytes.len()));
}

#[test]
fn a_request_with_a_manifest_flag_but_no_payload_is_valid() {
    // The manifest flag carries no body in a request: it asks "do you have one?", it does
    // not send one. A decoder that expects 16 bytes after flag 16 consumes the next message.
    let r = Request {
        id: 1,
        manifest: true,
        ..empty_request()
    };
    let bytes = r.encode();
    assert_eq!(hex(&bytes), "100100");
    assert_eq!(Request::parse(&bytes).unwrap(), (r, 3));
}

#[test]
fn a_request_priority_of_zero_is_absent_from_the_wire() {
    // `m.priority ? 32 : 0`: a zero priority sets no flag and writes no byte. Writing it
    // anyway would leave a trailing byte that the next message is read from.
    let with = Request {
        id: 1,
        priority: 0,
        ..empty_request()
    };
    let without = Request {
        id: 1,
        ..empty_request()
    };
    assert_eq!(with.encode(), without.encode());
    // flags, id and fork are always present, so the floor is three bytes - not two.
    assert_eq!(with.encode().len(), 3);

    let p = Request {
        id: 1,
        priority: 9,
        ..empty_request()
    };
    // flags 0x20, id 1, fork 0, then priority 9 - pinned against the reference, which
    // prints 20010009 for this exact message.
    assert_eq!(p.encode(), vec![0x20, 0x01, 0x00, 0x09]);
    assert_eq!(hex(&p.encode()), "20010009");
}

#[test]
fn a_request_with_every_field_absent_is_just_a_flag_and_two_ints() {
    let r = Request {
        id: 5,
        fork: 6,
        ..empty_request()
    };
    assert_eq!(r.encode(), vec![0x00, 0x05, 0x06]);
    assert_eq!(Request::parse(&r.encode()).unwrap(), (r, 3));
}

// ---------------------------------------------------------------------------
// data
// ---------------------------------------------------------------------------

#[test]
fn a_data_message_carrying_a_block_matches_the_reference_bytes() {
    let d = Data {
        request: 1,
        fork: 0,
        block: Some(DataBlock {
            index: 0,
            value: b"hello".to_vec(),
            nodes: vec![],
        }),
        hash: None,
        manifest: None,
    };
    assert_eq!(hex(&d.encode()), "010100000568656c6c6f00");
    // flags 1, request 1, fork 0, index 0, len 5, "hello", node count 0
    assert_eq!(d.encode().len(), 11);
    assert_eq!(Data::parse(&d.encode()).unwrap(), (d, 11));
}

#[test]
fn an_empty_block_value_is_distinguishable_from_no_block_at_all() {
    // Both are legal and they mean different things: an empty block is data, a missing one
    // is not. Only the flag bit separates them, so a decoder keyed on "value is empty"
    // would conflate them.
    let empty = Data {
        request: 4,
        fork: 0,
        block: Some(DataBlock {
            index: 0,
            value: vec![],
            nodes: vec![],
        }),
        hash: None,
        manifest: None,
    };
    let none = Data {
        request: 4,
        fork: 0,
        block: None,
        hash: None,
        manifest: None,
    };
    assert_eq!(empty.encode()[0], 0x01);
    assert_eq!(none.encode()[0], 0x00);
    assert_ne!(empty.encode(), none.encode());
    assert_eq!(Data::parse(&empty.encode()).unwrap().0, empty);
    assert_eq!(Data::parse(&none.encode()).unwrap().0, none);
}

#[test]
fn a_data_block_with_proof_nodes_round_trips() {
    let d = Data {
        request: 2,
        fork: 1,
        block: Some(DataBlock {
            index: 3,
            value: vec![0xaa; 4],
            nodes: vec![
                p2pwire_hypercore::Node {
                    index: 1,
                    size: 2,
                    hash: [0x01; 32],
                },
                p2pwire_hypercore::Node {
                    index: 0,
                    size: 1,
                    hash: [0x02; 32],
                },
            ],
        }),
        hash: None,
        manifest: None,
    };
    let bytes = d.encode();
    assert_eq!(Data::parse(&bytes).unwrap(), (d, bytes.len()));
}

// ---------------------------------------------------------------------------
// noData, want, unwant
// ---------------------------------------------------------------------------

#[test]
fn a_no_data_without_a_reason_writes_a_zero_flags_byte() {
    let n = NoData {
        request: 5,
        reason: 0,
    };
    assert_eq!(hex(&n.encode()), "0500");
    assert_eq!(NoData::parse(&unhex("0500")).unwrap().0, n);
}

#[test]
fn a_no_data_with_a_reason_sets_the_flag_then_the_reason() {
    let n = NoData {
        request: 6,
        reason: 3,
    };
    assert_eq!(hex(&n.encode()), "060103");
    assert_eq!(NoData::parse(&n.encode()).unwrap().0, n);
}

#[test]
fn a_no_data_with_no_flags_byte_at_all_still_parses() {
    // The decoder in the reference reads the flags only `if (state.start < state.end)`, so
    // a bare request id is a valid noData with no reason. Refusing it would drop a message
    // a real peer can send.
    assert_eq!(
        NoData::parse(&unhex("05")).unwrap(),
        (
            NoData {
                request: 5,
                reason: 0
            },
            1
        )
    );
}

#[test]
fn want_and_unwant_omit_the_flags_byte_when_any_is_false() {
    let w = Want {
        start: 0,
        length: 100,
        any: false,
    };
    assert_eq!(hex(&w.encode()), "0064");
    assert_eq!(Want::parse(&w.encode()).unwrap(), (w, 2));

    let any = Want {
        start: 3,
        length: 1,
        any: true,
    };
    assert_eq!(hex(&any.encode()), "030101");
    assert_eq!(Want::parse(&any.encode()).unwrap(), (any, 3));
}

#[test]
fn a_want_whose_flags_byte_is_missing_reads_as_any_false_not_truncation() {
    // This is the whole reason the flags are trailing-and-optional: the common case sends
    // no flags at all, and treating that as a truncated message would drop most wants.
    assert_eq!(
        Want::parse(&unhex("0064")).unwrap(),
        (
            Want {
                start: 0,
                length: 100,
                any: false
            },
            2
        )
    );
}

// ---------------------------------------------------------------------------
// range: the length-1 omission
// ---------------------------------------------------------------------------

#[test]
fn a_range_of_length_one_omits_its_length_and_says_so_in_a_flag() {
    // THE trap. `length: 1` is encoded as flag bit 2 with no length field at all, so the
    // message is two bytes. A decoder that always reads a length consumes the next
    // message's first byte; an encoder that always writes one produces bytes the reference
    // decoder misreads as a longer range.
    let r = Range {
        drop: false,
        start: 9,
        length: 1,
    };
    assert_eq!(hex(&r.encode()), "0209");
    assert_eq!(r.encode(), vec![0x02, 0x09], "two bytes, not three");
    assert_eq!(Range::parse(&r.encode()).unwrap(), (r, 2));
}

#[test]
fn a_range_of_any_other_length_writes_it() {
    let r = Range {
        drop: false,
        start: 9,
        length: 4,
    };
    assert_eq!(hex(&r.encode()), "000904");
    assert_eq!(Range::parse(&r.encode()).unwrap(), (r, 3));

    let d = Range {
        drop: true,
        start: 9,
        length: 4,
    };
    assert_eq!(hex(&d.encode()), "010904");
    assert_eq!(Range::parse(&d.encode()).unwrap(), (d, 3));
}

#[test]
fn a_range_of_length_one_does_not_consume_the_next_messages_byte() {
    // Both messages back to back, and the boundary must land exactly after the range.
    let r = Range {
        drop: false,
        start: 9,
        length: 1,
    };
    let c = Cancel { request: 42 };
    let mut stream = r.encode();
    stream.extend_from_slice(&c.encode());
    assert_eq!(stream, vec![0x02, 0x09, 0x2a]);

    let (back, used) = Range::parse(&stream).unwrap();
    assert_eq!(back, r);
    assert_eq!(used, 2, "the range is two bytes");
    assert_eq!(Cancel::parse(&stream[used..]).unwrap().0, c);
}

#[test]
fn a_range_of_length_one_with_drop_set_uses_both_flags() {
    let r = Range {
        drop: true,
        start: 0,
        length: 1,
    };
    assert_eq!(hex(&r.encode()), "0300");
    assert_eq!(Range::parse(&r.encode()).unwrap().0, r);
}

#[test]
fn a_range_of_length_zero_is_written_explicitly_not_omitted() {
    // Only length 1 is omitted. A zero length writes a zero, which is a different byte
    // pattern from a length of one and must not be conflated.
    let r = Range {
        drop: false,
        start: 9,
        length: 0,
    };
    assert_eq!(hex(&r.encode()), "000900");
    assert_eq!(Range::parse(&r.encode()).unwrap().0, r);
}

// ---------------------------------------------------------------------------
// bitfield, sync, cancel, reorgHint, extension
// ---------------------------------------------------------------------------

#[test]
fn a_bitfield_is_a_start_then_a_byte_length_then_little_endian_words() {
    let b = Bitfield {
        start: 2,
        bitfield: vec![0xffff_ffff, 0x0000_0001],
    };
    assert_eq!(hex(&b.encode()), "0202ffffffff01000000");
    // start 2, byte length 2?? - the second byte is 0x02 only if the length is bytes/4.
    assert_eq!(b.encode()[1], 0x02, "the length is 2, not 8");
    // So the length is a word count here, not a byte count: 2 words = 8 bytes follow.
    // Pinned against the reference, whose `c.uint32array` writes the array length in words.
    assert_eq!(b.encode().len(), 10);
    assert_eq!(Bitfield::parse(&b.encode()).unwrap(), (b, 10));
}

#[test]
fn a_sync_reports_both_lengths_and_all_five_flags() {
    let s = Sync {
        fork: 0,
        length: 10,
        remote_length: 12,
        can_upgrade: false,
        uploading: true,
        downloading: true,
        has_manifest: false,
        allow_push: false,
    };
    assert_eq!(hex(&s.encode()), "06000a0c");
    assert_eq!(s.encode()[0], 0x06, "uploading | downloading");
    assert_eq!(Sync::parse(&s.encode()).unwrap(), (s, 4));

    let all = Sync {
        fork: 1,
        length: 0,
        remote_length: 0,
        can_upgrade: true,
        uploading: true,
        downloading: true,
        has_manifest: true,
        allow_push: true,
    };
    assert_eq!(hex(&all.encode()), "1f010000");
    assert_eq!(all.encode()[0], 0x1f, "all five bits");
    assert_eq!(Sync::parse(&all.encode()).unwrap().0, all);
}

#[test]
fn a_cancel_carries_only_the_request_id() {
    let c = Cancel { request: 42 };
    assert_eq!(hex(&c.encode()), "2a");
    assert_eq!(Cancel::parse(&[0x2a]).unwrap(), (c, 1));
}

#[test]
fn a_reorg_hint_carries_three_integers() {
    let r = ReorgHint {
        from: 1,
        to: 2,
        ancestors: 3,
    };
    assert_eq!(hex(&r.encode()), "010203");
    assert_eq!(ReorgHint::parse(&r.encode()).unwrap(), (r, 3));
}

#[test]
fn an_extension_is_a_name_then_the_raw_remainder() {
    // `c.raw` has no length prefix: everything after the name is the message. So two
    // extensions cannot be concatenated without external framing, and a decoder cannot
    // distinguish "message ended" from "another message starts".
    let e = Extension {
        name: "test".into(),
        message: vec![0xde, 0xad],
    };
    assert_eq!(hex(&e.encode()), "0474657374dead");
    // 1 length byte + 4 name bytes + 2 raw bytes = 7.
    assert_eq!(Extension::parse(&e.encode()).unwrap(), (e, 7));

    let named_only = Extension {
        name: "x".into(),
        message: vec![],
    };
    assert_eq!(hex(&named_only.encode()), "0178");
    assert_eq!(Extension::parse(&named_only.encode()).unwrap().0, named_only);
}

#[test]
fn an_extension_name_that_is_not_utf8_is_refused() {
    let bytes = unhex("01ff");
    assert_eq!(
        Extension::parse(&bytes),
        Err(p2pwire_hypercore::HyperError::NotUtf8)
    );
}

#[test]
fn a_node_hash_shorter_than_32_bytes_is_refused() {
    // The hash is `c.fixed32`: exactly 32 bytes, never fewer. A node whose tail is 31 bytes
    // is truncation, and reading 32 anyway would either panic or steal a byte from the
    // next node.
    // flags block, request 1, fork 0, index 0, value len 1, one byte, node count 1,
    // then index 0, size 0 and 31 hash bytes.
    let mut bytes = vec![0x01, 0x01, 0x00, 0x00, 0x01, 0xaa, 0x01, 0x00, 0x00];
    bytes.extend_from_slice(&[0x11; 31]);
    assert_eq!(
        Data::parse(&bytes),
        Err(p2pwire_hypercore::HyperError::Truncated),
        "a 31-byte hash must not be accepted"
    );

    // The same message with the full 32 bytes is valid, so the test above is not passing
    // for some unrelated reason.
    let mut ok = bytes.clone();
    ok.push(0x11);
    assert!(Data::parse(&ok).is_ok(), "32 bytes must parse");
}

#[test]
fn a_bitfield_whose_body_is_shorter_than_its_word_count_is_refused() {
    // The length is a count of u32 words, so two words need eight bytes after it. Three
    // bytes is truncation, not a short word.
    let bytes = unhex("0002aabbcc");
    assert_eq!(
        Bitfield::parse(&bytes),
        Err(p2pwire_hypercore::HyperError::Truncated)
    );
}

#[test]
fn a_bitfield_word_count_larger_than_the_buffer_is_refused_without_allocating() {
    // A nine-byte count of 0xffffffff words must not reserve 16 GB before discovering the
    // buffer is empty.
    let bytes = unhex("00feffffffff");
    assert_eq!(
        Bitfield::parse(&bytes),
        Err(p2pwire_hypercore::HyperError::Truncated)
    );
}
