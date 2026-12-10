//! GGEP as the Gnutella 0.6 draft defines it (§2.3.1, "GGEP Format").
//!
//! The draft's extension header is **flags, ID, data length, data** — four fields, in that
//! order. The ID's length is not a field of its own: it is the low four bits of the flags byte,
//! "since this will not be zero, it ensures this byte will not be 0x0". The flags carry last
//! (bit 7), COBS encoding (bit 6), deflate compression (bit 5), one reserved bit (bit 4), and
//! the ID length in bits 3–0. The data length is always present, in the chunked six-bit form
//! whose boundary cases the draft prints, and that table is the vector set below.

use p2pwire_gnutella::ggep::{
    data_length_bytes, parse_data_length, GgepBlock, GgepError, GgepItem,
};

/// §2.3.1's own boundary table, verbatim.
#[test]
fn the_draft_s_data_length_boundaries() {
    let cases: [(usize, &[u8]); 6] = [
        (0, &[0x40]),
        (63, &[0x7f]),
        (64, &[0x81, 0x40]),
        (4095, &[0xbf, 0x7f]),
        (4096, &[0x81, 0x80, 0x40]),
        (262_143, &[0xbf, 0xbf, 0x7f]),
    ];
    for (value, want) in cases {
        assert_eq!(
            data_length_bytes(value).as_deref(),
            Ok(want),
            "{value} encodes to {want:02x?}"
        );
        assert_eq!(
            parse_data_length(want),
            Ok((value, want.len())),
            "{want:02x?} decodes to {value}"
        );
    }
}

#[test]
fn a_length_chunk_that_never_ends_is_refused() {
    // Two continuation chunks and the buffer ends: no terminator.
    assert_eq!(parse_data_length(&[0x80, 0x80]), Err(GgepError::Truncated));
    // Four chunks is one more than the draft's three, which cap the length at 262143.
    assert_eq!(
        parse_data_length(&[0x80, 0x80, 0x80, 0x80]),
        Err(GgepError::LengthTooLong(0))
    );
    // A byte with neither the continuation nor the terminator bit is not a chunk at all.
    assert_eq!(parse_data_length(&[0x00]), Err(GgepError::Truncated));
}

#[test]
fn one_item_with_no_data_is_flags_id_and_a_zero_length() {
    // Flags = last (0x80) | id length 2, ID "Up", data length 0 = 0x40, no data.
    let bytes = [0x82, b'U', b'p', 0x40];
    let block = GgepBlock::parse(&bytes).expect("the draft's shape");
    assert_eq!(block.items.len(), 1);
    assert_eq!(block.items[0].id, b"Up");
    assert!(
        block.items[0].value.is_empty(),
        "an empty extension is legal"
    );
    assert_eq!(block.encode().unwrap(), bytes.to_vec(), "and round-trips");
}

#[test]
fn two_items_and_the_last_bit_names_the_end() {
    // First: COBS flag (0x40) | id length 1 = 0x41, ID 'H', 21 bytes of data (0x40 | 21).
    let mut bytes = vec![0x41, b'H', 0x40 | 21];
    bytes.extend_from_slice(&[0xaa; 21]);
    // Second: last (0x80) | id length 1 = 0x81, ID 'u', zero bytes.
    bytes.extend_from_slice(&[0x81, b'u', 0x40]);

    let block = GgepBlock::parse(&bytes).expect("parse");
    assert_eq!(block.items.len(), 2);
    assert_eq!(block.items[0].id, b"H");
    assert_eq!(block.items[0].value, vec![0xaa; 21]);
    assert_eq!(block.items[1].id, b"u");
    assert!(block.items[1].value.is_empty());
    assert_eq!(block.encode().unwrap(), bytes);
}

#[test]
fn the_reserved_bit_and_a_zero_id_length_are_refused() {
    // Bit 4 is the draft's reserved bit.
    assert_eq!(
        GgepBlock::parse(&[0x91, b'x', 0x40]),
        Err(GgepError::ReservedFlag(0x91))
    );
    // An ID length of zero in the low nibble.
    assert_eq!(
        GgepBlock::parse(&[0x80, 0x40]),
        Err(GgepError::BadIdLength(0))
    );
}

#[test]
fn a_fifteen_byte_id_is_the_longest() {
    let mut bytes = vec![0x80 | 15];
    bytes.extend_from_slice(&[b'x'; 15]);
    bytes.push(0x40);
    assert_eq!(
        GgepBlock::parse(&bytes).expect("fifteen is legal inside the nibble"),
        GgepBlock {
            items: vec![GgepItem::new(vec![b'x'; 15], Vec::new())]
        }
    );
}
