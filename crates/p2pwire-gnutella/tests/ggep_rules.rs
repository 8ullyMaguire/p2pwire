//! GGEP's flag byte and ID length, against §2.3.1's bit assignments.
//!
//! The low nibble is the ID length, so there is no separate length byte to mask and no
//! "reserved bits 0-4": exactly one bit, bit 4, is reserved, and the three bits above it are
//! the last, COBS and deflate flags.

use p2pwire_gnutella::ggep::{GgepBlock, GgepError};

#[test]
fn bit_four_is_the_only_reserved_bit() {
    // bit 4 with no id length would also be a zero nibble, so name a length to isolate it.
    assert_eq!(
        GgepBlock::parse(&[0x10 | 1, b'a', 0x40]),
        Err(GgepError::ReservedFlag(0x11))
    );
    // Bit 3 is part of the ID length, not reserved: flags 0x0b is an eleven-byte ID.
    let mut eleven = vec![0x80 | 11];
    eleven.extend_from_slice(&[b'z'; 11]);
    eleven.push(0x40);
    assert_eq!(
        GgepBlock::parse(&eleven).expect("eleven is a length").items[0]
            .id
            .len(),
        11
    );
}

#[test]
fn a_zero_id_length_is_refused() {
    // Flags 0x80 (last, length 0): the byte would be 0x00 without the last bit, and the draft
    // forbids a zero byte anywhere in the header.
    assert_eq!(GgepBlock::parse(&[0x80]), Err(GgepError::BadIdLength(0)));
    assert_eq!(GgepBlock::parse(&[0x00]), Err(GgepError::BadIdLength(0)));
}

#[test]
fn a_three_byte_id_with_the_cobs_bit_parses() {
    // flags 0x80 | 0x40 | 3 = the last item, COBS encoded data, three-byte ID.
    let block = GgepBlock::parse(&[0xc3, b'a', b'b', b'c', 0x40]).expect("3-byte id");
    assert_eq!(block.items.len(), 1);
    assert_eq!(block.items[0].id, b"abc");
    assert!(block.items[0].cobs);
    assert!(block.items[0].value.is_empty());
}

#[test]
fn an_item_with_a_value_and_the_last_bit_parses() {
    // flags 0x80 | 1 = last, one-byte ID; length 2 = 0x42; ID 'X'; value "hi".
    let block = GgepBlock::parse(&[0x81, b'X', 0x42, b'h', b'i']).expect("well formed");
    assert_eq!(block.items[0].id, b"X");
    assert_eq!(block.items[0].value.as_slice(), &b"hi"[..]);
}
