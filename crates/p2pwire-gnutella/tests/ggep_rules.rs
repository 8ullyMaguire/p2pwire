//! GGEP's flag byte and id length. Two rules had no test; the third mutant is recorded
//! as equivalent in the roadmap, not chased.

use p2pwire_gnutella::ggep::{GgepBlock, GgepError};

#[test]
fn bit_four_is_reserved_too() {
    // 0x10 sits outside the low five bits but inside... no: the low FIVE bits are 0x1f,
    // and 0x10 is one of them. A block whose first byte is 0x10 must be refused.
    assert_eq!(GgepBlock::parse(&[0x10]), Err(GgepError::ReservedFlag(0x10)));
    assert_eq!(GgepBlock::parse(&[0x01]), Err(GgepError::ReservedFlag(0x01)));
}

#[test]
fn a_zero_id_length_is_refused() {
    // Flags 0x80 (last, no value), id_len 0.
    assert_eq!(GgepBlock::parse(&[0x80, 0x00]), Err(GgepError::BadIdLength(0)));
}

#[test]
fn the_id_lengths_high_bit_is_not_part_of_the_length() {
    // id_len byte 0x83 -> length 3, not 131. A legal block with a high-bit id length byte.
    let block = GgepBlock::parse(&[0x80, 0x83, b'a', b'b', b'c']).expect("3-byte id");
    assert_eq!(block.items.len(), 1);
    assert_eq!(block.items[0].id, b"abc");
}

#[test]
fn an_item_with_a_value_and_the_last_bit_parses() {
    // flags 0xa0 = last | has_value, id_len 1, value_len 2, id 'X', value "hi"
    let block = GgepBlock::parse(&[0xa0, 0x01, 0x02, b'X', b'h', b'i']).expect("well formed");
    assert_eq!(block.items[0].id, b"X");
    assert_eq!(block.items[0].value.as_deref(), Some(&b"hi"[..]));
}
