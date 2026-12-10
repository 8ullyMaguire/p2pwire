//! Two tables nothing compared to the draft: the function byte and the GGEP id bound.

use p2pwire_gnutella::ggep::{GgepBlock, GgepError};
use p2pwire_gnutella::kind;

#[test]
fn the_function_bytes_are_the_drafts() {
    assert_eq!(kind::PING, 0x00);
    assert_eq!(kind::PONG, 0x01);
    assert_eq!(kind::BYE, 0x02);
    assert_eq!(kind::PUSH, 0x40);
    assert_eq!(kind::QUERY, 0x80);
    assert_eq!(kind::QUERY_HIT, 0x81);
}

#[test]
fn a_fifteen_byte_ggep_id_is_the_longest_the_nibble_can_express() {
    // The ID length is the flags byte's low nibble (§2.3.1), so fifteen is the largest value
    // it can hold. Sixteen is not "one past the maximum": 16 is bit 4, the reserved bit, so a
    // writer trying to say sixteen says something else entirely.
    let mut bytes = vec![0x80u8 | 15];
    bytes.extend_from_slice(&[b'a'; 15]);
    bytes.push(0x40);
    let block = GgepBlock::parse(&bytes).expect("fifteen fits the nibble");
    assert_eq!(block.items[0].id.len(), 15);

    assert_eq!(
        GgepBlock::parse(&[0x80u8 | 16]),
        Err(GgepError::ReservedFlag(0x90)),
        "sixteen in the nibble is the reserved bit, not a length"
    );
}
