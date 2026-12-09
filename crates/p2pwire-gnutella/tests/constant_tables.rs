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
fn a_sixteen_byte_ggep_id_is_the_longest_that_parses() {
    // The existing test refuses 17; with the bound mutated to 15 the 16-byte id is the
    // only input whose verdict changes, and nothing used one.
    let mut bytes = vec![0x80u8, 16];
    bytes.extend_from_slice(b"aaaaaaaaaaaaaaaa");
    let block = GgepBlock::parse(&bytes).expect("sixteen is the maximum, not one past it");
    assert_eq!(block.items.len(), 1);

    let mut past = vec![0x80u8, 17];
    past.extend_from_slice(b"aaaaaaaaaaaaaaaaa");
    assert_eq!(GgepBlock::parse(&past), Err(GgepError::BadIdLength(17)));
}
