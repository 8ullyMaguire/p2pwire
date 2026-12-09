//! The two §12.2/§12.3 boundaries the main table missed: an offset exactly at the file
//! size, and a payload of exactly `size` bytes.

use p2pwire_ed3k::transfer::{split_block, Block, BlockRequest, RangeError, BLOCK};

#[test]
fn an_offset_exactly_at_the_file_size_is_past_the_end() {
    // §12.2: "every `offset` is below file size". At the size it is not below it, and the
    // remaining length would be zero — which `min(BLOCK)` would happily accept.
    let size = 2 * BLOCK;
    let at_end = BlockRequest {
        offset: vec![size],
        length: vec![0],
        raw: false,
    };
    assert_eq!(
        at_end.validate(size),
        Err(RangeError::PastEnd { offset: size, file_size: size })
    );

    // One byte lower is a legal one-byte final block.
    let last = BlockRequest {
        offset: vec![size - BLOCK],
        length: vec![BLOCK as u32],
        raw: false,
    };
    assert_eq!(last.validate(size), Ok(()));
}

#[test]
fn a_payload_of_exactly_size_bytes_leaves_nothing() {
    // The boundary `buf.len() == n`: legal, and the remainder is empty.
    let header = Block { offset: 0, size: 4, plain: None };
    let payload = [0xde, 0xad, 0xbe, 0xef];
    let (p, rest) = split_block(&header, &payload).expect("exactly size bytes");
    assert_eq!(p.len(), 4);
    assert!(rest.is_empty(), "nothing follows");

    // One byte fewer is short.
    assert!(split_block(&header, &payload[..3]).is_err());
}
