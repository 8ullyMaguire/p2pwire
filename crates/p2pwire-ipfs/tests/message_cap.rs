//! A message of exactly the cap: allowed to be framed, and readable back.

use p2pwire_ipfs::{encode_body, frame, varint_encode, Message, MAX_BLOCK, MAX_MESSAGE};

/// Two blocks whose encoding sums to exactly `MAX_MESSAGE`: each costs its tag, a three-byte
/// varint length, and the block itself.
fn message_at_the_cap() -> Message {
    // 2 * (1 + 3 + len) == MAX_MESSAGE, and len must stay under MAX_BLOCK.
    let len = (MAX_MESSAGE - 8) / 2;
    assert!(len <= MAX_BLOCK, "{len} must fit a block");
    Message {
        wantlist: None,
        blocks: vec![vec![0u8; len], vec![0u8; len]],
    }
}

#[test]
fn a_body_of_exactly_the_cap_is_framed() {
    let msg = message_at_the_cap();
    assert_eq!(encode_body(&msg).len(), MAX_MESSAGE);
    let framed = frame(&msg).expect("the cap is inclusive");
    assert_eq!(
        framed.len(),
        varint_encode(MAX_MESSAGE as u64).len() + MAX_MESSAGE
    );

    let (back, used) = Message::decode_framed(&framed).expect("decodes");
    assert_eq!(used, framed.len());
    assert_eq!(back.blocks.len(), 2);
}

#[test]
fn one_byte_past_the_cap_is_refused() {
    let mut msg = message_at_the_cap();
    msg.blocks[1].push(0);
    assert!(frame(&msg).is_err());
}
