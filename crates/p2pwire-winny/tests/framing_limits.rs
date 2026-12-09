//! The frame length's bound, at the bound.

use p2pwire_winny::{Decoder, Encoder, Rc4, MAX_BUFFER};

#[test]
fn a_length_prefix_at_the_buffer_limit_is_a_length_and_not_an_error() {
    // MAX_BUFFER is the largest message the receive buffer will hold, so a prefix of exactly that
    // is a length: the message has simply not arrived yet. A reader that refuses it turns its own
    // bound into a one-byte-smaller protocol.
    let seed = [1u8, 2, 3, 4];
    let mut encoder = Encoder::new(seed, [0xaa, 0xbb]);
    let preamble = encoder.begin();
    assert_eq!(preamble.len(), 6);

    // The prefix is what the sender's keystream turns MAX_BUFFER into; building it directly keeps
    // the test about the bound rather than about four megabytes of payload.
    let mut prefix = (MAX_BUFFER as u32).to_le_bytes().to_vec();
    Rc4::new(&seed).apply(&mut prefix);

    let mut decoder = Decoder::new();
    decoder.feed(&preamble);
    assert_eq!(decoder.seed(), Some(seed));
    decoder.feed(&prefix);
    assert!(
        matches!(decoder.next_message(), Ok(None)),
        "a prefix of exactly MAX_BUFFER is a length whose payload has not arrived"
    );

    // One byte past it is refused, and refused as too large rather than waited for.
    let mut over = ((MAX_BUFFER + 1) as u32).to_le_bytes().to_vec();
    Rc4::new(&seed).apply(&mut over);
    let mut decoder = Decoder::new();
    decoder.feed(&preamble);
    decoder.feed(&over);
    assert!(decoder.next_message().is_err());
}
