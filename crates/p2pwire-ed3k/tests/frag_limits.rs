//! The two §4.4 limits the first table never reached: a single first piece over the cap, and a
//! budget that has to be *exceeded* for the eviction to happen at all.

use p2pwire_ed3k::frag::{Accepted, Dropped, Reassembler, MAX_INCOMPLETE_BYTES, MAX_MESSAGE_BYTES};

const EP: (u32, u16) = (0x7f00_0001, 4433);

#[test]
fn a_first_piece_over_fifteen_hundred_bytes_is_dropped() {
    // §4.4: "A message whose pieces total more than 1,500 bytes is dropped." The cap applies
    // when the message is *created*, not only when a later piece pushes it over — otherwise a
    // single 100 KB first piece would sit in the reassembler forever.
    let mut r = Reassembler::new();
    assert_eq!(
        r.accept(EP, 1, 2, 0, vec![0u8; MAX_MESSAGE_BYTES + 1], 0),
        Accepted::Dropped(Dropped::MessageTooLarge)
    );
    assert!(r.is_empty(), "nothing was stored");

    // Exactly 1,500 is a legal first piece.
    assert_eq!(
        r.accept(EP, 2, 2, 0, vec![0u8; MAX_MESSAGE_BYTES], 0),
        Accepted::Piece
    );
}

#[test]
fn the_four_mib_budget_evicts_the_oldest_when_it_is_exceeded() {
    // §4.4: "All incomplete messages together hold ≤ 4 MiB ...; beyond either, oldest
    // dropped." The budget can only be observed by crossing it, so this fills to just under,
    // then adds one more and checks that the total did not grow.
    let mut r = Reassembler::new();
    let piece = vec![0u8; MAX_MESSAGE_BYTES];
    let mut id = 0u64;
    let mut addr = 0x0a00_0000u32;
    while r.bytes() + MAX_MESSAGE_BYTES <= MAX_INCOMPLETE_BYTES {
        // A fresh endpoint per message keeps the per-endpoint cap out of the way.
        assert_eq!(
            r.accept((addr, 1000), id, 2, 0, piece.clone(), 0),
            Accepted::Piece,
            "message {id}"
        );
        id += 1;
        addr += 1;
        assert!(id < 100_000, "the loop must terminate");
    }
    let before_len = r.len();
    let before_bytes = r.bytes();
    assert!(before_bytes > 0);

    // One more message: the budget is now exceeded, so the oldest must go.
    assert_eq!(r.accept((addr, 1000), id, 2, 0, piece, 0), Accepted::Piece);
    assert!(
        r.bytes() <= MAX_INCOMPLETE_BYTES,
        "held {} bytes after adding, budget {MAX_INCOMPLETE_BYTES}",
        r.bytes()
    );
    assert_eq!(
        r.len(),
        before_len,
        "one in, one out: the count cannot grow past the budget"
    );

    // And the evicted one is the OLDEST, so message 0 can no longer be completed in place.
    assert_eq!(
        r.accept((0x0a00_0000, 1000), 0, 2, 1, vec![1u8], 0),
        Accepted::Piece,
        "message 0 was evicted, so this begins a new one"
    );
}
