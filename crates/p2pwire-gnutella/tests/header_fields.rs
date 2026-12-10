//! The header's two single-byte fields, and `make_id`'s exact bytes.

use p2pwire_gnutella::{make_id, Message};

#[test]
fn ttl_and_hops_are_distinct_bytes() {
    // ttl is byte 17 and hops is byte 18. A parse that reads them from one another passes any
    // fixture where the two are equal, so this one makes them different.
    let mut msg = Message::new([3u8; 16], 0x00, 7, 2, Vec::new());
    let wire = msg.encode();
    assert_eq!(wire[17], 7, "ttl");
    assert_eq!(wire[18], 2, "hops");

    let (parsed, used) = Message::parse(&wire).unwrap().unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(parsed.ttl, 7);
    assert_eq!(parsed.hops, 2);
    assert_eq!(parsed.life(), 9);

    // Swapping them on the wire must not round-trip to the same message.
    msg.ttl = 2;
    msg.hops = 7;
    assert_ne!(msg.encode(), wire);
}

#[test]
fn make_id_places_the_seed_around_the_marker() {
    // Bytes 0..8 and 9..15 are the seed's first fourteen bytes, index 8 is 0xff and index 15 is
    // reserved zero. Byte 14 of the seed is deliberately unused; a copy one byte off is
    // invisible unless the seed is strictly increasing.
    let mut seed = [0u8; 15];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8 + 1; // 1..=15
    }
    let id = make_id(seed);
    assert_eq!(
        &id[..8],
        &seed[..8],
        "the head is the seed's first eight bytes"
    );
    assert_eq!(id[8], 0xff, "the marker");
    assert_eq!(
        &id[9..15],
        &seed[8..14],
        "the tail is the seed's next six bytes"
    );
    assert_eq!(id[15], 0, "reserved");
    assert_eq!(
        id[14], seed[13],
        "byte 14 is the seed's thirteenth, not its fourteenth"
    );
}
