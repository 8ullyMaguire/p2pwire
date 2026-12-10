//! A cache hub's timestamp has two homes: its `/TS` child, or a four-byte tail.
//!
//! Shareaza's `CH` body ends with the address, the port and — for a cache hub that has no
//! `/TS` child — a four-byte timestamp after the port. A tail of any other length carries no
//! timestamp, and inventing one from five bytes would put garbage in `seen`.

use p2pwire_gnutella2::khl::Khl;
use p2pwire_gnutella2::Packet;

fn cache_hub(tail: Vec<u8>, with_ts: bool) -> Packet {
    let mut ch = Packet::new("CH").child(Packet::with_payload("NA", {
        let mut v = vec![10, 0, 0, 5];
        v.extend_from_slice(&6346u16.to_be_bytes());
        v
    }));
    if with_ts {
        ch = ch.child(Packet::with_payload("TS", 4242u32.to_be_bytes().to_vec()));
    }
    ch.payload = tail;
    Packet::new("KHL").child(ch)
}

#[test]
fn a_four_byte_tail_is_the_timestamp() {
    let khl = Khl::from_packet(&cache_hub(vec![0, 0, 0, 9], false)).expect("parse");
    assert_eq!(khl.hubs.len(), 1);
    assert_eq!(khl.hubs[0].seen, Some(9));
}

#[test]
fn a_tail_of_any_other_length_is_not_one() {
    for len in [0, 3, 5, 6] {
        let khl = Khl::from_packet(&cache_hub(vec![0; len], false)).expect("parse");
        assert_eq!(
            khl.hubs[0].seen, None,
            "a {len}-byte tail carries no timestamp"
        );
    }
}

#[test]
fn a_ts_child_wins_over_the_tail() {
    let khl = Khl::from_packet(&cache_hub(vec![0, 0, 0, 9], true)).expect("parse");
    assert_eq!(khl.hubs[0].seen, Some(4242), "the child, not the tail");
}
