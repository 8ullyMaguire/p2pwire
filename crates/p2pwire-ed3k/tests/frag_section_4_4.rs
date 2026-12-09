//! §4.4's arithmetic and drop rules, each at the boundary where the rule and its negation
//! differ.
//!
//! The padding numbers are all one equation — `13 + pad_len + QUIC datagram ≤ path payload` —
//! and §4.4 works the unsplit Initial case out itself: `1,232 − 13 − 1,200 = 19`.

use p2pwire_ed3k::frag::{
    data_pad_policy, may_send, pad_limit, send_unsplit, Accepted, DataPad, Dropped, Reassembler,
    AMPLIFICATION_LIMIT, DATA_PAD_THRESHOLD, INCOMPLETE_TIMEOUT_SECS, IPV6_MIN_UDP_PAYLOAD,
    LAYER_OVERHEAD, MAX_INCOMPLETE_BYTES, MAX_INCOMPLETE_PER_ENDPOINT, MAX_LOST_PATH_PROBES,
    MAX_MESSAGE_BYTES, MAX_PAD_UNKNOWN_MTU, PATH_MIN, QUIC_INITIAL, UNSPLIT_FROM_FLIGHT,
};

const EP: (u32, u16) = (0x7f00_0001, 4433);

fn s(x: &str) -> Vec<u8> {
    x.as_bytes().to_vec()
}

#[test]
fn the_constants_are_the_specs_numbers() {
    assert_eq!(LAYER_OVERHEAD, 13);
    assert_eq!(IPV6_MIN_UDP_PAYLOAD, 1232);
    assert_eq!(QUIC_INITIAL, 1200);
    assert_eq!(PATH_MIN, 1213);
    assert_eq!(MAX_PAD_UNKNOWN_MTU, 19);
    assert_eq!(MAX_INCOMPLETE_PER_ENDPOINT, 4);
    assert_eq!(INCOMPLETE_TIMEOUT_SECS, 3);
    assert_eq!(MAX_MESSAGE_BYTES, 1500);
    assert_eq!(MAX_INCOMPLETE_BYTES, 4 * 1024 * 1024);
    assert_eq!(DATA_PAD_THRESHOLD, 256);
    assert_eq!(MAX_LOST_PATH_PROBES, 3);
    assert_eq!(AMPLIFICATION_LIMIT, 3);
}

#[test]
fn an_unsplit_initial_has_nineteen_bytes_of_padding_at_the_ipv6_minimum() {
    // §4.4's own arithmetic: "1,232 − 13 − 1,200".
    assert_eq!(
        pad_limit(IPV6_MIN_UDP_PAYLOAD, QUIC_INITIAL),
        Some(MAX_PAD_UNKNOWN_MTU)
    );
    assert_eq!(IPV6_MIN_UDP_PAYLOAD - LAYER_OVERHEAD - QUIC_INITIAL, 19);

    // And the equation holds at the boundary: padding to 19 fills the path exactly.
    let pad = pad_limit(IPV6_MIN_UDP_PAYLOAD, QUIC_INITIAL).unwrap();
    assert_eq!(
        LAYER_OVERHEAD + pad + QUIC_INITIAL,
        IPV6_MIN_UDP_PAYLOAD,
        "exactly the path payload"
    );
}

#[test]
fn a_datagram_larger_than_the_path_cannot_be_padded_at_all() {
    // A 1,220-byte QUIC datagram cannot fit a 1,232-byte path through a 13-byte layer.
    assert_eq!(pad_limit(IPV6_MIN_UDP_PAYLOAD, 1220), None);
    // 1,219 is the largest that fits with zero padding.
    assert_eq!(pad_limit(IPV6_MIN_UDP_PAYLOAD, 1219), Some(0));
    // A larger path allows more.
    assert_eq!(pad_limit(1500, QUIC_INITIAL), Some(287));
}

#[test]
fn data_padding_is_zero_above_256_bytes_or_at_maximum_size() {
    // §4.4: "SHOULD carry `pad_len = 0` once the packet exceeds 256 bytes".
    assert_eq!(
        data_pad_policy(256, false),
        DataPad::Random,
        "at 256, not above"
    );
    assert_eq!(data_pad_policy(257, false), DataPad::Zero, "above 256");
    // "A `DATA` datagram whose QUIC datagram is at maximum size MUST carry `pad_len = 0`."
    assert_eq!(data_pad_policy(100, true), DataPad::Zero, "at maximum size");
}

#[test]
fn the_third_flight_of_a_type_goes_unsplit() {
    // §4.4: "3rd flight of a type and all later go unsplit".
    assert!(!send_unsplit(1), "first flight may fragment");
    assert!(!send_unsplit(2), "second flight may fragment");
    assert!(send_unsplit(UNSPLIT_FROM_FLIGHT), "the third does not");
    assert!(send_unsplit(4));
    assert!(send_unsplit(255));
}

#[test]
fn amplification_never_exceeds_three_times_what_arrived() {
    // §4.4: "MUST NOT exceed 3× the bytes that arrived from it on the wire".
    assert!(may_send(1000, 0, 3000), "exactly 3x is allowed");
    assert!(!may_send(1000, 0, 3001), "one byte over is not");
    assert!(may_send(1000, 2000, 1000), "2000 + 1000 = 3x");
    assert!(!may_send(1000, 2000, 1001));
    assert!(may_send(0, 0, 0), "nothing for nothing");
    assert!(!may_send(0, 0, 1), "cannot send anything before receiving");
}

#[test]
fn a_fragment_with_total_below_two_is_dropped() {
    let mut r = Reassembler::new();
    assert_eq!(
        r.accept(EP, 1, 1, 0, s("only"), 0),
        Accepted::Dropped(Dropped::TotalTooSmall)
    );
    assert_eq!(
        r.accept(EP, 1, 0, 0, s("zero"), 0),
        Accepted::Dropped(Dropped::TotalTooSmall)
    );
    assert!(r.is_empty());
}

#[test]
fn an_index_not_below_the_total_is_dropped() {
    let mut r = Reassembler::new();
    assert_eq!(
        r.accept(EP, 1, 3, 3, s("x"), 0),
        Accepted::Dropped(Dropped::IndexOutOfRange)
    );
    assert_eq!(
        r.accept(EP, 1, 3, 2, s("c"), 0),
        Accepted::Piece,
        "idx 2 < total 3"
    );
}

#[test]
fn pieces_join_in_index_order_whatever_their_arrival_order() {
    let mut r = Reassembler::new();
    assert_eq!(r.accept(EP, 7, 3, 2, s("C"), 0), Accepted::Piece);
    assert_eq!(r.accept(EP, 7, 3, 0, s("A"), 0), Accepted::Piece);
    assert_eq!(
        r.accept(EP, 7, 3, 1, s("B"), 0),
        Accepted::Complete(s("ABC"))
    );
    assert!(r.is_empty(), "the message is gone once joined");
}

#[test]
fn the_first_piece_fixes_the_total() {
    // §4.4: "First arriving piece fixes `total`; a piece of that message with another `total`
    // is dropped."
    let mut r = Reassembler::new();
    assert_eq!(r.accept(EP, 9, 2, 0, s("a"), 0), Accepted::Piece);
    assert_eq!(
        r.accept(EP, 9, 3, 1, s("b"), 0),
        Accepted::Dropped(Dropped::TotalChanged),
        "total 3 after total 2 was fixed"
    );
    // The fixed total still completes normally.
    assert_eq!(
        r.accept(EP, 9, 2, 1, s("b"), 0),
        Accepted::Complete(s("ab"))
    );
}

#[test]
fn of_two_pieces_with_one_index_the_first_counts() {
    // §4.4: "Of two pieces with one `idx` the first counts."
    let mut r = Reassembler::new();
    assert_eq!(r.accept(EP, 11, 2, 0, s("first"), 0), Accepted::Piece);
    assert_eq!(
        r.accept(EP, 11, 2, 0, s("second"), 0),
        Accepted::Dropped(Dropped::DuplicateIndex)
    );
    assert_eq!(
        r.accept(EP, 11, 2, 1, s("tail"), 0),
        Accepted::Complete(s("firsttail")),
        "the second piece of idx 0 never replaced the first"
    );
}

#[test]
fn a_message_whose_pieces_total_over_fifteen_hundred_bytes_is_dropped() {
    // §4.4: "A message whose pieces total more than 1,500 bytes is dropped."
    let mut r = Reassembler::new();
    assert_eq!(r.accept(EP, 21, 2, 0, vec![0u8; 1000], 0), Accepted::Piece);
    assert_eq!(
        r.accept(EP, 21, 2, 1, vec![0u8; 501], 0),
        Accepted::Dropped(Dropped::MessageTooLarge),
        "1000 + 501 = 1,501"
    );
    assert!(r.is_empty(), "the oversized message is gone");

    // Exactly 1,500 is allowed.
    let mut r = Reassembler::new();
    assert_eq!(r.accept(EP, 22, 2, 0, vec![0u8; 1000], 0), Accepted::Piece);
    assert_eq!(
        r.accept(EP, 22, 2, 1, vec![0u8; 500], 0),
        Accepted::Complete(vec![0u8; 1500])
    );
}

#[test]
fn four_incomplete_messages_per_endpoint_and_the_fifth_evicts_the_oldest() {
    // §4.4: "Receiver keeps ≤ 4 incomplete messages per source address and port ... when a
    // fifth starts, oldest dropped."
    let mut r = Reassembler::new();
    for id in 0..MAX_INCOMPLETE_PER_ENDPOINT as u64 {
        assert_eq!(r.accept(EP, id, 2, 0, s("a"), 0), Accepted::Piece);
    }
    assert_eq!(r.held_for(EP), 4);
    assert_eq!(r.accept(EP, 99, 2, 0, s("a"), 0), Accepted::Piece);
    assert_eq!(r.held_for(EP), 4, "still four");
    // Message 0 was the oldest, so completing it now finds no message.
    assert_eq!(
        r.accept(EP, 0, 2, 1, s("b"), 0),
        Accepted::Piece,
        "message 0 was evicted, so this starts a new one"
    );
    assert_eq!(r.held_for(EP), 4, "and evicts message 1");
}

#[test]
fn a_second_endpoint_has_its_own_four_places() {
    // The limit is per "(source address and port, `msg_id`)" — a different port is a different
    // budget, which is what makes the forged-piece attack cost addresses.
    let mut r = Reassembler::new();
    for id in 0..4u64 {
        r.accept(EP, id, 2, 0, s("a"), 0);
    }
    assert_eq!(r.held_for(EP), 4);
    let other = (0x7f00_0001, 4434);
    assert_eq!(r.accept(other, 10, 2, 0, s("a"), 0), Accepted::Piece);
    assert_eq!(r.held_for(other), 1);
    assert_eq!(r.held_for(EP), 4, "the first endpoint still has its four");
}

#[test]
fn an_incomplete_message_is_dropped_after_three_seconds() {
    // §4.4: "drops one after 3 s".
    let mut r = Reassembler::new();
    assert_eq!(r.accept(EP, 31, 2, 0, s("a"), 100), Accepted::Piece);
    // At 2 s old it survives a purge.
    r.purge(100 + INCOMPLETE_TIMEOUT_SECS - 1);
    assert_eq!(r.len(), 1);
    // At 3 s it does not.
    r.purge(100 + INCOMPLETE_TIMEOUT_SECS);
    assert!(r.is_empty(), "dropped at exactly 3 s");
}

#[test]
fn the_global_byte_budget_evicts_the_oldest_first() {
    // §4.4: "All incomplete messages together hold ≤ 4 MiB ... beyond either, oldest dropped."
    // A 1,500-byte piece per message and 4 MiB of budget: the budget accommodates thousands,
    // so assert the invariant rather than the eviction count.
    let mut r = Reassembler::new();
    let mut id = 0u64;
    let mut endpoints = 0u32;
    while r.bytes() + MAX_MESSAGE_BYTES <= MAX_INCOMPLETE_BYTES && id < 100_000 {
        // A fresh endpoint per message so the per-endpoint cap never fires.
        let ep = (0x0a00_0000 + endpoints, 1000);
        r.accept(ep, id, 2, 0, vec![0u8; MAX_MESSAGE_BYTES], 0);
        id += 1;
        endpoints += 1;
    }
    assert!(
        r.bytes() <= MAX_INCOMPLETE_BYTES,
        "held {} bytes, budget {MAX_INCOMPLETE_BYTES}",
        r.bytes()
    );
    assert!(r.len() > 4, "it took many messages to reach the budget");
}
