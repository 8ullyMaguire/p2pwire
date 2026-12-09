//! §9.3 `ReachTest` against `protoc` (libprotoc 36.1) plus the invariants and limits the prose
//! fixes.
//!
//! Oracles:
//!
//! ```text
//! ReachTest{target_id, target_ep 7f0000011ae1, nonce 0x0102030405060708, ok}
//!   0a10 00112233445566778899aabbccddeeff 1206 7f0000011ae1 19 0807060504030201 2001
//! ReachTest{nonce 0x0102030405060708}            19 0807060504030201
//! ReachTest{nonce, ok=false}                     19 0807060504030201   (false is omitted)
//! ```
//!
//! The `19 0807060504030201` half is the trap: `fixed64` travels **little-endian**, so the number
//! `0x0102030405060708` appears on the wire as `08 07 06 … 01`, while the `PROBE` datagram carries
//! the same number big-endian as `01 02 03 … 08`.

use p2pwire_ed3k::addr::{Addr, Endpoint};
use p2pwire_ed3k::messages::HelloError;
use p2pwire_ed3k::reach::{
    a_may_ask, asker_covers_a, b_may_probe, may_forward, may_try_another_b, probe_counts,
    probe_host_counts, reaches_open, ReachTest, ASKER_WAIT_MS, A_ASKS_PER_ADDR_PER_MIN,
    B_PROBES_PER_EP_PER_MIN, OPEN_SITES, PER_B_WAIT_MS, PROBE_AFTER_ANSWER_MS,
    PROBE_AFTER_REQUEST_MS, PROBE_HOST_QUIET_MS, REACH_MORE_B,
};

const TARGET: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const EP: [u8; 6] = [0x7f, 0x00, 0x00, 0x01, 0x1a, 0xe1];
const NONCE: u64 = 0x0102_0304_0506_0708;

/// `protoc`'s forwarded form: target_id, target_ep, nonce — and NO `ok`, which only an answer
/// carries.
const PROTOC_FWD: &[u8] = &[
    0x0a, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x12, 0x06, 0x7f, 0x00, 0x00, 0x01, 0x1a, 0xe1, 0x19, 0x08, 0x07, 0x06, 0x05, 0x04,
    0x03, 0x02, 0x01,
];
/// `protoc`'s `{nonce, ok:true}`.
const PROTOC_ANSWER_OK: &[u8] = &[
    0x19, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x20, 0x01,
];
const PROTOC_ASK: &[u8] = &[0x19, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01];

#[test]
fn the_forwarded_form_matches_protoc() {
    let m = ReachTest::forward(TARGET, &EP, NONCE);
    assert_eq!(m.encode(), PROTOC_FWD, "a forwarded request carries no ok");
    assert_eq!(ReachTest::decode(PROTOC_FWD).unwrap(), m);
}

#[test]
fn the_askers_request_matches_protoc_and_carries_no_endpoint() {
    let m = ReachTest::ask(NONCE);
    assert_eq!(m.encode(), PROTOC_ASK, "protoc omits the empty fields");
    let d = ReachTest::decode(PROTOC_ASK).unwrap();
    assert_eq!(d, m);
    assert!(
        d.target_id.is_empty(),
        "the asker never supplies an endpoint"
    );
    assert!(d.target_ep.is_empty());
}

#[test]
fn a_false_ok_is_omitted_exactly_as_protoc_omits_it() {
    // proto3 does not write a default: protoc's `ok=false` message is byte-identical to the
    // message with no `ok` field at all.
    assert_eq!(ReachTest::answer(NONCE, false).encode(), PROTOC_ASK);
    assert_eq!(ReachTest::answer(NONCE, true).encode(), PROTOC_ANSWER_OK);
    assert!(ReachTest::decode(PROTOC_ANSWER_OK).unwrap().ok);
}

#[test]
fn the_nonce_is_little_endian_on_this_wire_and_big_endian_in_the_probe() {
    let m = ReachTest::ask(NONCE);
    assert_eq!(m.nonce_be(), [1, 2, 3, 4, 5, 6, 7, 8], "the PROBE's order");
    // On the protobuf wire the same number is little-endian.
    assert_eq!(&m.encode()[1..], &[8, 7, 6, 5, 4, 3, 2, 1]);
    // And the round trip preserves the number, not the bytes.
    assert_eq!(ReachTest::decode(&m.encode()).unwrap().nonce, NONCE);
}

#[test]
fn a_forwarded_request_is_never_re_forwarded() {
    // "A request arriving with target_id set is never re-forwarded."
    assert!(may_forward(&ReachTest::ask(NONCE)));
    assert!(!may_forward(&ReachTest::forward(TARGET, &EP, NONCE)));
    // An answer has no target either, but it is not a request to forward.
    assert!(may_forward(&ReachTest::answer(NONCE, true)));
}

#[test]
fn a_tries_two_more_b_after_a_decline_and_the_askers_ten_seconds_cover_it() {
    assert_eq!(REACH_MORE_B, 2);
    assert!(may_try_another_b(0));
    assert!(may_try_another_b(1));
    assert!(!may_try_another_b(2), "two more is the limit");
    // "Asker waits 10 s ... (covers A's 3 waits)": A's first B plus two more, 3 s each.
    assert!(asker_covers_a());
    assert_eq!((REACH_MORE_B as u64 + 1) * PER_B_WAIT_MS, 9_000);
    assert!(9_000 <= ASKER_WAIT_MS);
}

#[test]
fn a_probe_counts_five_seconds_after_the_answer_or_ten_after_a_silent_request() {
    let asked = 100_000;
    let answered = asked + 4_000;
    // After an answer: the window runs from the answer.
    assert!(probe_counts(
        answered + PROBE_AFTER_ANSWER_MS,
        asked,
        Some(answered)
    ));
    assert!(!probe_counts(
        answered + PROBE_AFTER_ANSWER_MS + 1,
        asked,
        Some(answered)
    ));
    // With no answer: from the request.
    assert!(probe_counts(asked + PROBE_AFTER_REQUEST_MS, asked, None));
    assert!(!probe_counts(
        asked + PROBE_AFTER_REQUEST_MS + 1,
        asked,
        None
    ));
    // The two windows differ, so swapping them is visible: with an answer at +4 s the answer
    // window closes at +9 s, while the request window closes at +10 s, so +9.5 s falls between.
    assert!(probe_counts(asked + 9_500, asked, None), "request window");
    assert!(
        !probe_counts(asked + 9_500, asked, Some(answered)),
        "answer window, 5 s after +4 s"
    );
}

#[test]
fn a_probe_from_a_host_the_asker_recently_contacted_proves_nothing() {
    // "only if from a host the asker sent nothing to in the last 60 min".
    assert_eq!(PROBE_HOST_QUIET_MS, 60 * 60 * 1000);
    assert!(!probe_host_counts(PROBE_HOST_QUIET_MS - 1));
    assert!(probe_host_counts(PROBE_HOST_QUIET_MS));
}

#[test]
fn two_sites_are_needed_to_become_open() {
    assert_eq!(OPEN_SITES, 2);
    assert!(!reaches_open(0));
    assert!(!reaches_open(1), "one site can be a dishonest A");
    assert!(reaches_open(2));
    assert!(reaches_open(3));
}

#[test]
fn the_two_rate_limits_are_one_and_two_per_minute() {
    assert_eq!(A_ASKS_PER_ADDR_PER_MIN, 1);
    assert!(a_may_ask(0));
    assert!(!a_may_ask(1), "A asks once per asker address per minute");
    assert_eq!(B_PROBES_PER_EP_PER_MIN, 2);
    assert!(b_may_probe(0));
    assert!(b_may_probe(1));
    assert!(
        !b_may_probe(2),
        "B probes at most twice per endpoint per minute"
    );
}

#[test]
fn a_target_endpoint_is_checked_by_the_same_predicate_as_any_other_address() {
    // "MUST be an acceptable address (§8.2 (7), and (8) in a named network)" — §9.3 defers to
    // §8.2, so the predicate is `Addr::acceptable` and not a second copy of the rule. This test
    // exists to pin the DEFERENCE: if §9.3 ever grew its own list, these lines would drift from
    // `addr_section_8`.
    let ep = |a: [u8; 4], port: u16| Endpoint {
        addr: Addr::V4(a),
        port,
    };
    assert!(ep([203, 0, 114, 7], 6881).acceptable(false, false));
    let private = ep([192, 168, 1, 1], 6881);
    assert!(!private.acceptable(false, false), "not global unicast");
    assert!(private.acceptable(true, false), "a named network takes it");
    assert!(
        !ep([198, 51, 100, 1], 6881).acceptable(true, false),
        "documentation stays out"
    );
    assert!(
        !ep([203, 0, 114, 7], 0).acceptable(true, true),
        "port zero is never acceptable, whatever the address"
    );
}

#[test]
fn an_unknown_field_is_ignored_like_any_other_message() {
    // §16 applies here too.
    let mut v = PROTOC_ASK.to_vec();
    v.extend_from_slice(&[0xc8, 0x06, 0x2a]);
    assert_eq!(ReachTest::decode(&v).unwrap(), ReachTest::ask(NONCE));
}

#[test]
fn a_truncated_fixed64_is_malformed() {
    let mut v = PROTOC_ASK.to_vec();
    v.truncate(5);
    assert_eq!(ReachTest::decode(&v), Err(HelloError::Malformed));
}
