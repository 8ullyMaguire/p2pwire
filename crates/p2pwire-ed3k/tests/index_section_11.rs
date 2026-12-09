//! §11's client-side index-node rules: the redial backoff, its reset, the keepalive interval,
//! the jitter, the search fan-out and the refusal a node's own publisher bound must use.

use p2pwire_ed3k::index::{
    jittered_ms, may_ask_other_index_nodes, own_bound_refusal, ping_interval_ms, OwnBound, Redial,
    IDLE_TIMEOUT_MS, PING_JITTER_PCT, PING_KEEPING_MS, PING_OPEN_MS, REDIAL_MAX_MS, REDIAL_MIN_MS,
    REDIAL_RESET_MS, SEARCH_OTHER_INDEX_MAX,
};

#[test]
fn the_numbers_are_the_specs() {
    assert_eq!(REDIAL_MIN_MS, 30_000);
    assert_eq!(REDIAL_MAX_MS, 600_000, "10 min");
    assert_eq!(REDIAL_RESET_MS, 60_000);
    assert_eq!(IDLE_TIMEOUT_MS, 300_000);
    assert_eq!(PING_KEEPING_MS, 60_000);
    assert_eq!(PING_OPEN_MS, 240_000);
    assert_eq!(PING_JITTER_PCT, 10);
    assert_eq!(SEARCH_OTHER_INDEX_MAX, 3);
}

#[test]
fn a_node_never_tried_may_be_dialled_at_once() {
    let r = Redial::new();
    assert_eq!(r.wait_ms(), REDIAL_MIN_MS);
    assert_eq!(r.next_at_ms(), 0);
    assert!(r.may_dial(0));
}

#[test]
fn a_failed_dial_waits_thirty_seconds_then_doubles() {
    // "No redial ... sooner than 30 s after ... a dial failed; wait doubles after each failed
    // try, up to 10 min."
    let mut r = Redial::new();
    r.on_dial_failed(1_000);
    assert_eq!(r.next_at_ms(), 1_000 + 30_000);
    assert!(!r.may_dial(1_000 + 29_999), "29.999 s is too soon");
    assert!(r.may_dial(1_000 + 30_000));

    // The doubling applies to the NEXT gap, so the second retry is at 60 s, not at 30.
    assert_eq!(r.wait_ms(), 60_000);
    r.on_dial_failed(31_000);
    assert_eq!(r.next_at_ms(), 31_000 + 60_000);
    assert_eq!(r.wait_ms(), 120_000);
}

#[test]
fn the_wait_stops_growing_at_ten_minutes() {
    let mut r = Redial::new();
    let mut t = 0u64;
    for _ in 0..20 {
        r.on_dial_failed(t);
        t = r.next_at_ms();
    }
    assert_eq!(r.wait_ms(), REDIAL_MAX_MS, "capped, not 30 s * 2^20");
    r.on_dial_failed(t);
    assert_eq!(r.next_at_ms() - t, REDIAL_MAX_MS, "the cap is the gap too");
}

#[test]
fn a_connection_that_stayed_open_sixty_seconds_resets_to_thirty() {
    // "A connection open 60 s *(initial)* resets the wait to 30 s".
    let mut r = Redial::new();
    for k in 0..3 {
        r.on_dial_failed(k * 1_000);
    }
    assert!(r.wait_ms() > REDIAL_MIN_MS);
    r.on_closed(100_000, 60_000);
    assert_eq!(r.wait_ms(), REDIAL_MIN_MS, "reset, not doubled");
    assert_eq!(r.next_at_ms(), 100_000 + 30_000);
}

#[test]
fn a_connection_that_closed_before_sixty_seconds_is_a_failed_try() {
    // "one ending sooner, even after a completed handshake, is a failed try" — so 59.999 s
    // doubles the wait, and a completed handshake does not change that.
    let mut r = Redial::new();
    r.on_closed(10_000, 59_999);
    assert_eq!(r.wait_ms(), 60_000, "treated exactly like a failed dial");
    assert_eq!(r.next_at_ms(), 10_000 + 30_000);

    // The boundary itself is the reset side.
    let mut r2 = Redial::new();
    r2.on_dial_failed(0);
    assert_eq!(r2.wait_ms(), 60_000);
    r2.on_closed(50_000, 60_000);
    assert_eq!(r2.wait_ms(), REDIAL_MIN_MS);
}

#[test]
fn a_longer_retry_after_wins_and_a_shorter_one_does_not() {
    // "A longer `retry_after` (§5.6) wins."
    let mut r = Redial::new();
    r.on_dial_failed(0); // next at 30 s
    let before = r.next_at_ms();
    r.note_retry_after(0, 5_000); // shorter than the computed wait
    assert_eq!(
        r.next_at_ms(),
        before,
        "a shorter retry_after must not shorten it"
    );
    r.note_retry_after(0, 120_000);
    assert_eq!(r.next_at_ms(), 120_000, "the longer one wins");

    // A retry_after shorter than the MINIMUM still cannot beat the 30 s floor.
    let mut r2 = Redial::new();
    r2.on_dial_failed(0);
    r2.note_retry_after(0, 1_000);
    assert_eq!(r2.next_at_ms(), 30_000);
}

#[test]
fn the_keepalive_follows_whether_the_connection_is_being_kept() {
    // "every 60 s while holding a relay reservation there or not `open` in the connection's
    // family ... else every 240 s".
    assert_eq!(ping_interval_ms(true), PING_KEEPING_MS);
    assert_eq!(ping_interval_ms(false), PING_OPEN_MS);
    assert!(ping_interval_ms(true) < ping_interval_ms(false));
}

#[test]
fn the_jitter_is_at_most_ten_percent_either_way() {
    assert_eq!(jittered_ms(60_000, 0), 60_000);
    assert_eq!(jittered_ms(60_000, 10), 66_000);
    assert_eq!(jittered_ms(60_000, -10), 54_000);
    // Clamped: a larger drawn value cannot exceed the 10 % the spec allows.
    assert_eq!(jittered_ms(60_000, 50), 66_000);
    assert_eq!(jittered_ms(60_000, -50), 54_000);
    // And it applies to the long interval too.
    assert_eq!(jittered_ms(240_000, 10), 264_000);
    assert_eq!(jittered_ms(240_000, -10), 216_000);
}

#[test]
fn a_search_may_ask_three_other_index_nodes() {
    // "a searcher MAY also ask up to 3 *(initial)* other index nodes of its list per search".
    for n in 0..=3 {
        assert!(may_ask_other_index_nodes(n), "{n}");
    }
    assert!(!may_ask_other_index_nodes(4));
}

#[test]
fn a_record_past_the_publishers_own_bound_is_rejected_and_not_busy() {
    // "A record beyond it is `REJECTED`, not `BUSY`: the node has room."
    assert_eq!(own_bound_refusal(0, 100), None);
    assert_eq!(own_bound_refusal(99, 100), None);
    assert_eq!(own_bound_refusal(100, 100), Some(OwnBound::Rejected));
    assert_ne!(own_bound_refusal(100, 100), Some(OwnBound::Busy));
    assert_eq!(own_bound_refusal(101, 100), Some(OwnBound::Rejected));
}
