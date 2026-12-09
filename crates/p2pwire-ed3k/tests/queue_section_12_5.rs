//! §12.5's arithmetic, and the readings that are easy to get backwards.

use p2pwire_ed3k::queue::*;

#[test]
fn recheck_reads_zero_as_stay_and_clamps_both_ends() {
    // "A value from 1 to 1,799 reads as 1,800, above 14,400 as 14,400."
    assert_eq!(clamp_recheck(0), 0, "0 means stay connected");
    assert_eq!(clamp_recheck(1), 1_800);
    assert_eq!(clamp_recheck(1_799), 1_800);
    assert_eq!(clamp_recheck(1_800), 1_800);
    assert_eq!(clamp_recheck(14_400), 14_400);
    assert_eq!(clamp_recheck(14_401), 14_400);
    assert_eq!(clamp_recheck(u32::MAX), 14_400);
}

#[test]
fn a_zero_is_not_clamped_up_into_the_range() {
    // The trap: `clamp(1800, 14400)` over 0 would turn "stay connected" into "come back in half
    // an hour".
    assert_ne!(clamp_recheck(0), RECHECK_MIN);
    assert_eq!(clamp_recheck(0), 0);
}

#[test]
fn an_entry_lives_thirty_minutes_past_its_come_back_time() {
    // "Entry kept until 30 min *(initial)* after the come-back time it was told, then removed."
    assert_eq!(entry_removed_at_ms(1_800), 1_800_000 + 1_800_000);
    assert_eq!(entry_removed_at_ms(0), 1_800_000);
}

#[test]
fn the_early_return_budget_is_once_per_thirty_minutes() {
    // "these reasons ... together at most once per 30 min *(initial)*".
    assert!(may_return_early(None, 0), "no early return yet");
    assert!(!may_return_early(Some(0), EARLY_RETURN_BUDGET_MS - 1));
    assert!(may_return_early(Some(0), EARLY_RETURN_BUDGET_MS));
    // A clock that went backwards must not grant an early return.
    assert!(!may_return_early(Some(1_000_000), 0));
}

#[test]
fn a_turn_ends_only_when_both_sixteen_mebibytes_and_a_minute_are_done() {
    // "16 MiB ... and serve it at least 1 min, whichever ends later".
    assert!(
        !slot_turn_over(SLOT_BYTES - 1, 10 * SLOT_MIN_SERVE_MS),
        "bytes short"
    );
    assert!(
        !slot_turn_over(SLOT_BYTES, SLOT_MIN_SERVE_MS - 1),
        "time short"
    );
    assert!(slot_turn_over(SLOT_BYTES, SLOT_MIN_SERVE_MS));
    // A fast downloader keeps the slot past its byte count; a slow one keeps it past its minute.
    assert!(!slot_turn_over(SLOT_BYTES, 1_000));
    assert!(!slot_turn_over(1, SLOT_MIN_SERVE_MS * 10));
}

#[test]
fn the_hour_cap_takes_the_slot_away_whatever_was_sent() {
    // "take the slot away after 1 h *(initial)* even if less was sent".
    assert!(!slot_capped(SLOT_MAX_MS - 1));
    assert!(slot_capped(SLOT_MAX_MS));
    // And it is independent of the turn rule: nothing sent, one hour served, cap applies.
    assert!(!slot_turn_over(0, SLOT_MAX_MS));
    assert!(slot_capped(SLOT_MAX_MS));
}

#[test]
fn an_idle_slot_goes_after_thirty_seconds_without_a_range() {
    assert!(!slot_idle_expired(SLOT_NO_RANGE_MS - 1));
    assert!(slot_idle_expired(SLOT_NO_RANGE_MS));
    assert!(
        SLOT_NO_RANGE_MS < SLOT_MIN_SERVE_MS,
        "idle is shorter than the minimum turn"
    );
}

#[test]
fn a_stall_waits_a_minute_normally_and_fifteen_in_a_paid_turn() {
    assert!(!stalled(STALL_MS - 1, false));
    assert!(stalled(STALL_MS, false));
    // The paid/proxied turn is patient: a minute of silence is normal there.
    assert!(!stalled(STALL_MS, true));
    assert!(!stalled(STALL_PAID_MS - 1, true));
    assert!(stalled(STALL_PAID_MS, true));
}

#[test]
fn a_second_failure_ends_the_offers() {
    // "After a second failure it gets no further offers."
    assert!(!offers_exhausted(0));
    assert!(
        !offers_exhausted(1),
        "an unreachable downloader keeps its position"
    );
    assert!(offers_exhausted(2));
    assert!(offers_exhausted(3));
}

#[test]
fn at_least_two_slots_and_the_named_rate_range() {
    assert_eq!(MIN_SLOTS, 2);
    assert!(!slot_count_ok(0));
    assert!(!slot_count_ok(1), "one slot is below the minimum");
    assert!(slot_count_ok(2));
    assert!(slot_count_ok(64));

    assert_eq!(SLOT_RATE_MIN, 9 * 1024);
    assert_eq!(SLOT_RATE_MAX, 5 * 1024 * 1024);
    assert!(!slot_rate_ok(SLOT_RATE_MIN - 1));
    assert!(slot_rate_ok(SLOT_RATE_MIN));
    assert!(slot_rate_ok(SLOT_RATE_MAX));
    assert!(!slot_rate_ok(SLOT_RATE_MAX + 1));
}

#[test]
fn the_slot_is_four_pieces_and_the_ping_is_half_a_hour() {
    // "16 MiB *(initial)* (4 pieces)", against the spec's own definition of a piece:
    // "**Piece:** 4 MiB (16 blocks). Unit of availability bitmaps." — and a block is 256 KiB.
    assert_eq!(SLOT_BYTES / 4, 4 * 1024 * 1024);
    assert_eq!(PING_MS, 30 * 60 * 1000);
    assert_eq!(PING_ANSWER_MS, 30_000);
    assert_eq!(HOLD_MS, 30_000);
    // The ping's answer window is shorter than the ping interval, or every ping would overlap the
    // next.
    assert!(PING_ANSWER_MS < PING_MS);
}

#[test]
fn the_durations_are_the_specs_literals_not_merely_self_consistent() {
    // A test that compares a bound against the constant it bounds cannot see the constant change:
    // every one of these was a surviving mutant until this test existed. The numbers are the
    // spec's.
    assert_eq!(EARLY_RETURN_BUDGET_MS, 1_800_000);
    assert_eq!(ENTRY_KEEP_AFTER_COME_BACK_MS, 1_800_000);
    assert_eq!(SLOT_BYTES, 16 * 1024 * 1024);
    assert_eq!(SLOT_MIN_SERVE_MS, 60_000);
    assert_eq!(SLOT_MAX_MS, 3_600_000);
    assert_eq!(SLOT_NO_RANGE_MS, 30_000);
    assert_eq!(STALL_MS, 60_000);
    assert_eq!(STALL_PAID_MS, 900_000);
    assert_eq!(HOLD_MS, 30_000);
    assert_eq!(PING_MS, 1_800_000);
    assert_eq!(PING_ANSWER_MS, 30_000);
    assert_eq!(SLOT_RATE_MIN, 9_216);
    assert_eq!(SLOT_RATE_MAX, 5_242_880);
    assert_eq!(RECHECK_MIN, 1_800);
    assert_eq!(RECHECK_MAX, 14_400);
    assert_eq!(MIN_SLOTS, 2);

    // And the behaviour at those literals, so a predicate and its constant cannot drift apart.
    assert!(!may_return_early(Some(0), 1_799_999));
    assert!(!slot_turn_over(16 * 1024 * 1024, 59_999));
    assert!(!slot_capped(3_599_999));
    assert!(slot_capped(3_600_000));
    assert!(!stalled(59_999, false));
    assert!(stalled(60_000, false));
    assert!(!stalled(899_999, true));
    assert!(stalled(900_000, true));
    assert!(!slot_idle_expired(29_999));
}
