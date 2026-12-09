//! §10.4's renewal arithmetic: the 4 h deadline against the 5 h lifetime, the batch `also`
//! filter, when a target earns its own lookup, and the re-store backoff after an own address
//! change.

use p2pwire_ed3k::renew::{
    batch_also, further_allowed, needs_own_lookup, renew_due, renew_due_ms, restore_wait_ms,
    Answer, Candidate, BATCH_ALSO_MAX, BATCH_SKIP_STORED_WITHIN_MS, FURTHER_STORES_MAX,
    OWN_LOOKUP_STORED_MIN, RECORD_LIFETIME_MS, RENEW_AFTER_MS, RESTORE_FIRST_WAIT_MS,
    RESTORE_MAX_WAIT_MS,
};

fn t(k: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[15] = k;
    a
}

const H: u64 = 3600 * 1000;

#[test]
fn the_numbers_are_the_specs() {
    assert_eq!(RENEW_AFTER_MS, 4 * H);
    assert_eq!(RECORD_LIFETIME_MS, 5 * H);
    assert_eq!(BATCH_ALSO_MAX, 256);
    assert_eq!(BATCH_SKIP_STORED_WITHIN_MS, 2 * H);
    assert_eq!(OWN_LOOKUP_STORED_MIN, 4);
    assert_eq!(FURTHER_STORES_MAX, 4);
    assert_eq!(RESTORE_FIRST_WAIT_MS, 10 * 60 * 1000);
    assert_eq!(RESTORE_MAX_WAIT_MS, 4 * H);
    // The deadline has to land strictly inside the lifetime, or every record would be renewed
    // exactly as it expires.
    assert!(RENEW_AFTER_MS < RECORD_LIFETIME_MS);
}

#[test]
fn a_target_is_due_four_hours_after_its_last_success_not_five() {
    let last = 1_000_000;
    assert_eq!(renew_due_ms(last), last + 4 * H);
    assert!(!renew_due(last + 4 * H - 1, last), "3:59:59.999 is not due");
    assert!(renew_due(last + 4 * H, last), "4 h is due");
    assert!(
        renew_due(last + RECORD_LIFETIME_MS - 1, last),
        "still before the 5 h end"
    );
}

#[test]
fn four_stored_answers_end_the_matter() {
    // "Target that fewer than 4 nodes answered STORED gets its own lookup" — with four, no.
    let four = vec![Answer::Stored; OWN_LOOKUP_STORED_MIN];
    assert!(!needs_own_lookup(&four));
    assert!(!needs_own_lookup(&vec![Answer::Stored; 9]));
    assert!(needs_own_lookup(&vec![
        Answer::Stored;
        OWN_LOOKUP_STORED_MIN - 1
    ]));
}

#[test]
fn rejected_and_older_are_excused_and_busy_too_but_declined_is_not() {
    // "unless the others answered REJECTED or OLDER (any other node would too)".
    assert!(!needs_own_lookup(&[
        Answer::Stored,
        Answer::Rejected,
        Answer::Older
    ]));
    // "BUSY is transient: no reason for own lookup".
    assert!(!needs_own_lookup(&[Answer::Stored, Answer::Busy]));
    // "DECLINED is not such an answer: one node's policy" — so it DOES earn a lookup.
    assert!(needs_own_lookup(&[Answer::Stored, Answer::Declined]));
    // The same three entries, one of them swapped, side by side:
    assert_ne!(
        needs_own_lookup(&[Answer::Busy, Answer::Rejected]),
        needs_own_lookup(&[Answer::Declined, Answer::Rejected]),
        "busy and declined must not be treated alike"
    );
    // A node that simply would not take it also earns one.
    assert!(needs_own_lookup(&[Answer::NotTaking]));
}

#[test]
fn a_declined_target_with_four_stored_still_does_not_need_its_own_lookup() {
    // The rule is about the STORED count; a decline alongside four stores changes nothing.
    let mut v = vec![Answer::Stored; 4];
    v.push(Answer::Declined);
    assert!(!needs_own_lookup(&v));
}

#[test]
fn at_most_four_further_nodes_are_asked_and_only_once() {
    // "up to 4 more responsible nodes ... One round: <= 4 asked once."
    for n in 0..=4 {
        assert!(further_allowed(n), "{n}");
    }
    assert!(!further_allowed(5));
}

#[test]
fn the_batch_radius_is_the_distance_from_the_target_to_the_sets_furthest() {
    // Inside: d(t, target) < d(target, furthest). Outside: not.
    let target = t(0);
    let furthest = t(4); // distance 4
    let inside = Candidate {
        target: t(3), // distance 3
        stored_at_ms: None,
        awaiting_own_lookup: false,
    };
    let edge = Candidate {
        target: t(4), // distance 4, equal — not smaller
        stored_at_ms: None,
        awaiting_own_lookup: false,
    };
    let outside = Candidate {
        target: t(8),
        stored_at_ms: None,
        awaiting_own_lookup: false,
    };
    let got = batch_also(target, furthest, &[outside, edge, inside], 0);
    assert_eq!(got, vec![t(3)], "only the strictly closer one");
}

#[test]
fn a_target_stored_within_two_hours_is_left_out() {
    let target = t(0);
    let furthest = t(8);
    let now = 10 * H;
    let fresh = Candidate {
        target: t(1),
        stored_at_ms: Some(now - 2 * H + 1),
        awaiting_own_lookup: false,
    };
    let stale = Candidate {
        target: t(2),
        stored_at_ms: Some(now - 2 * H),
        awaiting_own_lookup: false,
    };
    let never = Candidate {
        target: t(3),
        stored_at_ms: None,
        awaiting_own_lookup: false,
    };
    let got = batch_also(target, furthest, &[fresh, stale, never], now);
    assert_eq!(
        got,
        vec![t(2), t(3)],
        "the 2 h boundary is inclusive, the fresh one is out"
    );
}

#[test]
fn a_target_waiting_for_its_own_lookup_is_left_out() {
    let target = t(0);
    let furthest = t(8);
    let waiting = Candidate {
        target: t(1),
        stored_at_ms: None,
        awaiting_own_lookup: true,
    };
    let free = Candidate {
        target: t(2),
        stored_at_ms: None,
        awaiting_own_lookup: false,
    };
    assert_eq!(
        batch_also(target, furthest, &[waiting, free], 0),
        vec![t(2)]
    );
}

#[test]
fn the_also_list_is_sorted_by_distance_and_capped() {
    // Sorted: closest first.
    let target = t(0);
    let furthest = t(255);
    let cands: Vec<Candidate> = (1..=5u8)
        .rev()
        .map(|k| Candidate {
            target: t(k),
            stored_at_ms: None,
            awaiting_own_lookup: false,
        })
        .collect();
    assert_eq!(
        batch_also(target, furthest, &cands, 0),
        vec![t(1), t(2), t(3), t(4), t(5)]
    );

    // Capped at 256, keeping the closest.
    let many: Vec<Candidate> = (0..300u16)
        .map(|k| {
            let mut a = [0u8; 16];
            a[14] = (k >> 8) as u8;
            a[15] = k as u8;
            Candidate {
                target: a,
                stored_at_ms: None,
                awaiting_own_lookup: false,
            }
        })
        .collect();
    let got = batch_also([0u8; 16], [0xffu8; 16], &many, 0);
    assert_eq!(got.len(), BATCH_ALSO_MAX);
    // Distances are the low two bytes, so the closest are 0x0001..0x0100 — no target 0x0000 is
    // in the list (it starts at 0), and the first kept is 0x0000.
    assert_eq!(got[0], [0u8; 16], "the target itself is distance zero");
    assert_eq!(got[BATCH_ALSO_MAX - 1][15], 0xff);
    assert_eq!(got[BATCH_ALSO_MAX - 1][14], 0x00);
}

#[test]
fn the_first_restore_is_at_once_and_the_waits_double_to_four_hours() {
    // "First re-store at once; each further one waits 10 min after the last, the wait doubling
    // per re-store up to 4 h."
    assert_eq!(restore_wait_ms(0, 0), 0, "at once");
    assert_eq!(restore_wait_ms(1, 0), 10 * 60 * 1000);
    assert_eq!(restore_wait_ms(2, 0), 20 * 60 * 1000);
    assert_eq!(restore_wait_ms(3, 0), 40 * 60 * 1000);
    assert_eq!(restore_wait_ms(4, 0), 80 * 60 * 1000);
    assert_eq!(restore_wait_ms(5, 0), 160 * 60 * 1000);
    assert_eq!(restore_wait_ms(6, 0), RESTORE_MAX_WAIT_MS, "capped at 4 h");
    assert_eq!(restore_wait_ms(40, 0), RESTORE_MAX_WAIT_MS, "still capped");
}

#[test]
fn four_hours_without_a_change_starts_the_burst_again_at_ten_minutes() {
    // "back to 10 min after 4 h without a change".
    assert_eq!(restore_wait_ms(20, RESTORE_MAX_WAIT_MS), 10 * 60 * 1000);
    assert_eq!(
        restore_wait_ms(20, RESTORE_MAX_WAIT_MS - 1),
        RESTORE_MAX_WAIT_MS
    );
}
