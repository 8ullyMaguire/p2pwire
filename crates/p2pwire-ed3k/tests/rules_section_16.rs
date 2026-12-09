//! §16's network-rules mechanism: the date gates when, the capability bit gates with whom, and a
//! rule receivers accept in both forms needs no bit at all.

use p2pwire_ed3k::caps::LAN;
use p2pwire_ed3k::rules::{announced, seven_day_records, NetworkRule, SEVEN_DAY_RECORDS_MS};

const DAY: u64 = 24 * 60 * 60 * 1000;
const DATE: u64 = 1_800_000_000_000;

#[test]
fn the_seven_day_rule_is_seven_days() {
    assert_eq!(SEVEN_DAY_RECORDS_MS, 7 * DAY);
}

#[test]
fn before_the_date_nothing_happens_whatever_the_bit_says() {
    // "a date fixed in the spec switches enforcement" — the bit cannot move it earlier.
    let r = announced(LAN, DATE);
    for caps in [0u32, LAN, u32::MAX] {
        assert!(!r.applies(DATE - 1, caps), "caps {caps:#x}");
    }
    assert!(
        !r.may_send(DATE - 1),
        "a sender does not start early either"
    );
    // The boundary itself is inside.
    assert!(r.may_send(DATE));
    assert!(r.applies(DATE, LAN));
}

#[test]
fn after_the_date_a_peer_without_the_bit_gets_the_old_rule() {
    // "a capability bit announces support" — after the date, a node applies the new rule only
    // with a peer that announced it.
    let r = announced(LAN, DATE);
    assert!(r.applies(DATE, LAN));
    assert!(!r.applies(DATE, 0), "no bit, old rule");
    assert!(
        !r.applies(DATE, u32::MAX & !LAN),
        "every OTHER bit set is still no bit for this rule"
    );
}

#[test]
fn a_rule_receivers_accept_at_once_needs_no_bit_and_applies_to_everyone() {
    // "A rule receivers accept at once, only senders waiting for the date, needs no bit (7-day
    // records, §10.3)."
    let r = seven_day_records(DATE);
    assert!(!r.is_announced());
    assert!(
        r.applies(DATE, 0),
        "no bit needed to be treated by the new rule"
    );
    assert!(r.applies(DATE, u32::MAX));
    assert!(
        !r.applies(DATE - 1, u32::MAX),
        "but still not before the date"
    );
    assert!(r.may_send(DATE));
    assert!(!r.may_send(DATE - 1));
}

#[test]
fn announcing_is_what_separates_the_two_kinds_of_rule() {
    assert!(announced(LAN, DATE).is_announced());
    assert!(!seven_day_records(DATE).is_announced());
    // And the whole difference between them, at the same instant and the same peer:
    let peer = 0u32;
    assert_ne!(
        announced(LAN, DATE).applies(DATE, peer),
        seven_day_records(DATE).applies(DATE, peer),
        "with no bit set, the announced rule must NOT apply while the unannounced one must"
    );
}

#[test]
fn a_rule_with_no_fixed_date_is_not_a_thing() {
    // The mechanism is "a date fixed in the spec"; a caller passing 0 means "in force since the
    // epoch", which is simply "always" — the type does not pretend to know better.
    let r = seven_day_records(0);
    assert!(r.applies(0, 0));
    assert!(r.may_send(0));
}

#[test]
fn a_bit_is_read_as_a_bit_not_as_the_whole_mask() {
    // A peer that sets a dozen other bits must not be mistaken for one that set this rule's.
    let r = announced(LAN, DATE);
    let mut other = 0u32;
    for bit in 0..25 {
        if (1u32 << bit) != LAN {
            other |= 1 << bit;
        }
    }
    assert_eq!(other & LAN, 0);
    assert!(!r.applies(DATE, other));
    assert!(r.applies(DATE, other | LAN));
}

#[test]
fn the_two_clauses_are_independent_so_a_peer_can_send_but_not_be_enforced() {
    // may_send is about us, applies is about them. A sender that uses the new form with a peer
    // that never announced it is exactly the case the bit exists to prevent — but the two
    // predicates must not be wired to each other by accident.
    let r: NetworkRule = announced(LAN, DATE);
    assert!(r.may_send(DATE));
    assert!(!r.applies(DATE, 0));
}
