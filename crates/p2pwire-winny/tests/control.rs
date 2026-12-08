//! Tags 16 and 31 — messages that are one byte and nothing else.
//!
//! ```text
//! /* mf_CMainControl_0840, 71/CMainControl.cpp:4755 — the writer of tag 16 */
//! local_01 = 16;
//! mf_CMainControl_0370(local_00, &local_01, 1);        // ONE byte: the tag alone
//!
//! /* the dispatcher, :4186 — its reader */
//! if (! (local_04!=16||local_03!=1) ) {                // exactly one, not "at least"
//!     mf_CMainControl_0860(arg_0);
//!     continue;
//! }
//!
//! /* :6160 — the writer of tag 31, after the referral loop */
//! local_12[0] = 31;
//! mf_CMainControl_0370(local_01, local_12, 1);
//! ```
//!
//! **Tag 16 is the cleanest evidence for what `local_03` counts.** Every other guard in the
//! dispatcher is a `<`, which cannot distinguish "length including the tag" from "length of
//! the body". This one is `local_03 != 1` — exactly one — and the writer sends exactly one
//! byte, the tag. If `local_03` were the body's length this branch could never run.
//!
//! Its handler is `mf_CMainControl_0860`, which calls `mf_CMainControl_1110` with an empty
//! name — so a bare tag 16 solicits a query from the peer.
//!
//! **Tag 31 has no reader.** It is written after the referral loop as a terminator, and
//! `local_04 == 31` appears nowhere in `CMainControl.cpp` — not in the dispatcher, not in a
//! handler. [`super::control::TAG_END_OF_REFERRALS`] is therefore sent-only, and the crate
//! encodes it and refuses to parse it rather than inventing a handler for it.

use p2pwire_winny::control::{
    is_one_byte, Control, CONTROL_TAGS, TAG_END_OF_REFERRALS, TAG_SOLICIT_QUERY,
    TAG_SOLICIT_QUERY_PLAIN,
};

#[test]
fn tag_sixteen_is_exactly_one_byte_and_that_is_what_pins_the_length_arithmetic() {
    let w = Control::SolicitQuery.encode();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0], TAG_SOLICIT_QUERY);
    assert_eq!(TAG_SOLICIT_QUERY, 16);
    // The guard is `local_03 != 1`, an equality: the length includes the tag, and a body of
    // one byte after the tag would make it 2 and the branch would not run.
    assert_eq!(Control::SolicitQuery.wire_len(), 1);
    assert_eq!(Control::SolicitQuery.body_len(), 0);
}

#[test]
fn tag_thirty_one_is_the_end_of_the_referral_run_and_has_no_reader() {
    let w = Control::EndOfReferrals.encode();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0], TAG_END_OF_REFERRALS);
    assert_eq!(TAG_END_OF_REFERRALS, 31);
    // `local_04 == 31` occurs nowhere in CMainControl.cpp, so there is no reader. The type
    // can produce it and cannot consume it; `parse` says which.
    assert_eq!(Control::EndOfReferrals.reader(), None);
    assert_eq!(Control::SolicitQuery.reader(), Some("mf_CMainControl_0860"));
    assert!(matches!(
        Control::parse(&[31]),
        Err(p2pwire_winny::WinnyError::NoReader { tag: 31 })
    ));
}

#[test]
fn only_the_two_bodyless_tags_are_recognised_and_only_one_of_them_parses() {
    assert_eq!(CONTROL_TAGS, [10u8, 16, 31]);
    assert_eq!(Control::parse(&[16]).expect("parse"), Control::SolicitQuery);
    assert_eq!(Control::parse(&[10]).expect("parse"), Control::SolicitQueryPlain);
    for other in [0u8, 1, 5, 17, 32, 255] {
        assert!(Control::parse(&[other]).is_err(), "tag {other} was accepted");
    }
}

#[test]
fn a_control_message_carrying_a_body_is_refused() {
    // The guard is an equality, so `[16, 0]` is not a tag-16 message: `local_03` would be 2.
    assert!(Control::parse(&[16, 0]).is_err(), "one byte too many");
    assert!(Control::parse(&[31, 0]).is_err());
    // The kind matters: an empty buffer is truncated, not over-long. Without this the
    // `is_empty` branch could be deleted and every assertion here would still pass.
    assert!(matches!(
        Control::parse(&[]),
        Err(p2pwire_winny::WinnyError::Truncated { need: 1, got: 0 })
    ));
    assert!(matches!(
        Control::parse(&[16, 0]),
        Err(p2pwire_winny::WinnyError::TooLong { limit: 1, got: 2 })
    ));
    assert!(is_one_byte(&[16]), "the shape the guard tests for");
    assert!(!is_one_byte(&[16, 0]));
}

#[test]
fn the_round_trip_holds_for_the_one_that_has_a_reader() {
    let w = Control::SolicitQuery.encode();
    assert_eq!(Control::parse(&w).expect("parse"), Control::SolicitQuery);
}

#[test]
fn tags_ten_and_sixteen_are_the_same_request_split_by_one_gate() {
    // `0850` and `0860` are otherwise identical: host index, link check, then `1110` on an
    // up-connection or `1120` otherwise, empty name. Two differences only.
    assert_eq!(TAG_SOLICIT_QUERY_PLAIN, 10);
    assert_eq!(TAG_SOLICIT_QUERY, 16);
    assert_eq!(Control::SolicitQueryPlain.reader(), Some("mf_CMainControl_0850"));
    assert_eq!(Control::SolicitQuery.reader(), Some("mf_CMainControl_0860"));
    // The last argument each passes: `false` for tag 10, `true` for tag 16.
    assert_eq!(Control::SolicitQueryPlain.bbs_flag(), Some(false));
    assert_eq!(Control::SolicitQuery.bbs_flag(), Some(true));
    // And the gate: 0860 tests `m_flg_IsJoiningBBSCluster_`, 0850 does not.
    assert!(!Control::SolicitQueryPlain.requires_bbs_cluster());
    assert!(Control::SolicitQuery.requires_bbs_cluster());
    // Both are one byte, and both spawn a query with an empty name.
    assert_eq!(Control::SolicitQueryPlain.encode(), vec![10]);
    assert_eq!(Control::SolicitQuery.encode(), vec![16]);
}

#[test]
fn the_gate_and_the_flag_are_the_same_bit_for_the_two_solicits_and_absent_for_the_third() {
    for c in [Control::SolicitQueryPlain, Control::SolicitQuery] {
        assert_eq!(c.bbs_flag(), Some(c.requires_bbs_cluster()));
    }
    assert_eq!(Control::EndOfReferrals.bbs_flag(), None);
    assert!(!Control::EndOfReferrals.requires_bbs_cluster());
}
