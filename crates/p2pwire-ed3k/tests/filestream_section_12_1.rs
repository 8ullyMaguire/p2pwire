//! §12.1's rules, including the two bitmaps that default in opposite directions.

use p2pwire_ed3k::filestream::*;

#[test]
fn the_root_is_required_on_the_first_message_and_ignored_after_it() {
    let good = [0u8; 32];
    assert_eq!(check_root(true, Some(&good)), Ok(()));
    // Absent on the first: "a first one without it -> Error{MALFORMED}".
    assert_eq!(check_root(true, None), Err(StreamError::Malformed));
    // Wrong length on the first is the same refusal, not a different one.
    assert_eq!(
        check_root(true, Some(&[0u8; 31])),
        Err(StreamError::Malformed)
    );
    assert_eq!(
        check_root(true, Some(&[0u8; 33])),
        Err(StreamError::Malformed)
    );
    // On a later message "root in a later FileRequest is ignored" — so even a malformed one is
    // accepted, and a bare 1-byte root must NOT be refused.
    assert_eq!(check_root(false, None), Ok(()));
    assert_eq!(check_root(false, Some(&[0u8; 1])), Ok(()));
    assert_eq!(check_root(false, Some(&good)), Ok(()));
}

#[test]
fn the_two_have_bitmaps_default_in_opposite_directions() {
    // "missing bits are 0, so an empty bitmap holds no piece (the opposite of FileStatus.have)".
    let empty: [u8; 0] = [];
    assert!(
        !request_has(&empty, 0),
        "an empty FileRequest.have holds nothing"
    );
    assert!(
        status_has(&empty, 0),
        "an empty FileStatus.have is the complete file"
    );
    // The same argument, opposite answers — one reader shared between the two messages would be
    // wrong for one of them.
    assert_ne!(request_has(&empty, 7), status_has(&empty, 7));
    // And past the end of a non-empty bitmap, the same split.
    let one = [0b0000_0001u8];
    assert!(!request_has(&one, 8));
    assert!(status_has(&one, 8));
}

#[test]
fn a_bitmap_is_lsb_first() {
    let b = [0b0000_0001u8, 0b1000_0000u8];
    assert!(request_has(&b, 0), "bit 0 is the low bit of the first byte");
    assert!(!request_has(&b, 1));
    assert!(
        request_has(&b, 15),
        "bit 15 is the high bit of the second byte"
    );
    assert!(!request_has(&b, 8));
    assert!(!request_has(&b, 7));
}

#[test]
fn a_piece_past_the_last_is_ignored_not_an_error() {
    // "have bits beyond the file's last piece ignored, in both messages".
    assert!(bit_in_file(0, 1));
    assert!(!bit_in_file(1, 1));
    assert!(bit_in_file(999, 1_000));
    assert!(!bit_in_file(1_000, 1_000));
}

#[test]
fn only_the_first_two_relay_nodes_are_used() {
    // "uploader uses the first 2 *(initial)* compact nodes of each".
    assert_eq!(RELAYS_USED, 2);
    assert_eq!(relays_used(22 * 5, 22), 2, "five nodes, two used");
    assert_eq!(relays_used(22 * 2, 22), 2);
    assert_eq!(relays_used(22, 22), 1, "one node, one used");
    assert_eq!(relays_used(0, 22), 0);
    assert_eq!(
        relays_used(34 * 9, 34),
        2,
        "v6 nodes are 34 B and get the same two"
    );
    assert_eq!(
        relays_used(44, 22),
        2,
        "a non-multiple still yields whole nodes only"
    );
}

#[test]
fn sources_are_capped_by_the_request_and_by_fifty() {
    assert_eq!(SOURCES_MAX, 50);
    assert_eq!(sources_to_send(5, 100), 5, "the request's number");
    assert_eq!(sources_to_send(500, 100), 50, "and at most 50");
    assert_eq!(
        sources_to_send(500, 3),
        3,
        "and at most what the uploader has"
    );
    assert_eq!(sources_to_send(0, 100), 0, "0 = none");
}

#[test]
fn a_later_request_is_answered_only_when_it_asks_for_sources() {
    // "A later FileRequest is answered only when its want_sources is above 0 ... any other isn't."
    assert!(
        !answers_later_request(0),
        "a have-only update gets no reply"
    );
    assert!(answers_later_request(1));
    assert!(answers_later_request(50));
}

#[test]
fn sources_are_repeated_at_most_every_ten_minutes() {
    assert!(may_repeat_sources(None, 0));
    assert!(!may_repeat_sources(Some(0), SOURCES_REPEAT_MS - 1));
    assert!(may_repeat_sources(Some(0), SOURCES_REPEAT_MS));
    // A backwards clock grants nothing.
    assert!(!may_repeat_sources(Some(1_000_000), 0));
}

#[test]
fn a_source_must_have_been_verified_for_this_file_within_the_hour() {
    // "peers uploader itself had a verified connection with for this file in the last hour".
    let now = 10 * 60 * 60 * 1000;
    assert!(
        source_counts(now - SOURCE_VERIFIED_MS, now),
        "exactly an hour still counts"
    );
    assert!(!source_counts(now - SOURCE_VERIFIED_MS - 1, now));
    assert!(source_counts(now, now));
    // A stamp in the future is not covered by the spec's "in the last hour"; saturating subtraction
    // reads it as "now". No assertion here: the spec does not decide it, so neither does the test.
}

#[test]
fn the_durations_and_lengths_are_the_specs_literals() {
    // The queue lesson: a test that bounds itself by the constant cannot see the constant move.
    assert_eq!(ROOT_LEN, 32);
    assert_eq!(SOURCES_MAX, 50);
    assert_eq!(RELAYS_USED, 2);
    assert_eq!(SOURCES_REPEAT_MS, 600_000);
    assert_eq!(SOURCE_VERIFIED_MS, 3_600_000);
    assert!(!may_repeat_sources(Some(0), 599_999));
    assert!(!source_counts(0, 3_600_001));
    assert!(source_counts(0, 3_600_000));
}
