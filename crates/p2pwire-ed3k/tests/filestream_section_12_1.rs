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

// ---------------------------------------------------------------------------------------------
// §12.1's two messages against `protoc` (libprotoc 36.1). The vectors:
//
//   FileRequest{root}                          0a20 <32 B>
//   FileRequest{root, have: ""}                0a20 <32 B> 1200
//   FileRequest{root, want_sources: 0}         0a20 <32 B>          (proto3 omits the zero)
//   FileRequest{root, want_sources: 3, brief}  0a20 <32 B> 1803 3001
//   FileRequest{root, have: 5 B, relays6: 2 B} 0a20 <32 B> 1205 <5 B> 2a02 <2 B>
//   SlotOffer{root}                            0a20 <32 B>
//
// The second line is the whole point of `Option<Vec<u8>>`: proto3 `optional bytes` distinguishes
// a present-but-empty field (`12 00`) from an absent one (nothing), and §12.1 gives those two
// opposite meanings — "empty = none" versus "absent = unchanged".

const ROOT: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

fn protoc_root_only() -> Vec<u8> {
    let mut v = vec![0x0a, 0x20];
    v.extend_from_slice(&ROOT);
    v
}

#[test]
fn a_request_with_only_a_root_matches_protoc() {
    let m = FileRequest {
        root: ROOT.to_vec(),
        ..Default::default()
    };
    assert_eq!(m.encode(), protoc_root_only());
    let d = FileRequest::decode(&protoc_root_only()).unwrap();
    assert_eq!(d, m);
    assert_eq!(d.have, None, "absent stays absent");
}

#[test]
fn an_empty_have_is_not_the_same_as_a_missing_one() {
    // `have: ""` on the wire: protoc writes the key and a zero length.
    let m = FileRequest {
        root: ROOT.to_vec(),
        have: Some(Vec::new()),
        ..Default::default()
    };
    let mut want = protoc_root_only();
    want.extend_from_slice(&[0x12, 0x00]);
    assert_eq!(m.encode(), want);
    let d = FileRequest::decode(&want).unwrap();
    assert_eq!(d.have, Some(Vec::new()), "present and empty stays present");
    // And the absent form decodes to None, so the two are distinguishable after a round trip —
    // which is the difference between "I hold nothing" and "unchanged".
    assert_ne!(
        FileRequest::decode(&want).unwrap().have,
        FileRequest::decode(&protoc_root_only()).unwrap().have
    );
}

#[test]
fn want_sources_and_brief_follow_proto3s_zero_omission() {
    let m = FileRequest {
        root: ROOT.to_vec(),
        want_sources: 3,
        brief: true,
        ..Default::default()
    };
    let mut want = protoc_root_only();
    want.extend_from_slice(&[0x18, 0x03, 0x30, 0x01]);
    assert_eq!(m.encode(), want);
    assert_eq!(FileRequest::decode(&want).unwrap(), m);

    // want_sources 0 and brief false write nothing, exactly as protoc leaves them out.
    let zeros = FileRequest {
        root: ROOT.to_vec(),
        want_sources: 0,
        brief: false,
        ..Default::default()
    };
    assert_eq!(zeros.encode(), protoc_root_only());
}

#[test]
fn relay_lists_keep_their_field_numbers_and_their_presence() {
    let m = FileRequest {
        root: ROOT.to_vec(),
        have: Some(vec![1, 2, 3, 4, 5]),
        relays6: Some(vec![0xaa, 0xbb]),
        ..Default::default()
    };
    let mut want = protoc_root_only();
    want.extend_from_slice(&[0x12, 0x05, 1, 2, 3, 4, 5]);
    want.extend_from_slice(&[0x2a, 0x02, 0xaa, 0xbb]);
    assert_eq!(m.encode(), want, "relays6 is field 5, key 0x2a");
    assert_eq!(FileRequest::decode(&want).unwrap(), m);
    // relays4 is field 4, key 0x22, and the two must not be confused.
    let r4 = FileRequest {
        root: ROOT.to_vec(),
        relays4: Some(vec![0xaa]),
        ..Default::default()
    };
    assert_eq!(
        r4.encode(),
        [protoc_root_only(), vec![0x22, 0x01, 0xaa]].concat()
    );
    assert_eq!(
        FileRequest::decode(&r4.encode()).unwrap().relays4,
        Some(vec![0xaa])
    );
    assert_eq!(FileRequest::decode(&r4.encode()).unwrap().relays6, None);
}

#[test]
fn a_slot_offer_is_a_root_and_matches_protoc() {
    let m = SlotOffer {
        root: ROOT.to_vec(),
    };
    assert_eq!(m.encode(), protoc_root_only());
    assert_eq!(SlotOffer::decode(&protoc_root_only()).unwrap(), m);
}

#[test]
fn an_unknown_field_is_skipped_in_both_messages() {
    // §16, as for every other message.
    let mut v = protoc_root_only();
    v.extend_from_slice(&[0xc8, 0x06, 0x2a]);
    let d = FileRequest::decode(&v).unwrap();
    assert_eq!(d.root, ROOT.to_vec());
    assert!(d.have.is_none());
    let mut s2 = protoc_root_only();
    s2.extend_from_slice(&[0x10, 0x07]);
    assert_eq!(SlotOffer::decode(&s2).unwrap().root, ROOT.to_vec());
}

#[test]
fn a_length_past_the_end_is_malformed() {
    let mut v = protoc_root_only();
    v.push(0x12);
    v.push(0x7f); // a 127-byte field with nothing behind it
    assert_eq!(FileRequest::decode(&v), Err(StreamError::Malformed));
    assert_eq!(SlotOffer::decode(&v), Err(StreamError::Malformed));
}

#[test]
fn an_empty_root_writes_nothing_at_all() {
    // proto3 omits an empty `bytes`; a `0a00` would be a different message that a peer would read
    // as a zero-length root rather than no root.
    assert_eq!(FileRequest::default().encode(), Vec::<u8>::new());
    // And the same for a slot offer: `0a00` would be a present zero-length root.
    assert_eq!(SlotOffer::default().encode(), Vec::<u8>::new());
    assert_eq!(
        FileRequest {
            want_sources: 4,
            ..Default::default()
        }
        .encode(),
        vec![0x18, 0x04]
    );
}

#[test]
fn a_want_sources_above_u32_max_saturates_instead_of_reading_as_none() {
    // Field 3, varint 2^32 + 1. Reading it as 0 would turn "wants every source" into "wants none",
    // which is the opposite instruction.
    let bytes = [0x18u8, 0x81, 0x80, 0x80, 0x80, 0x10];
    let d = FileRequest::decode(&bytes).unwrap();
    assert_eq!(d.want_sources, u32::MAX);
}

#[test]
fn a_hundred_and_twenty_eight_byte_field_uses_a_two_byte_length() {
    // `protoc` for a 128-byte `have`: key 12, length 80 01, then 00..7f — 165 bytes with the root.
    let have: Vec<u8> = (0..128u8).collect();
    let m = FileRequest {
        root: ROOT.to_vec(),
        have: Some(have.clone()),
        ..Default::default()
    };
    let enc = m.encode();
    assert_eq!(enc.len(), 34 + 1 + 2 + 128);
    assert_eq!(&enc[34..37], &[0x12, 0x80, 0x01], "the length is two bytes");
    assert_eq!(&enc[37..], &have[..]);
    assert_eq!(FileRequest::decode(&enc).unwrap(), m);
}
