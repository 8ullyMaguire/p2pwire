//! §12.1's `FileStatus` against `protoc` (libprotoc 36.1).
//!
//! Vectors, as `protoc` emitted them:
//!
//! ```text
//! {size: 1048576, name: "a.bin"}            088080401205612e62696e
//! {size: 1, rank: 0}                        08012800      <- present zero, not omitted
//! {size: 1, recheck: 0}                     08014000      <- likewise
//! {size: 1, ping: true}                     08016801      <- field 13, key 0x68
//! {size: 1, have: ""}                       08012200      <- present and empty
//! {size: 1, ed2k: <16 x aa>, note{4,"hi"}}  08011a10<16>3a06080412026869
//! {size: 1, sources: [Peer]}                0801321a0a10<id>12067f0000011ae1
//! ```
//!
//! The three presence rules in this one message are the point: `rank = 0` grants a slot, `recheck
//! = 0` says stay connected, and an empty `have` says "I hold everything" (§12.1: missing bits are
//! 1). Every one of them would be lost by a plain proto3 scalar or a bare `Vec<u8>`.

use p2pwire_ed3k::checks::Note;
use p2pwire_ed3k::filestream::{FileStatus, StreamError};
use p2pwire_ed3k::peer::Peer;

const ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const EP4: [u8; 6] = [0x7f, 0x00, 0x00, 0x01, 0x1a, 0xe1];

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn size_and_name_match_protoc() {
    let m = FileStatus {
        size: 1_048_576,
        name: "a.bin".into(),
        ..Default::default()
    };
    assert_eq!(m.encode(), hex("088080401205612e62696e"));
    assert_eq!(FileStatus::decode(&m.encode()).unwrap(), m);
}

#[test]
fn a_present_rank_of_zero_is_written_and_an_absent_one_is_not() {
    // `rank = 0` is "slot granted" — the message that matters most.
    let granted = FileStatus {
        size: 1,
        rank: Some(0),
        ..Default::default()
    };
    assert_eq!(granted.encode(), hex("08012800"));
    assert_eq!(FileStatus::decode(&hex("08012800")).unwrap().rank, Some(0));

    let unchanged = FileStatus {
        size: 1,
        rank: None,
        ..Default::default()
    };
    assert_eq!(unchanged.encode(), hex("0801"), "absent writes nothing");
    assert_eq!(FileStatus::decode(&hex("0801")).unwrap().rank, None);
    // The two encodings differ by exactly the field, so a reader cannot confuse them.
    assert_ne!(granted.encode(), unchanged.encode());
}

#[test]
fn a_present_recheck_of_zero_is_written() {
    // 0 = stay connected; omitting it would read as "unchanged" and leave the downloader waiting
    // for a come-back time it was never told.
    let m = FileStatus {
        size: 1,
        recheck: Some(0),
        ..Default::default()
    };
    assert_eq!(m.encode(), hex("08014000"));
    assert_eq!(
        FileStatus::decode(&hex("08014000")).unwrap().recheck,
        Some(0)
    );
    assert_eq!(
        FileStatus::decode(&hex("0801")).unwrap().recheck,
        None,
        "absent stays absent"
    );
    // And a real come-back time.
    let t = FileStatus {
        size: 1,
        recheck: Some(1_800),
        ..Default::default()
    };
    assert_eq!(t.encode(), hex("080140880e"));
    assert_eq!(
        FileStatus::decode(&hex("080140880e")).unwrap().recheck,
        Some(1_800)
    );
}

#[test]
fn ping_is_field_thirteen() {
    let m = FileStatus {
        size: 1,
        ping: true,
        ..Default::default()
    };
    assert_eq!(m.encode(), hex("08016801"));
    assert!(FileStatus::decode(&hex("08016801")).unwrap().ping);
    // 0x68 is 13 << 3; a field-number slip would show here.
    assert_eq!(m.encode()[2], 0x68);
}

#[test]
fn an_empty_have_is_present_and_means_the_complete_file() {
    let m = FileStatus {
        size: 1,
        have: Some(Vec::new()),
        ..Default::default()
    };
    assert_eq!(m.encode(), hex("08012200"));
    let d = FileStatus::decode(&hex("08012200")).unwrap();
    assert_eq!(d.have, Some(Vec::new()));
    // Which is not the same as absent: absent = unchanged.
    assert_eq!(FileStatus::decode(&hex("0801")).unwrap().have, None);
}

#[test]
fn ed2k_and_a_note_match_protoc() {
    let m = FileStatus {
        size: 1,
        ed2k: vec![0xaa; 16],
        note: Some(Note {
            rating: 4,
            text: "hi".into(),
            nick: String::new(),
        }),
        ..Default::default()
    };
    let want = hex("08011a10aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3a06080412026869");
    assert_eq!(m.encode(), want);
    assert_eq!(FileStatus::decode(&want).unwrap(), m);
}

#[test]
fn an_empty_note_is_present_and_is_not_no_note() {
    // `3a 00`: a message field, present with nothing in it.
    let mut v = hex("0801");
    v.extend_from_slice(&[0x3a, 0x00]);
    let d = FileStatus::decode(&v).unwrap();
    assert_eq!(d.note, Some(Note::default()));
    assert_eq!(FileStatus::decode(&hex("0801")).unwrap().note, None);
    // Encoding it back keeps the present-empty message.
    assert_eq!(d.encode(), v);
}

#[test]
fn sources_repeat_rather_than_merge() {
    let one = Peer {
        id: ID.to_vec(),
        ep4: Some(EP4.to_vec()),
        ..Default::default()
    };
    let single = FileStatus {
        size: 1,
        sources: vec![one.clone()],
        ..Default::default()
    };
    assert_eq!(
        single.encode(),
        hex("0801321a0a1000112233445566778899aabbccddeeff12067f0000011ae1")
    );

    // protoc's two-source vector has the first source id-only and the second with an endpoint,
    // so the two field-6 entries have different lengths (18 and 26).
    let id_only = Peer {
        id: ID.to_vec(),
        ..Default::default()
    };
    let mut second = one.clone();
    second.ep4 = Some(vec![0x01, 0x02, 0x03, 0x04, 0x1a, 0xe1]);
    let two = FileStatus {
        size: 1,
        sources: vec![id_only, second.clone()],
        ..Default::default()
    };
    let want = hex(
        "080132120a1000112233445566778899aabbccddeeff321a0a1000112233445566778899aabbccddeeff1206010203041ae1",
    );
    assert_eq!(two.encode(), want, "two field-6 entries, not one");
    assert_eq!(FileStatus::decode(&want).unwrap().sources.len(), 2);
    assert_eq!(FileStatus::decode(&want).unwrap().sources[1], second);
}

#[test]
fn a_full_status_matches_protoc_and_survives_a_round_trip() {
    let m = FileStatus {
        size: 1_048_576,
        name: "a.bin".into(),
        ed2k: vec![0xaa; 16],
        have: Some(vec![0x03]),
        rank: Some(0),
        sources: vec![Peer {
            id: ID.to_vec(),
            ..Default::default()
        }],
        note: Some(Note {
            rating: 1,
            ..Default::default()
        }),
        recheck: Some(1_800),
        ping: true,
    };
    let want = hex(
        "088080401205612e62696e1a10aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa220103280032120a1000112233445566778899aabbccddeeff3a02080140880e6801",
    );
    assert_eq!(m.encode(), want);
    assert_eq!(FileStatus::decode(&want).unwrap(), m);
}

#[test]
fn extension_fields_are_skipped_as_unknown() {
    // Fields 9 to 12 and 14 belong to extensions (§12.1's comments); a client without them must
    // read the message anyway.
    let mut v = hex("0801");
    v.extend_from_slice(&[0x48, 0x2a]); // field 9, varint
    v.extend_from_slice(&[0x52, 0x01, 0xff]); // field 10, bytes
    v.extend_from_slice(&[0x70, 0x01]); // field 14, varint
    let d = FileStatus::decode(&v).unwrap();
    assert_eq!(d.size, 1);
    assert_eq!(d.rank, None);
    assert!(d.sources.is_empty());
}

#[test]
fn an_invalid_utf8_name_is_malformed() {
    // `string` is UTF-8; protoc refuses to produce this, so a peer that sends it is malformed.
    let v = vec![0x12, 0x02, 0xff, 0xfe];
    assert_eq!(FileStatus::decode(&v), Err(StreamError::Malformed));
}

#[test]
fn a_rank_above_u32_max_saturates() {
    // Field 5, varint 2^32 + 1: a queue position that cannot fit reads as the largest one, never
    // as 0 — 0 would say the slot was granted.
    let v = [0x28u8, 0x81, 0x80, 0x80, 0x80, 0x10];
    assert_eq!(FileStatus::decode(&v).unwrap().rank, Some(u32::MAX));
    assert_ne!(FileStatus::decode(&v).unwrap().rank, Some(0));
}

#[test]
fn a_bad_nested_peer_is_malformed_not_dropped() {
    // A source with a 3-byte id is not a source; the whole message is refused rather than the
    // entry silently skipped.
    let v = hex("08013203120102");
    assert_eq!(FileStatus::decode(&v), Err(StreamError::Malformed));
}

#[test]
fn an_all_default_status_writes_nothing() {
    // proto3 omissions: size 0, an empty name and no ed2k leave a message with no fields at all,
    // and no presence field may turn that into `08 00`.
    assert_eq!(FileStatus::default().encode(), Vec::<u8>::new());
    // A size of zero is not a real file, but the encoder must not invent a field for it.
    assert!(!FileStatus::default().encode().contains(&0x08));
}
