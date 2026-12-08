//! QueryHit, Push and Bye bodies — the descriptors the crate previously framed and forwarded
//! without understanding.
//!
//! Every field offset below is quoted from the normative table in
//! `rfc-gnutella.sourceforge.net/developer/testing/messageArchitecture.html` §2.4.5 (Query Hit),
//! §2.4.6 (Push) and the Bye section; the numbers are the draft's own "Bytes:" column, not
//! inferred from a capture.
//!
//! The two traps this file exists to pin:
//!
//! 1. **The QueryHit header mixes byte orders.** Port is little-endian, but the IP address is
//!    explicitly "big-endian format". A servent that reads both the same way gets a plausible
//!    IP for its own machine's byte order and a wrong one for everyone else's.
//! 2. **A result entry ends with TWO nulls when there are no extensions** — one terminating the
//!    file name, one terminating the (empty) extensions block. Reading one null and stopping
//!    desynchronises every subsequent entry in the set.

use p2pwire_gnutella::{Descriptor, GnuError, QueryHit, ResultEntry, HEADER_LEN};

fn entry(index: u32, size: u32, name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(name.as_bytes());
    v.push(0);
    v.push(0); // the extensions block's own terminator
    v
}

/// The 16-byte servent identifier that every QueryHit ends with.
const SID: [u8; 16] = [
    0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
];

// ---------------------------------------------------------------------------
// QueryHit: header field offsets and the mixed byte order
// ---------------------------------------------------------------------------

#[test]
fn a_query_hit_header_uses_the_drafts_offsets_and_byte_orders() {
    // 0 number of hits, 1-2 port, 3-6 IP (BIG endian), 7-10 speed, 11- results, last 16 sid.
    let mut p = Vec::new();
    p.push(1); // number of hits
    p.extend_from_slice(&6346u16.to_le_bytes()); // port LE: 0x8c 0x18
    p.extend_from_slice(&[192, 168, 1, 42]); // IP BE: written in human order
    p.extend_from_slice(&10_000u32.to_le_bytes()); // speed LE
    p.extend_from_slice(&entry(7, 1234, "song.mp3"));
    p.extend_from_slice(&SID);

    let hit = QueryHit::parse(&p).expect("must parse");
    assert_eq!(hit.port, 6346);
    assert_eq!(
        hit.ip, [192, 168, 1, 42],
        "the draft says the IP is big-endian, so these bytes ARE the address"
    );
    assert_eq!(hit.speed, 10_000);
    assert_eq!(hit.results.len(), 1);
    assert_eq!(hit.results[0].index, 7);
    assert_eq!(hit.results[0].size, 1234);
    assert_eq!(hit.results[0].name, "song.mp3");
    assert_eq!(hit.servent_id, SID);
}

#[test]
fn the_port_is_little_endian_and_the_ip_is_not() {
    // The single most common Gnutella parser bug. Pinned as a pair so that "fixing" one
    // byte order by making it match the other breaks this test.
    let mut p = vec![1u8];
    p.extend_from_slice(&[0xca, 0x18]); // 6346 = 0x18CA, little-endian
    p.extend_from_slice(&[10, 0, 0, 1]); // 10.0.0.1 in HUMAN order = BE
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&entry(1, 2, "x"));
    p.extend_from_slice(&SID);

    let hit = QueryHit::parse(&p).unwrap();
    assert_eq!(hit.port, 6346, "port 0x18CA read little-endian");
    assert_eq!(hit.ip, [10, 0, 0, 1], "IP read as-is, not swapped");
}

#[test]
fn the_number_of_hits_field_is_authoritative_and_a_mismatch_is_a_parse_error() {
    // The count is on the wire, so it is trusted only as far as it agrees with the bytes. A
    // count of 3 with 1 entry present must be refused, not silently accepted as 1.
    let mut p = vec![3u8]; // claims three hits
    p.extend_from_slice(&1u16.to_le_bytes());
    p.extend_from_slice(&[127, 0, 0, 1]);
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&entry(1, 2, "only-one"));
    p.extend_from_slice(&SID);

    match QueryHit::parse(&p) {
        Err(GnuError::HitCountMismatch { declared, found }) => {
            assert_eq!(declared, 3);
            assert_eq!(found, 1);
        }
        other => panic!("expected HitCountMismatch, got {other:?}"),
    }
}

#[test]
fn a_zero_hit_query_hit_is_legal_and_carries_no_results() {
    // The draft allows Number_of_Hits = 0; such a message is still 11 + 16 bytes and is used
    // to convey the servent id and speed.
    let mut p = vec![0u8];
    p.extend_from_slice(&6346u16.to_le_bytes());
    p.extend_from_slice(&[1, 2, 3, 4]);
    p.extend_from_slice(&99u32.to_le_bytes());
    p.extend_from_slice(&SID);
    assert_eq!(p.len(), 11 + 16);

    let hit = QueryHit::parse(&p).unwrap();
    assert!(hit.results.is_empty());
    assert_eq!(hit.servent_id, SID);
}

#[test]
fn several_result_entries_do_not_desynchronise() {
    // Each entry ends with a double null; if the parser consumed only one, entry two would
    // start on the leftover null and every field after it would be shifted.
    let mut p = vec![3u8];
    p.extend_from_slice(&6346u16.to_le_bytes());
    p.extend_from_slice(&[8, 8, 8, 8]);
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&entry(1, 10, "a.mp3"));
    p.extend_from_slice(&entry(2, 20, "bb.mp3"));
    p.extend_from_slice(&entry(3, 30, "ccc.mp3"));
    p.extend_from_slice(&SID);

    let hit = QueryHit::parse(&p).unwrap();
    assert_eq!(hit.results.len(), 3);
    assert_eq!(hit.results[0].name, "a.mp3");
    assert_eq!(hit.results[1].name, "bb.mp3");
    assert_eq!(hit.results[2].name, "ccc.mp3");
    assert_eq!(hit.results[2].index, 3);
    assert_eq!(hit.results[2].size, 30);
}

#[test]
fn a_result_entry_with_ggg_ep_extensions_keeps_them() {
    // Extensions block: "urn:sha1:..." HUGE, 0x1C separator, then the GGEP block 0xC3....
    let mut p = vec![1u8];
    p.extend_from_slice(&6346u16.to_le_bytes());
    p.extend_from_slice(&[8, 8, 4, 4]);
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes()); // index
    p.extend_from_slice(&7u32.to_le_bytes()); // size
    p.extend_from_slice(b"f.bin\0");
    p.extend_from_slice(b"urn:sha1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    p.push(0x1c);
    p.push(0xc3);
    p.push(0x19); // flags: last + ... (whatever GGEP wants); dump as opaque
    p.push(0); // the extensions block's terminator
    p.extend_from_slice(&SID);

    let hit = QueryHit::parse(&p).unwrap();
    assert_eq!(hit.results.len(), 1);
    let ext = hit.results[0]
        .extensions
        .as_deref()
        .expect("extensions present");
    assert!(
        ext.starts_with(b"urn:sha1:"),
        "HUGE block comes first, before the 0x1C separator"
    );
    assert!(
        ext.contains(&0xc3),
        "and the GGEP block is after it, since GGEP may contain 0x1C"
    );
}

#[test]
fn a_result_name_that_runs_off_the_end_is_a_parse_error() {
    // This test used to be VACUOUS: it appended an unterminated name and no servent id, so
    // the message failed the `11 + 16` length check and never reached the name parser at all.
    // It passed for the wrong reason and would have passed with the name parser deleted.
    //
    // Now the message is well-formed everywhere except the thing under test: a correct
    // header, a correct 16-byte tail, and a result entry whose name has no terminator.
    let mut p = vec![1u8];
    p.extend_from_slice(&1u16.to_le_bytes());
    p.extend_from_slice(&[1, 1, 1, 1]);
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes()); // index
    p.extend_from_slice(&1u32.to_le_bytes()); // size
    p.extend_from_slice(b"abc"); // name with NO terminator and no extensions block
    p.extend_from_slice(&SID); // a valid 16-byte tail, so the length check passes
    assert_eq!(p.len(), 11 + 8 + 3 + 16);

    // The entry's bytes are: 8 fixed + "abc". Both terminators are missing, so the name
    // runs to the end of the entry body.
    assert!(
        matches!(QueryHit::parse(&p), Err(GnuError::MissingNul)),
        "an unterminated name must be a missing-NUL error, not a short payload"
    );
}

#[test]
fn a_result_entry_with_no_extensions_has_none_not_an_empty_block() {
    // The gap the `ext_end == 0` mutant exposed. A no-extensions entry ends with two nulls,
    // and the parser must report `None` - not `Some(vec![])`. The distinction matters to a
    // caller that decides whether to forward vendor data: an empty Some is a block that was
    // present and empty, which is a different message from no block at all.
    let mut p = vec![1u8];
    p.extend_from_slice(&1u16.to_le_bytes());
    p.extend_from_slice(&[1, 1, 1, 1]);
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&entry(1, 2, "plain.mp3"));
    p.extend_from_slice(&SID);

    let hit = QueryHit::parse(&p).unwrap();
    assert_eq!(
        hit.results[0].extensions, None,
        "no extensions block means None, never Some(empty)"
    );
}

#[test]
fn a_missing_name_terminator_is_refused_even_though_the_extensions_null_is_present() {
    // The gap the `name nul optional` mutant exposed: every other test has a terminator, so
    // `unwrap_or(len)` looked harmless. Here the name has NO null of its own and the only
    // possible null is the extensions block's - so a parser that skips the name terminator
    // reads the name as "x" plus whatever it likes and the entry decodes as garbage rather
    // than failing. The refusal must come from the missing terminator itself.
    //
    // Constructed so the byte count is otherwise perfect: a lenient parser would happily
    // return a one-entry result here.
    let mut p = vec![1u8];
    p.extend_from_slice(&1u16.to_le_bytes());
    p.extend_from_slice(&[1, 1, 1, 1]);
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes()); // index
    p.extend_from_slice(&1u32.to_le_bytes()); // size
    p.extend_from_slice(b"\0\0"); // an empty NAME, correctly terminated, and an empty ext
    p.extend_from_slice(&SID);

    // This one is legal: an empty name is odd but well-formed, so it must parse and show the
    // name as empty rather than swallowing bytes from the servent id.
    let ok = QueryHit::parse(&p).expect("an empty name is still terminated");
    assert_eq!(ok.results.len(), 1);
    assert_eq!(ok.results[0].name, "");
    assert_eq!(ok.servent_id, SID, "the sid must not be eaten by the name");

    // Now the same message with the name's terminator removed and the length kept: the
    // remaining bytes are exactly the size the old parser would have consumed.
    let mut bad = p.clone();
    bad.remove(11 + 8); // drop the name's null, leaving one null (the ext block's)
    // Any refusal is acceptable; the point is that it does not succeed.
    assert!(
        QueryHit::parse(&bad).is_err(),
        "a missing name terminator must not parse"
    );
}

#[test]
fn a_query_hit_without_its_sixteen_byte_servent_id_is_refused() {
    let mut p = vec![1u8];
    p.extend_from_slice(&1u16.to_le_bytes());
    p.extend_from_slice(&[1, 1, 1, 1]);
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&entry(1, 1, "x"));
    // sid missing

    assert!(matches!(QueryHit::parse(&p), Err(GnuError::Truncated { .. })));
}

// ---------------------------------------------------------------------------
// Push: 16 sid + 4 index + 4 IP (BE) + 2 port
// ---------------------------------------------------------------------------

#[test]
fn a_push_body_uses_the_drafts_offsets() {
    // 0-15 sid, 16-19 file index, 20-23 IP (big-endian), 24-25 port, 26- optional GGEP.
    let mut p = Vec::new();
    p.extend_from_slice(&SID);
    p.extend_from_slice(&42u32.to_le_bytes());
    p.extend_from_slice(&[203, 0, 113, 7]);
    p.extend_from_slice(&6881u16.to_le_bytes());

    let push = p2pwire_gnutella::Push::parse(&p).expect("must parse");
    assert_eq!(push.servent_id, SID);
    assert_eq!(push.file_index, 42);
    assert_eq!(push.ip, [203, 0, 113, 7]);
    assert_eq!(push.port, 6881);
    assert!(push.ggep.is_none());
}

#[test]
fn a_push_body_shorter_than_26_bytes_is_refused() {
    // 26 is the fixed minimum; without the port there is nowhere to push to.
    let mut p = Vec::new();
    p.extend_from_slice(&SID);
    p.extend_from_slice(&42u32.to_le_bytes());
    p.extend_from_slice(&[203, 0, 113, 7]);
    assert_eq!(p.len(), 24);
    assert!(matches!(p2pwire_gnutella::Push::parse(&p), Err(GnuError::WrongSize { .. })));
}

#[test]
fn a_push_body_may_carry_a_trailing_ggep_block() {
    let mut p = Vec::new();
    p.extend_from_slice(&SID);
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&[1, 2, 3, 4]);
    p.extend_from_slice(&1u16.to_le_bytes());
    p.extend_from_slice(&[0xc3, 0x19, b'a', 0x00]);

    let push = p2pwire_gnutella::Push::parse(&p).unwrap();
    assert_eq!(push.port, 1);
    assert_eq!(push.ggep.as_deref(), Some(&[0xc3, 0x19, b'a', 0x00][..]));
}

// ---------------------------------------------------------------------------
// Bye: code + null-terminated description
// ---------------------------------------------------------------------------

#[test]
fn a_bye_body_is_a_code_and_a_null_terminated_description() {
    let mut p = Vec::new();
    p.extend_from_slice(&503u16.to_le_bytes());
    p.extend_from_slice(b"Send Queue Overflow\0");

    let bye = p2pwire_gnutella::Bye::parse(&p).expect("must parse");
    assert_eq!(bye.code, 503);
    assert_eq!(bye.description, "Send Queue Overflow");
}

#[test]
fn a_bye_description_running_off_the_end_is_refused() {
    let mut p = Vec::new();
    p.extend_from_slice(&200u16.to_le_bytes());
    p.extend_from_slice(b"no terminator");
    // The description is NUL-terminated, so its absence is a missing terminator rather than
    // a short payload: the bytes are all there, the terminator is not.
    assert!(matches!(
        p2pwire_gnutella::Bye::parse(&p),
        Err(GnuError::MissingNul)
    ));
}

// ---------------------------------------------------------------------------
// Routing: the descriptor table is reachable from a framed message
// ---------------------------------------------------------------------------

#[test]
fn the_descriptor_dispatches_the_three_new_bodies_from_a_framed_message() {
    // A QueryHit inside a real 23-byte header, so the offsets are proven end to end.
    let mut body = vec![1u8];
    body.extend_from_slice(&6346u16.to_le_bytes());
    body.extend_from_slice(&[192, 168, 0, 2]);
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&entry(5, 6, "z.txt"));
    body.extend_from_slice(&SID);

    let msg = p2pwire_gnutella::Message::new([9u8; 16], 0x81, 7, 0, body.clone());
    let wire = msg.encode();
    assert_eq!(wire.len(), HEADER_LEN + body.len());

    let (parsed, used) = p2pwire_gnutella::Message::parse(&wire).unwrap().unwrap();
    assert_eq!(used, wire.len());
    match parsed.descriptor().unwrap() {
        Descriptor::QueryHit(h) => {
            assert_eq!(h.port, 6346);
            assert_eq!(h.results[0].name, "z.txt");
        }
        other => panic!("expected QueryHit, got {other:?}"),
    }
}

#[test]
fn a_result_entry_round_trips_through_its_encoder() {
    let e = ResultEntry {
        index: 99,
        size: 0xdead_beef,
        name: "16 - track.flac".to_string(),
        extensions: None,
    };
    let bytes = e.encode();
    // 4 index + 4 size + name + 1 null + 1 null for the empty extensions block.
    assert_eq!(bytes.len(), 8 + "16 - track.flac".len() + 2);
    assert_eq!(*bytes.last().unwrap(), 0, "extensions block terminator");
    assert_eq!(
        bytes[bytes.len() - 2],
        0,
        "file name terminator, immediately before it"
    );
}
