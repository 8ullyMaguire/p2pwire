//! The Winny query body, as `CQuery::mf_CQuery_0080` reads it (`71/CQuery.cpp`).
//!
//! `mf_CQuery_0080` is a **wire** deserialiser: it walks a byte buffer with explicit
//! widths, so its sequence is the layout — unlike `CKeyHeader`'s field offsets in
//! `CKey.h`, which are the offsets of the 32-bit reimplementation's memory, not the
//! wire. The distinction matters: only the second is evidence.
//!
//! Three details of that walk are load-bearing and each has a test:
//!
//! * the **first byte is skipped**; the reader consumes it and stores nothing;
//! * the filename is consumed as **`len + 2` bytes** — the reader copies the NUL and one
//!   more byte past it, so a writer that emits `len + 1` desynchronises the whole body;
//! * a peer address is stored with bytes 2-4 XORed with `'^'`, which is what
//!   `mf_CQuery_0030` writes and what the reader keeps.

use p2pwire_winny::{masked_addr, Query, WinnyError, ADDRESS_MASK};

fn key() -> p2pwire_winny::KeyEntry {
    p2pwire_winny::KeyEntry {
        addr1: masked_addr([192, 168, 1, 9]),
        port1: 8080,
        addr2: masked_addr([10, 0, 0, 7]),
        port2: 0,
        unk0: 0x0102_0304,
        hash: [0xAB; 16],
        filename: b"some file.mp3".to_vec(),
        unk1: *b"11bytesokay",
        unk2: b"short".to_vec(),
        unk10: 1500,
        unk11: 0x9876_5432,
        time: 1_700_000_000,
        flag002: true,
        flag12: 0,
        indirect: false,
    }
}

#[test]
fn a_query_round_trips_through_the_reader_that_defined_it() {
    let q = Query {
        lead: 0x42,
        unk02: true,
        unk01: false,
        unk03: true,
        bbs: false,
        unk2: 0x0A0B_0C0D,
        filename: b"a query string".to_vec(),
        unk1: *b"abcdefghijk",
        hosts: vec![p2pwire_winny::HostEntry { addr: [1, 2, 3, 4], unk: 0xBEEF }],
        keys: vec![key()],
    };
    let wire = q.encode();
    let (back, used) = Query::parse(&wire).expect("decode");
    assert_eq!(used, wire.len(), "the reader consumed the whole body");
    assert_eq!(back, q);
}

#[test]
fn the_first_byte_is_skipped_rather_than_stored() {
    // `arg_0=arg_0+1;` before anything is read.
    let q = Query { lead: 0x42, ..Query::default() };
    let wire = q.encode();
    let (back, _) = Query::parse(&wire).expect("decode");
    assert_eq!(back.lead, wire[0], "the byte is preserved so it can be re-emitted");
    // Changing it changes nothing else about the decode.
    let mut other = wire.clone();
    other[0] = 0x99;
    let (back2, _) = Query::parse(&other).expect("decode");
    assert_eq!(back2.lead, 0x99);
    assert_eq!(back2.filename, back.filename);
}

#[test]
fn the_filename_field_costs_its_length_plus_two_bytes() {
    // `memcpy(..., filenamelen + 2)` then `arg_0 += 2 + filenamelen`.
    let q = Query { filename: b"abc".to_vec(), ..Query::default() };
    let wire = q.encode();
    // lead(1) + 4 flags(4) + unk2(4) = 9, then the length byte at 9, ten bytes of name.
    assert_eq!(wire[9], 3, "the length byte");
    assert_eq!(&wire[10..15], b"abc\0\0", "three bytes, a NUL and one more");
    let (back, used) = Query::parse(&wire).expect("decode");
    assert_eq!(back.filename, b"abc");
    assert_eq!(used, wire.len());
}

#[test]
fn a_peer_address_is_masked_with_94_on_its_last_three_octets() {
    // `def.h:43`, verbatim:
    //     #define ny_addrcrypter(dest,src) (dest)->b1=(src).b1;
    //         (dest)->b2=(src).b2^94; (dest)->b3=(src).b3^94; (dest)->b4=(src).b4^94;
    // `ny_addrset` fixes the order b1,b2,b3,b4, so the *first* octet is carried plain and
    // the other three are XORed with 94 (which is '^'). This was written the other way
    // round first, and the fixture and the transcription agreed with the wrong reading —
    // both were mine, so neither was a check.
    let masked = masked_addr([192, 168, 1, 9]);
    assert_eq!(masked, [192, 168 ^ 94, 1 ^ 94, 9 ^ 94]);
    assert_eq!(masked[0], 192, "the first octet is not masked");
    assert_eq!(masked_addr(masked), [192, 168, 1, 9], "and the mask is its own inverse");
    // `mf_CMainControl_0880` applies the same four assignments to a received key.
    assert_eq!(ADDRESS_MASK, 94);
}

#[test]
fn the_second_eleven_byte_field_is_capped_at_eleven_on_read() {
    // `local_04 = *arg_0; if ( local_04 > 11 ) local_04 = 11;` — and the reader then
    // advances by the capped length, so the four bytes past eleven are left for the
    // fields that follow. The crate's own encoder never emits one, so the wire is built
    // by hand: a fixture that only round-trips could not reach this branch.
    let mut w = vec![0u8];                                  // lead
    w.extend_from_slice(&[0, 0, 0, 0]);                     // flags
    w.extend_from_slice(&0u32.to_le_bytes());               // unk2
    w.push(0);
    w.extend_from_slice(&[0, 0]);                           // filename, len 0
    w.extend_from_slice(&[0u8; 11]);                        // unk1
    w.push(0);                                              // no hosts
    w.extend_from_slice(&1u16.to_le_bytes());               // one key
    w.extend_from_slice(&[0u8; 4]);
    w.extend_from_slice(&0u16.to_le_bytes());
    w.extend_from_slice(&[0u8; 4]);
    w.extend_from_slice(&0u16.to_le_bytes());
    w.extend_from_slice(&0u32.to_le_bytes());
    w.extend_from_slice(&[0u8; 16]);                        // hash
    w.push(0);
    w.extend_from_slice(&[0, 0]);                           // key filename
    w.extend_from_slice(&[0u8; 11]);                        // unk1
    w.push(15);                                             // unk2 length, over the cap
    w.extend_from_slice(b"fifteen bytes!!");                // fifteen bytes
    w.extend_from_slice(&0u16.to_le_bytes());
    w.extend_from_slice(&0u32.to_le_bytes());
    w.extend_from_slice(&0u32.to_le_bytes());
    w.push(0);
    w.push(0);

    let (q, used) = Query::parse(&w).expect("a long field is capped, not refused");
    assert_eq!(q.keys[0].unk2, b"fifteen byt".to_vec(), "eleven bytes, not fifteen");
    assert_eq!(used, w.len() - 4, "the four bytes past the cap are read as what follows");
}

#[test]
fn a_body_that_ends_inside_a_record_is_truncated_not_reinterpreted() {
    let q = Query { keys: vec![key()], ..Query::default() };
    let wire = q.encode();
    for cut in [9usize, 12, wire.len() - 30, wire.len() - 1] {
        assert!(
            matches!(Query::parse(&wire[..cut]), Err(WinnyError::Truncated { .. })),
            "a body cut at {cut} of {} must be refused",
            wire.len()
        );
    }
}

#[test]
fn an_empty_query_is_legal_and_still_carries_its_header() {
    let q = Query::default();
    let wire = q.encode();
    let (back, used) = Query::parse(&wire).expect("decode");
    assert_eq!(used, wire.len());
    assert_eq!(back, q);
    assert!(back.hosts.is_empty() && back.keys.is_empty());
}

#[test]
fn several_hosts_and_keys_keep_their_order() {
    // The host list is counted by one byte and the key list by two, so a record count
    // above 255 is expressible only for keys — but order is the thing a relay depends
    // on, and neither list may be sorted, deduplicated or reversed by the codec.
    let mut k2 = key();
    k2.hash = [0xCD; 16];
    k2.filename = b"second".to_vec();
    let q = Query {
        hosts: vec![
            p2pwire_winny::HostEntry { addr: [1, 1, 1, 1], unk: 1 },
            p2pwire_winny::HostEntry { addr: [2, 2, 2, 2], unk: 2 },
            p2pwire_winny::HostEntry { addr: [3, 3, 3, 3], unk: 3 },
        ],
        keys: vec![key(), k2],
        ..Query::default()
    };
    let wire = q.encode();
    let (back, _) = Query::parse(&wire).expect("decode");
    assert_eq!(back.hosts, q.hosts);
    assert_eq!(back.keys[0].hash, [0xAB; 16]);
    assert_eq!(back.keys[1].hash, [0xCD; 16]);
    assert_eq!(back, q);
}

#[test]
fn the_lead_byte_is_the_message_tag_thirteen() {
    // `mf_CQuery_0070` opens `arg_0[0]=13;` — the byte is not a caller's choice, it is
    // the tag that makes the body a query. The reader skips it, so a relay must keep
    // whatever arrived; a body composed from scratch must carry thirteen.
    assert_eq!(Query::default().lead, 13);
    assert_eq!(Query::default().encode()[0], 13, "a fresh query starts with its tag");
    // And it survives a parse, because a relay re-emits it rather than re-deriving it.
    let mut wire = Query::default().encode();
    wire[0] = 7;
    assert_eq!(Query::parse(&wire).expect("decode").0.lead, 7);
}

#[test]
fn an_indirect_record_zeroes_its_second_address_and_keeps_twelve_bytes() {
    // `mf_CQuery_0070`, the `arg_1` branch: an address, its port, then `memset(...,0,6)`.
    // Four plus two plus six is twelve, the same as the two-address form, so the two are
    // told apart by value and never by length.
    let direct = p2pwire_winny::KeyEntry {
        addr1: masked_addr([192, 168, 1, 9]), port1: 8080,
        addr2: masked_addr([10, 0, 0, 7]), port2: 9000,
        ..key()
    };
    let indirect = p2pwire_winny::KeyEntry { indirect: true, ..direct.clone() };
    assert!(!direct.is_indirect());
    assert!(indirect.is_indirect());
    assert_eq!(
        indirect.encode_key_record().len(),
        direct.encode_key_record().len(),
        "both forms are twelve bytes before the word that follows"
    );
    let w = indirect.encode_key_record();
    assert_eq!(&w[6..12], &[0u8; 6], "the second address and its port are zero");
}

#[test]
fn a_key_whose_flag_exceeds_four_is_dropped_from_the_body_but_counted_apart() {
    // `if (*(unsigned char *)&local_06->m_flg_unk12 > 4) continue;` — a record past four
    // is stale and is not written, and the count written is the number kept.
    let mut fresh = key();
    fresh.flag12 = 4;
    let mut stale = key();
    stale.flag12 = 5;
    let q = Query { keys: vec![fresh, stale], ..Query::default() };
    let wire = q.encode();
    let (back, _) = Query::parse(&wire).expect("decode");
    assert_eq!(back.keys.len(), 1, "the stale key is not on the wire");
    assert_eq!(back.keys[0].flag12, 4);
    assert_eq!(p2pwire_winny::KEEP_MAX_FLAG12, 4);
}

#[test]
fn the_artefacts_writer_and_reader_disagree_by_two_bytes() {
    // `mf_CQuery_0070` (the writer) does
    //     local_01 = strlen(m_sz_filename__);
    //     memcpy(arg_0+local_00, this, local_01);   local_00 += local_01;
    // and `mf_CQuery_0080` (the reader) does
    //     memcpy(m_sz_filename_, arg_0, filenamelen + 2);   arg_0 += 2 + filenamelen;
    // Same struct, same file, two bytes apart. A body the artefact writes is therefore
    // desynchronised by two bytes when the artefact reads it — from the filename onward.
    // Its *key* record does not have the defect: there it copies `local_08 + 2`.
    //
    // This crate writes the reader's form, because the reader is what will consume it.
    // Both offsets are asserted here so the disagreement is pinned rather than assumed.
    let name = b"a query string";
    let q = Query { filename: name.to_vec(), unk1: *b"abcdefghijk", ..Query::default() };
    let wire = q.encode();
    let reader_offset = 10 + name.len() + 2;   // where mf_CQuery_0080 resumes
    let writer_offset = 10 + name.len();       // where mf_CQuery_0070 resumes
    assert_eq!(&wire[reader_offset..reader_offset + 11], b"abcdefghijk");
    assert_eq!(wire[writer_offset], 0, "the writer's offset lands on the first pad byte");
    assert_eq!(reader_offset - writer_offset, 2);
    // For the full fixture (one host, one key) a second transcription of the writer
    // builds 121 bytes and this crate builds 123, the writer's bytes with two zeros at
    // the writer's own offset. This keyless body is 40 rather than 38 for the same reason.
    assert_eq!(wire.len(), 40);
}
