//! `QH2` — the query-hit body, pinned against Shareaza's own writer and reader.
//!
//! Sources, both in `trunk/shareaza/` of `svn.code.sf.net/p/shareaza/code`:
//!
//! * `LocalSearch.cpp` `CLocalSearch::AddHitG2` (from line 436) — what Shareaza
//!   *emits*, field by field, including the two-pass group sizing.
//! * `QueryHit.cpp` `CQueryHit::ReadG2Packet` (line 1297) — what Shareaza
//!   *accepts*, including the minimum digest length per URN name and the final
//!   `if ( ! HasHash() ) AfxThrowUserException()`.
//! * `G2Packet.h` — the child names. Every one of them is a surprise if guessed:
//!   `/SZ` not `/S`, `/ID` not `/O`, `/PART`, `/PVU`, `/COLLECT` not `/COLL`.
//!
//! A `QH2` is a compound packet whose children are `/H` hit descriptors, and each
//! `/H` is itself compound: its body is a sequence of the children below. One
//! `QH2` can carry several `/H`, so several files.

use p2pwire_gnutella2::{G2Error, Hash, Hit, Packet, QueryHit};

fn sha1() -> [u8; 20] {
    let mut h = [0u8; 20];
    for (i, b) in h.iter_mut().enumerate() {
        *b = i as u8;
    }
    h
}

fn tiger() -> [u8; 24] {
    let mut h = [0u8; 24];
    for (i, b) in h.iter_mut().enumerate() {
        *b = 0xA0 + i as u8;
    }
    h
}

/// The exact tree `AddHitG2` builds for a file that has both a Tiger and a SHA-1
/// hash, a size below 4 GiB, a name, and a URL the receiver should resolve from
/// the connection instead of from the body.
fn shareazas_bp_hit() -> Hit {
    Hit {
        hash: Hash::BitPrint {
            sha1: sha1(),
            tiger: tiger(),
        },
        extra_hashes: vec![],
        name: Some("a.txt".to_string()),
        size: Some(500),
        url: None,
        resolve_url: true,
        group: None,
        index: None,
        hit_sources: 0,
        partial: None,
        collection: false,
        bogus: false,
        preview: false,
        preview_url: None,
        big_endian: false,
    }
}

#[test]
fn a_bitprint_hit_re_encodes_to_the_bytes_shareaza_writes() {
    let wire = shareazas_bp_hit().to_descriptor().expect("descriptor").encode().expect("encode");

    // Parse the descriptor back so every assertion below is about real emitted
    // bytes rather than about the encoder agreeing with itself.
    let (packet, used) = Packet::parse(&wire, false).expect("parse");
    assert_eq!(used, wire.len());
    assert_eq!(packet.name, b"H");
    assert_eq!(
        packet.children.len(),
        3,
        "AddHitG2 writes URN, DN and URL in that order"
    );

    // /URN body = "bp\0" then SHA-1 then Tiger: AddHitG2 writes the SHA-1 first
    // even though the name lists the Tiger first.
    let mut expect_urn = b"bp\0".to_vec();
    expect_urn.extend_from_slice(&sha1());
    expect_urn.extend_from_slice(&tiger());
    assert_eq!(packet.children[0].name, b"URN");
    assert_eq!(packet.children[0].payload, expect_urn);

    // /DN body = BE u32 size then the name, unterminated.
    assert_eq!(packet.children[1].name, b"DN");
    assert_eq!(packet.children[1].payload, b"\x00\x00\x01\xf4a.txt");

    // /URL body = empty, which is how Shareaza says "resolve me from the peer".
    assert_eq!(packet.children[2].name, b"URL");
    assert!(packet.children[2].payload.is_empty());
}

#[test]
fn the_descriptive_name_carries_a_big_endian_four_byte_size_and_no_terminator() {
    let wire = shareazas_bp_hit().to_descriptor().expect("descriptor").encode().expect("encode");
    let dn = b"DN\x00\x00\x01\xf4a.txt";
    assert!(
        wire.windows(dn.len()).any(|w| w == dn),
        "expected a DN child whose body is BE(500) then the unterminated name; got {wire:02x?}"
    );
}

#[test]
fn a_file_over_four_gigabytes_moves_its_size_into_sz_and_leaves_dn_nameless() {
    let mut hit = shareazas_bp_hit();
    hit.size = Some(0x1_0000_0001);

    let wire = hit.to_descriptor().expect("descriptor").encode().expect("encode");
    let (p, _) = Packet::parse(&wire, false).expect("parse");

    let sz = p
        .children
        .iter()
        .find(|c| c.name == b"SZ")
        .expect("an eight-byte /SZ");
    // WriteInt64 reverses only when the packet is flagged big-endian, so an
    // unflagged hit carries a little-endian size. Getting this wrong would make
    // every 4 GiB+ file's size wrong by a factor of 2^32.
    assert_eq!(sz.payload, 0x1_0000_0001u64.to_le_bytes());

    let dn = p
        .children
        .iter()
        .find(|c| c.name == b"DN")
        .expect("a /DN");
    assert_eq!(dn.payload, b"a.txt", "with the size in /SZ, /DN is bare");
}

#[test]
fn a_big_endian_hit_carries_a_big_endian_size() {
    let mut hit = shareazas_bp_hit();
    hit.size = Some(0x1_0000_0001);
    hit.big_endian = true;

    let wire = hit.to_descriptor().expect("descriptor").encode().expect("encode");
    let (p, _) = Packet::parse(&wire, true).expect("parse");
    let sz = p.children.iter().find(|c| c.name == b"SZ").expect("/SZ");
    assert_eq!(sz.payload, 0x1_0000_0001u64.to_be_bytes());

    // And it must decode back to the same value, not to 0x0100000001000000.
    let back = Hit::from_descriptor(&p).expect("decode");
    assert_eq!(back.size, Some(0x1_0000_0001));
}

#[test]
fn a_four_byte_sz_is_accepted_because_shareazas_reader_takes_either_width() {
    // ReadG2Packet: `if ( nPacket == 4 ) m_nSize = ReadLongBE(); else if ( nPacket == 8 ) ...`
    let packet = Packet::with_payload("H", vec![])
        .child(Packet::with_payload("URN", b"ttr\0\xa0\xa1".to_vec()))
        .child(Packet::with_payload("SZ", 500u32.to_be_bytes().to_vec()));
    // Pad the URN to a real Tiger length so the only interesting field is /SZ.
    let mut packet = packet;
    packet.children[0] = Packet::with_payload("URN", {
        let mut v = b"ttr\0".to_vec();
        v.extend_from_slice(&tiger());
        v
    });

    let hit = Hit::from_descriptor(&packet).expect("parse");
    assert_eq!(hit.size, Some(500));
    assert_eq!(hit.hash, Hash::Tiger { tiger: tiger() });
}

#[test]
fn a_zero_length_url_means_resolve_from_the_peer_and_is_not_an_empty_url() {
    let hit = shareazas_bp_hit();
    assert!(hit.resolve_url);
    assert_eq!(hit.url, None);

    let parsed = Hit::from_descriptor(&hit.to_descriptor().expect("descriptor")).expect("parse");
    assert!(parsed.resolve_url, "zero-length /URL must survive as a flag");
    assert_eq!(parsed.url, None, "and must not become Some(\"\")");
}

#[test]
fn cached_source_counts_accumulate_across_descriptors() {
    // ReadG2Packet does `m_nHitSources += ReadShortBE()`, so two /CSC children
    // in one descriptor add up rather than replace.
    let mut body = Packet::new("H");
    for n in [5u16, 7u16] {
        body = body.child(Packet::with_payload("CSC", n.to_be_bytes().to_vec()));
    }
    body = body.child(Packet::with_payload("URN", {
        let mut v = b"sha1\0".to_vec();
        v.extend_from_slice(&sha1());
        v
    }));

    let hit = Hit::from_descriptor(&body).expect("parse");
    assert_eq!(hit.hit_sources, 12, "5 + 7, not 7");
}

#[test]
fn a_descriptor_with_no_urn_is_refused_because_shareaza_throws_on_it() {
    let packet = Packet::new("H").child(Packet::with_payload("DN", b"\x00\x00\x00\x01x".to_vec()));
    assert_eq!(
        Hit::from_descriptor(&packet).unwrap_err(),
        G2Error::HitWithoutHash
    );
}

#[test]
fn a_digest_shorter_than_its_name_allows_is_refused() {
    // `if ( nPacket >= 20 && strURN == _T("sha1") )` — 19 bytes falls through to
    // the unknown-URN throw.
    let mut v = b"sha1\0".to_vec();
    v.extend_from_slice(&sha1()[..19]);
    let packet = Packet::new("H").child(Packet::with_payload("URN", v));
    assert!(
        matches!(Hit::from_descriptor(&packet), Err(G2Error::BadUrn(_))),
        "a 19-byte sha1 digest must be refused"
    );
}

#[test]
fn an_unknown_urn_name_is_refused_rather_than_kept_as_opaque_bytes() {
    let packet = Packet::new("H").child(Packet::with_payload(
        "URN",
        b"crc32\0\x00\x00\x00\x00".to_vec(),
    ));
    match Hit::from_descriptor(&packet) {
        Err(G2Error::BadUrn(name)) => assert_eq!(name, "crc32"),
        other => panic!("expected BadUrn(\"crc32\"), got {other:?}"),
    }
}

#[test]
fn a_urn_name_that_runs_to_the_end_of_its_body_is_malformed() {
    // ReadString(nPacket) returning exactly nPacket characters means no NUL was
    // found, and Shareaza throws "Got malformed URN".
    // The digest must contain no zero byte, or the parser finds a NUL inside the
    // digest and the name is terminated after all. `sha1()` starts with 0x00, so
    // using it here would make this test pass without ever exercising the case.
    let mut v = b"sha1".to_vec();
    v.extend_from_slice(&[0xAB; 20]);
    assert!(!v.contains(&0), "fixture must have no NUL anywhere");
    let packet = Packet::new("H").child(Packet::with_payload("URN", v));
    assert!(
        matches!(Hit::from_descriptor(&packet), Err(G2Error::BadUrn(_))),
        "an unterminated URN name must be refused"
    );
}

#[test]
fn a_group_identifier_is_clamped_to_seven_on_read_as_shareaza_does() {
    let packet = Packet::new("H")
        .child(Packet::with_payload("URN", {
            let mut v = b"sha1\0".to_vec();
            v.extend_from_slice(&sha1());
            v
        }))
        .child(Packet::with_payload("G", vec![9]));
    let hit = Hit::from_descriptor(&packet).expect("parse");
    assert_eq!(hit.group, Some(7), "Shareaza clamps >7 down to 7");
}

#[test]
fn encoding_a_group_identifier_above_seven_is_refused_instead_of_clamped() {
    let mut hit = shareazas_bp_hit();
    hit.group = Some(8);
    assert_eq!(hit.to_descriptor().unwrap_err(), G2Error::BadGroup(8));
}

#[test]
fn a_query_hit_carries_several_hit_descriptors_and_round_trips() {
    let mut second = shareazas_bp_hit();
    second.name = Some("b.txt".to_string());
    second.size = Some(9);

    let qh2 = QueryHit {
        hits: vec![shareazas_bp_hit(), second],
        big_endian: false,
    };
    let wire = qh2.to_packet().expect("packet").encode().expect("encode");

    let (back, used) = Packet::parse(&wire, false).expect("parse");
    assert_eq!(back.name, b"QH2");
    assert_eq!(used, wire.len());
    assert_eq!(QueryHit::from_packet(&back).expect("decode"), qh2);
}

#[test]
fn shareazas_long_urn_spellings_are_accepted() {
    // The reader tests `strURN == _T("bp") || strURN == _T("bitprint")` and
    // `strURN == _T("ttr") || strURN == _T("tree:tiger/")`, so all four names are
    // legal on the wire and the short form is only what the writer prefers.
    let mut long_bp = b"bitprint\0".to_vec();
    long_bp.extend_from_slice(&sha1());
    long_bp.extend_from_slice(&tiger());
    let h = Hash::from_body(&long_bp).expect("bitprint");
    assert_eq!(
        h,
        Hash::BitPrint {
            sha1: sha1(),
            tiger: tiger()
        }
    );

    let mut long_ttr = b"tree:tiger/\0".to_vec();
    long_ttr.extend_from_slice(&tiger());
    let h = Hash::from_body(&long_ttr).expect("tree:tiger/");
    assert_eq!(h, Hash::Tiger { tiger: tiger() });

    // And writing always uses the short form, which is what AddHitG2 does.
    assert_eq!(h.to_body()[..4], *b"ttr\0");
}

#[test]
fn an_ed2k_digest_one_byte_short_is_refused() {
    // ReadG2Packet checks `nPacket >= 16` for ed2k. 15 bytes falls to the throw.
    let body = b"ed2k\0\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e";
    assert_eq!(body.len(), 5 + 15);
    assert!(
        matches!(Hash::from_body(body), Err(G2Error::BadUrn(_))),
        "a 15-byte ed2k digest must be refused"
    );
}

#[test]
fn a_dn_of_exactly_four_bytes_is_refused_rather_than_read_as_a_name() {
    // `else if ( nPacket > 4 )` — four bytes is not greater than four, so it takes
    // the throw. Reading it as an empty name would silently accept a truncated hit.
    let packet = Packet::new("H")
        .child(Packet::with_payload("URN", {
            let mut v = b"sha1\0".to_vec();
            v.extend_from_slice(&sha1());
            v
        }))
        .child(Packet::with_payload("DN", vec![0, 0, 0, 9]));
    assert!(
        matches!(
            Hit::from_descriptor(&packet),
            Err(G2Error::BodyTooShort { what: "QH2/H/DN", .. })
        ),
        "a four-byte DN has no room for a size and no name"
    );
}

/// The exact bytes Shareaza's own `CG2Packet::WritePacket` would emit for the
/// fixture above, produced by an independent transcription of `LocalSearch.cpp` +
/// `G2Packet.cpp` (scratch/qh2_writer.py) that shares no code with this crate.
///
/// They differ from what this crate emits in one place: Shareaza always writes at
/// least one length byte, so a zero-length `/COLLECT` and `/URL` carry `00` where
/// this crate writes no length field at all. `CG2Packet::ReadPacket` accepts both
/// (`nLength = 0; Read( &nLength, nLenLen )`, which reads nothing when `nLenLen`
/// is 0), so the difference is representational. Decoding Shareaza's bytes is the
/// interop claim; byte identity is not.
const SHAREAZA_QH2_HEX: &str = "546c514832446948502f55524e627000000102030405060708090a0b0c0d0e0f10111213a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7501555524e6564326b00111111111111111111111111111111114809444e000001f4612e7478747000434f4c4c454354500055524c";

#[test]
fn shareazas_own_bytes_decode_to_the_same_hit() {
    let bytes: Vec<u8> = (0..SHAREAZA_QH2_HEX.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&SHAREAZA_QH2_HEX[i..i + 2], 16).unwrap())
        .collect();

    let (packet, used) = Packet::parse(&bytes, false).expect("Shareaza's bytes must parse");
    assert_eq!(used, bytes.len(), "the whole packet must be consumed");
    assert_eq!(packet.name, b"QH2");

    let qh2 = QueryHit::from_packet(&packet).expect("decode");
    assert_eq!(qh2.hits.len(), 1);
    let hit = &qh2.hits[0];
    assert_eq!(hit.hash, Hash::BitPrint { sha1: sha1(), tiger: tiger() });
    assert_eq!(hit.extra_hashes, vec![Hash::Ed2k { ed2k: [0x11; 16] }]);
    assert_eq!(hit.name.as_deref(), Some("a.txt"));
    assert_eq!(hit.size, Some(500));
    assert!(hit.resolve_url, "Shareaza's zero-length /URL means resolve from the peer");
    assert!(hit.collection, "a zero-length /COLLECT is present");
}
