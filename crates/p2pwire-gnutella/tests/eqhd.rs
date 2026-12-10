//! The RECOMMENDED QueryHit trailer, which the crate refused outright.
//!
//! `docs` cites §2.2.6 for QueryHit, but §2.2.6 also describes an optional block between the
//! result set and the servent identifier: the EQHD ("Extended QueryHit Descriptor") from the
//! Annotated Gnutella Protocol Specification v0.4, Appendix A.1. The crate's parser walked the
//! whole body as result entries, so a QueryHit carrying one produced more entries than the
//! declared count and was rejected -- every real BearShare/LimeWire reply with flags.
//!
//! Two published documents disagree about one field and this file pins the one the crate
//! targets: the 0.6 draft §2.2.6 gives `Vendor Code(4) Open Data Size(1) Open Data(n)`, while
//! the v0.4 Appendix A.1.2 byte-offset table gives `4..5` for Open Data Size, i.e. two bytes.
//! The crate follows the 0.6 draft, whose Open Data Size value of 2 is the two flag bytes.

use p2pwire_gnutella::{Eqhd, EqhdFlags, GnuError, QueryHit};

fn result_entry(index: u32, size: u32, name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(name.as_bytes());
    v.push(0); // end of the name
    v.push(0); // end of the extension block, which is empty here
    v
}

fn servent_id() -> [u8; 16] {
    [0xab; 16]
}

/// A QueryHit payload: the 11 fixed bytes, one result entry, an optional trailer, servent id.
fn query_hit(trailer: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.push(1); // Number of Hits
    v.extend_from_slice(&6346u16.to_le_bytes()); // Port, little endian
    v.extend_from_slice(&[192, 0, 2, 7]); // IP, big endian on the wire
    v.extend_from_slice(&1000u32.to_le_bytes()); // Speed
    v.extend_from_slice(&result_entry(3, 4_000_000, "song.mp3"));
    v.extend_from_slice(trailer);
    v.extend_from_slice(&servent_id());
    v
}

/// `BEAR` + Open Data Size 2 + the two flag bytes.
fn bear_trailer(flag1: u8, flag2: u8) -> Vec<u8> {
    vec![b'B', b'E', b'A', b'R', 2, flag1, flag2]
}

#[test]
fn a_query_hit_with_a_bearshare_trailer_parses() {
    // The enabler bits are 5, 4, 2 and 0; the setter additionally has 7, 6, 3 and 1.
    let payload = query_hit(&bear_trailer(0b0011_0101, 0b1111_0111));
    let hit = QueryHit::parse(&payload)
        .expect("the trailer sits between the result set and the servent id");
    assert_eq!(
        hit.results.len(),
        1,
        "one entry, not the trailer read as a second"
    );
    assert_eq!(hit.results[0].name, "song.mp3");
    assert_eq!(hit.servent_id, servent_id());
}

#[test]
fn the_flags_need_both_bytes_and_ignore_the_reserved_ones() {
    // 0x35 enables bits 5, 4, 2 and 0. 0xFF sets every bit, including 3, which the enabler
    // does not: so have_uploaded must be false, and an implementation that or-s the bytes
    // instead of and-ing them reports it true.
    let payload = query_hit(&bear_trailer(0b0011_0101, 0b1111_1111));
    let hit = QueryHit::parse(&payload).expect("parses");
    let eqhd = hit.eqhd.expect("the trailer is there");
    assert_eq!(eqhd.vendor, *b"BEAR");
    assert_eq!(eqhd.open_data, vec![0x35, 0xFF], "Open Data is kept whole");
    assert_eq!(
        eqhd.flags,
        Some(EqhdFlags {
            ggep: true,
            upload_speed: true,
            have_uploaded: false,
            busy: true,
            push: true,
        })
    );
    assert!(eqhd.private.is_empty());

    // Bits 7, 6 and 1 are reserved by both documents: set in both bytes, they mean nothing.
    let reserved = EqhdFlags::parse(0b1100_0010, 0b1100_0010);
    assert_eq!(reserved, EqhdFlags::default());
}

#[test]
fn a_short_open_data_field_has_no_flags_rather_than_guessed_ones() {
    // The size field is one byte and may be 0 or 1; the flags need two. Neither is an error.
    for size in [0u8, 1] {
        let mut trailer = vec![b'B', b'E', b'A', b'R', size];
        trailer.extend(std::iter::repeat(0x2f).take(size as usize));
        let payload = query_hit(&trailer);
        let hit = QueryHit::parse(&payload).expect("parses");
        let eqhd = hit.eqhd.expect("the trailer is there");
        assert_eq!(eqhd.open_data.len(), size as usize);
        assert_eq!(eqhd.flags, None, "size {size} cannot hold two flag bytes");
    }
}

#[test]
fn private_data_runs_to_the_servent_identifier() {
    let mut trailer = bear_trailer(0x20, 0x20);
    trailer.extend_from_slice(b"vendor junk");
    let payload = query_hit(&trailer);
    let hit = QueryHit::parse(&payload).expect("parses");
    let eqhd = hit.eqhd.expect("the trailer is there");
    assert_eq!(eqhd.private, b"vendor junk".to_vec());
    assert_eq!(
        eqhd.flags.map(|f| f.ggep),
        Some(true),
        "bit 5 in both bytes"
    );
    assert_eq!(hit.servent_id, servent_id(), "the id is still last");
}

#[test]
fn a_trailer_that_ends_early_names_itself() {
    // Open Data Size says 4, but only two bytes follow before the servent identifier.
    let short = vec![b'B', b'E', b'A', b'R', 4, 0x2f, 0x3f];
    match QueryHit::parse(&query_hit(&short)) {
        Err(GnuError::Truncated { what, need, got }) => {
            assert_eq!(what, "EQHD open data");
            assert_eq!(need, 9);
            assert_eq!(got, 7);
        }
        other => panic!("expected a named truncation, got {other:?}"),
    }
    // And fewer than the five header bytes is refused before any of them are read.
    match QueryHit::parse(&query_hit(&[b'B', b'E', b'A'])) {
        Err(GnuError::Truncated { what, need, got }) => {
            assert_eq!(what, "EQHD header");
            assert_eq!((need, got), (5, 3));
        }
        other => panic!("expected a named truncation, got {other:?}"),
    }
}

#[test]
fn the_trailer_round_trips_and_its_absence_still_round_trips() {
    let flags = EqhdFlags {
        ggep: false,
        upload_speed: true,
        have_uploaded: false,
        busy: true,
        push: true,
    };
    let eqhd = Eqhd::with_flags(*b"LIME", flags);
    let mut payload = query_hit(&eqhd.encode());
    // The trailer a servent writes enables every flag it sets.
    assert_eq!(
        eqhd.encode(),
        vec![b'L', b'I', b'M', b'E', 2, 0b0001_0101, 0b0001_0101]
    );

    let hit = QueryHit::parse(&payload).expect("parses");
    assert_eq!(hit.eqhd.as_ref(), Some(&eqhd));
    assert_eq!(hit.encode(), payload, "encode reproduces the payload");

    payload.truncate(payload.len() - (eqhd.encode().len() + 16));
    payload.extend_from_slice(&servent_id());
    let plain = QueryHit::parse(&payload).expect("no trailer still parses");
    assert_eq!(plain.eqhd, None);
    assert_eq!(plain.encode(), payload);

    // A trailer with empty Open Data still round trips: the size byte is written, not
    // assumed to be the two flag bytes every other servent sends.
    let bare = Eqhd {
        vendor: *b"GIFT",
        open_data: Vec::new(),
        flags: None,
        private: b"\x01\x02".to_vec(),
    };
    assert_eq!(bare.encode(), vec![b'G', b'I', b'F', b'T', 0, 1, 2]);
    let payload = query_hit(&bare.encode());
    let hit = QueryHit::parse(&payload).expect("parses");
    assert_eq!(hit.eqhd.as_ref(), Some(&bare));
}
