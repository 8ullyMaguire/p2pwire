//! Typed parsing of `LNI` and `PUSH`, checked against Shareaza's own reader.
//!
//! `packet_bodies.rs` proves the *framing* expresses these packets; this file proves the
//! fields come out with the values a real peer would read, and that the two refusals
//! Shareaza performs on a `PUSH` happen here too.

use p2pwire_gnutella2::bodies::{Lni, Push, PushRefusal, PUSH_LEN};
use p2pwire_gnutella2::Packet;

fn le16(v: u16) -> [u8; 2] { v.to_le_bytes() }
fn le32(v: u32) -> [u8; 4] { v.to_le_bytes() }

/// The LNI Shareaza's `CreateLNIPacket` would write for a firewalled hub.
fn hub_lni() -> Packet {
    let mut na = vec![1, 2, 3, 4];
    na.extend_from_slice(&le16(6346));
    let mut ls = Vec::new();
    ls.extend_from_slice(&le32(100));
    ls.extend_from_slice(&le32(5000));
    let mut hs = Vec::new();
    hs.extend_from_slice(&le16(2));
    hs.extend_from_slice(&le16(3));

    Packet::new("LNI")
        .child(Packet::with_payload("NA", na))
        .child(Packet::with_payload("GU", vec![0xab; 16]))
        .child(Packet::with_payload("VE", b"SRAZ".to_vec()))
        .child(Packet::with_payload("LS", ls))
        .child(Packet::new("FW"))
        .child(Packet::with_payload("HS", hs))
        .child(Packet::new("QK"))
}

#[test]
fn every_field_of_a_hub_lni_decodes_as_shareazas_parser_reads_it() {
    let lni = Lni::parse(&hub_lni()).expect("a well-formed LNI");
    assert_eq!(
        lni.address,
        Some((std::net::Ipv4Addr::new(1, 2, 3, 4), 6346)),
        "port little-endian, despite WriteShortBE"
    );
    assert_eq!(lni.guid, Some([0xab; 16]));
    assert_eq!(lni.vendor, Some(*b"SRAZ"));
    assert_eq!(lni.library, Some((100, 5000)));
    assert!(lni.firewalled, "FW present");
    assert_eq!(lni.hub_status, Some((2, 3)), "leaves then capacity");
    assert!(lni.query_key, "QK present means a hub accepting query keys");
}

#[test]
fn a_leaf_lni_parses_without_the_hub_only_children() {
    // `if ( ! Neighbours.IsG2Leaf() )` guards HS and QK, so their absence is normal.
    let mut na = vec![9, 9, 9, 9];
    na.extend_from_slice(&le16(1));
    let leaf = Packet::new("LNI")
        .child(Packet::with_payload("NA", na))
        .child(Packet::with_payload("VE", b"SRAZ".to_vec()));

    let lni = Lni::parse(&leaf).expect("a leaf LNI is well-formed");
    assert!(lni.hub_status.is_none());
    assert!(!lni.query_key);
    assert!(!lni.firewalled);
    assert_eq!(lni.address, Some((std::net::Ipv4Addr::new(9, 9, 9, 9), 1)));
}

#[test]
fn a_zero_address_is_skipped_rather_than_stored() {
    // OnLNI: `if ( nPort && nAddress )` - 0.0.0.0:0 is explicitly not stored.
    let mut na = vec![0, 0, 0, 0];
    na.extend_from_slice(&[0, 0]);
    let p = Packet::new("LNI").child(Packet::with_payload("NA", na));
    let lni = Lni::parse(&p).unwrap();
    assert_eq!(lni.address, None, "0.0.0.0:0 is not an address a peer can use");

    // A real address with port 0 is equally unusable.
    let mut na2 = vec![5, 5, 5, 5];
    na2.extend_from_slice(&[0, 0]);
    let p2 = Packet::new("LNI").child(Packet::with_payload("NA", na2));
    assert_eq!(Lni::parse(&p2).unwrap().address, None);

    // And the reverse: the unspecified ADDRESS with a real port. Both halves of the guard
    // need a control of their own, or the `port != 0` half looks redundant - it did, until
    // this case was added.
    let mut na3 = vec![0, 0, 0, 0];
    na3.extend_from_slice(&le16(6346));
    let p3 = Packet::new("LNI").child(Packet::with_payload("NA", na3));
    assert_eq!(
        Lni::parse(&p3).unwrap().address,
        None,
        "0.0.0.0 with a port is still not an address"
    );
}

#[test]
fn an_unknown_child_does_not_stop_the_known_ones() {
    // Shareaza seeks past any child it does not recognise, so an extension must not abort.
    let p = Packet::new("LNI")
        .child(Packet::with_payload("ZZ", b"extension".to_vec()))
        .child(Packet::with_payload("VE", b"TEST".to_vec()));
    let lni = Lni::parse(&p).expect("an unknown child is not an error");
    assert_eq!(lni.vendor, Some(*b"TEST"));
}

#[test]
fn a_short_child_is_refused_rather_than_read_into_the_next_one() {
    // Shareaza checks `nLength >= N` and skips the child. Being strict here is a deliberate
    // difference and is named as such: a malformed field is worth surfacing, because a
    // lenient reader that falls through would read adjacent bytes as if they were this one.
    let p = Packet::new("LNI").child(Packet::with_payload("NA", vec![1, 2, 3]));
    match Lni::parse(&p) {
        Err(p2pwire_gnutella2::G2Error::BodyTooShort { what, want, got }) => {
            assert_eq!(what, "LNI/NA");
            assert_eq!((want, got), (6, 3));
        }
        other => panic!("expected BodyTooShort, got {other:?}"),
    }
}

#[test]
fn a_packet_that_is_not_an_lni_is_refused() {
    let p = Packet::new("Q2");
    assert!(matches!(
        Lni::parse(&p),
        Err(p2pwire_gnutella2::G2Error::BodyTooShort { what: "LNI", .. })
    ));
}

// ---------------------------------------------------------------------------
// PUSH
// ---------------------------------------------------------------------------

#[test]
fn a_push_decodes_its_address_and_port() {
    // Not 203.0.113.x: that is TEST-NET-3, i.e. documentation range, and `is_documentation()`
    // refuses it. A real address must be used or the test measures the refusal instead of the
    // decode - which is exactly what happened the first time.
    let mut body = vec![8, 8, 4, 4];
    body.extend_from_slice(&le16(6881));
    let push = Push::parse(&body).expect("a reachable address");
    assert_eq!(push.address, std::net::Ipv4Addr::new(8, 8, 4, 4));
    assert_eq!(push.port, 6881);
    assert_eq!(push.encode(), body, "and re-encodes to the same six bytes");
    assert_eq!(PUSH_LEN, 6);
}

#[test]
fn a_push_shorter_than_six_bytes_is_refused_by_name() {
    // OnPush: `SkipCompound( nLength, 6 )` before reading anything.
    for n in 0..6 {
        let body = vec![1u8; n];
        assert_eq!(
            Push::parse(&body),
            Err(PushRefusal::TooShort { got: n }),
            "a {n}-byte PUSH body"
        );
    }
    assert!(Push::parse(&[1, 2, 3, 4, 5, 6]).is_ok(), "six is exactly enough");
}

#[test]
fn a_push_to_port_zero_is_refused() {
    // OnPush: `if ( !nPort ... ) { drop }`.
    let body = vec![203, 0, 113, 9, 0, 0];
    assert_eq!(Push::parse(&body), Err(PushRefusal::ZeroPort));
}

#[test]
fn a_push_to_an_address_that_cannot_be_reached_is_refused() {
    // OnPush drops `IsFirewalledAddress` and `IsReserved` alike. These are the ranges that can
    // never be a real peer's public address.
    for ip in [
        [0u8, 0, 0, 0],        // unspecified
        [127, 0, 0, 1],        // loopback
        [10, 0, 0, 1],         // RFC 1918
        [172, 16, 5, 4],       // RFC 1918
        [192, 168, 1, 1],      // RFC 1918
        [169, 254, 1, 1],      // link-local
        [255, 255, 255, 255],  // broadcast
    ] {
        let mut body = ip.to_vec();
        body.extend_from_slice(&le16(6881));
        match Push::parse(&body) {
            Err(PushRefusal::UnusableAddress(a)) => {
                assert_eq!(a.octets(), ip, "the refused address is named");
            }
            other => panic!("{ip:?} must be refused, got {other:?}"),
        }
    }

    // And a public address is accepted, so the refusal is not blanket.
    let mut ok = vec![8, 8, 8, 8];
    ok.extend_from_slice(&le16(6881));
    assert!(Push::parse(&ok).is_ok());
}

#[test]
fn the_byte_order_of_the_port_is_little_endian_and_swapping_it_is_visible() {
    let mut body = vec![1, 2, 3, 4];
    body.extend_from_slice(&le16(6881)); // 0x1AE1
    assert_eq!(body[4..6], [0xe1, 0x1a]);
    assert_eq!(Push::parse(&body).unwrap().port, 6881);
    // If it were read big-endian the same bytes would say 57626, which is what a decoder
    // following the WriteShortBE name instead of the flag would report.
    assert_eq!(u16::from_be_bytes([body[4], body[5]]), 57626);
}
