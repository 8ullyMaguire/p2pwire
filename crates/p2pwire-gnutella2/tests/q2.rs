//! `Q2` — the query body, pinned against Shareaza's `CQuerySearch::ToG2Packet`.
//!
//! Source: `trunk/shareaza/QuerySearch.cpp:303`, with the child names from
//! `G2Packet.h`. As with `QH2`, several names are not the obvious abbreviation:
//! `/SZR` for the size restriction, `/I` for interest, `/NAT` for the firewall
//! flag, `/QKY` for a query key without a UDP endpoint.

use p2pwire_gnutella2::{Hash, Packet, Query};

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

/// A query for one file by its bitprint, wanting names and URLs.
fn by_hash() -> Query {
    Query {
        hash: Some(Hash::BitPrint {
            sha1: sha1(),
            tiger: tiger(),
        }),
        keywords: None,
        metadata: None,
        min_size: None,
        max_size: None,
        want_url: true,
        want_dn: true,
        want_metadata: false,
        want_comments: false,
        want_partial: false,
        firewall: false,
        udp: None,
        query_key: None,
        guid: [0x42; 16],
    }
}

#[test]
fn a_query_with_only_a_hash_lists_the_hash_and_then_the_interest() {
    let wire = by_hash().to_packet().expect("packet").encode().expect("encode");
    let (packet, used) = Packet::parse(&wire, false).expect("parse");
    assert_eq!(used, wire.len());
    assert_eq!(packet.name, b"Q2");

    let names: Vec<String> = packet
        .children
        .iter()
        .map(|c| String::from_utf8_lossy(&c.name).into_owned())
        .collect();
    assert_eq!(
        names,
        vec!["URN".to_string(), "I".to_string()],
        "a hash-only query carries /URN then /I, and no /DN"
    );

    let mut expect = b"bp\0".to_vec();
    expect.extend_from_slice(&sha1());
    expect.extend_from_slice(&tiger());
    assert_eq!(packet.children[0].payload, expect);
}

#[test]
fn the_interest_body_is_nul_terminated_names_summing_to_the_declared_length() {
    // `WritePacket( G2_PACKET_INTEREST, (WantURL?4:0)+(WantDN?3:0)+... )` and then a
    // `WriteString` per flag. 4 + 3 = 7, and each string is written WITH its NUL.
    let wire = by_hash().to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let interest = packet.children.iter().find(|c| c.name == b"I").expect("/I");
    assert_eq!(interest.payload.len(), 7, "4 for URL + 3 for DN");
    assert_eq!(interest.payload, b"URL\0DN\0");

    // The comment in the source is a warning, not decoration: "For compatibility
    // reasons must include ending zero byte!"
    assert_eq!(*interest.payload.last().unwrap(), 0);
}

#[test]
fn every_interest_flag_maps_to_its_own_three_or_four_byte_name() {
    let mut q = by_hash();
    q.want_url = true;
    q.want_dn = true;
    q.want_metadata = true;
    q.want_comments = true;
    q.want_partial = true;
    assert_eq!(q.interest(), Some(b"URL\0DN\0MD\0COM\0PFS\0".to_vec()));

    let mut none = by_hash();
    none.want_url = false;
    none.want_dn = false;
    assert_eq!(none.interest(), None, "no flag means no /I child at all");
}

#[test]
fn keywords_go_in_dn_only_when_there_is_no_hash() {
    // `if ( ! HasHash() && ! m_sG2Keywords.IsEmpty() )`
    let mut q = by_hash();
    q.keywords = Some("naruto".to_string());
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    assert!(
        !packet.children.iter().any(|c| c.name == b"DN"),
        "a query that already names a hash must not also carry keywords"
    );

    let mut keyword_only = by_hash();
    keyword_only.hash = None;
    keyword_only.keywords = Some("naruto".to_string());
    let wire = keyword_only.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let dn = packet.children.iter().find(|c| c.name == b"DN").expect("/DN");
    assert_eq!(dn.payload, b"naruto", "GetStringLen excludes the NUL");
}

#[test]
fn a_query_with_neither_hash_nor_keywords_is_refused() {
    let mut q = by_hash();
    q.hash = None;
    assert_eq!(q.to_packet().unwrap_err(), G2Error::QueryWithoutCriteria);
}

#[test]
fn a_size_restriction_is_eight_bytes_and_rounds_outward_to_one_megabyte() {
    // `m_nMinSize & 0xfffffffffff00000` rounds the minimum DOWN, and
    // `m_nMaxSize | 0x00000000000fffff` rounds the maximum UP, so the range a peer
    // is asked for is never narrower than what the searcher asked.
    let mut q = by_hash();
    q.min_size = Some(1_000_000);
    q.max_size = Some(2_000_000);

    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let szr = packet.children.iter().find(|c| c.name == b"SZR").expect("/SZR");
    assert_eq!(szr.payload.len(), 8);
    let lo = u32::from_be_bytes(szr.payload[..4].try_into().unwrap());
    let hi = u32::from_be_bytes(szr.payload[4..].try_into().unwrap());
    assert_eq!(lo, (1_000_000u64 & 0xffff_ffff_fff0_0000) as u32);
    assert_eq!(hi, (2_000_000u64 | 0x000f_ffff) as u32);
    assert!(lo <= 1_000_000 && hi >= 2_000_000);
}

#[test]
fn an_open_ended_maximum_upper_bound_is_written_as_0xffffffff() {
    let mut q = by_hash();
    q.min_size = Some(5);
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let szr = packet.children.iter().find(|c| c.name == b"SZR").expect("/SZR");
    assert_eq!(&szr.payload[4..], &[0xff; 4], "SIZE_UNKNOWN becomes all ones");
}

#[test]
fn a_query_over_four_gib_uses_the_sixteen_byte_size_restriction() {
    let mut q = by_hash();
    q.min_size = Some(0x1_0000_0000);
    q.max_size = Some(0x2_0000_0000);
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let szr = packet.children.iter().find(|c| c.name == b"SZR").expect("/SZR");
    assert_eq!(szr.payload.len(), 16, "WriteInt64 twice, not WriteLongBE");
}

#[test]
fn a_udp_endpoint_is_a_little_endian_address_then_a_big_endian_port() {
    // Deliberate asymmetry in ToG2Packet: `WriteLongLE( sin_addr )` then
    // `WriteShortBE( htons( sin_port ) )`. The port is pre-converted by htons and
    // then written big-endian, so the bytes on the wire are the port in network
    // order — the same two bytes either way, but the address is not.
    let mut q = by_hash();
    q.udp = Some(p2pwire_gnutella2::UdpEndpoint {
        addr: [192, 0, 2, 7],
        port: 6346,
        key: None,
    });
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let udp = packet.children.iter().find(|c| c.name == b"UDP").expect("/UDP");
    assert_eq!(udp.payload, b"\xc0\x00\x02\x07\x18\xca");
}

#[test]
fn a_udp_endpoint_with_a_key_appends_four_big_endian_bytes() {
    let mut q = by_hash();
    q.udp = Some(p2pwire_gnutella2::UdpEndpoint {
        addr: [192, 0, 2, 7],
        port: 6346,
        key: Some(0xDEAD_BEEF),
    });
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let udp = packet.children.iter().find(|c| c.name == b"UDP").expect("/UDP");
    assert_eq!(udp.payload, b"\xc0\x00\x02\x07\x18\xca\xde\xad\xbe\xef");
}

#[test]
fn a_query_key_without_a_udp_endpoint_is_written_as_qky() {
    let mut q = by_hash();
    q.query_key = Some(0x0102_0304);
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let qky = packet.children.iter().find(|c| c.name == b"QKY").expect("/QKY");
    assert_eq!(qky.payload, b"\x01\x02\x03\x04");
}

#[test]
fn a_firewalled_query_carries_an_empty_nat_child() {
    let mut q = by_hash();
    q.firewall = true;
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let nat = packet.children.iter().find(|c| c.name == b"NAT").expect("/NAT");
    assert!(nat.payload.is_empty());
}

#[test]
fn the_guid_is_the_last_sixteen_bytes_after_a_zero_separator() {
    // `pPacket->WriteByte( 0 ); pPacket->Write( m_oGUID );` — the GUID is the
    // packet's own payload, not a child, so it follows every child.
    let wire = by_hash().to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    // The zero separator is framing, consumed by the parser, so the payload is the
    // GUID alone and the byte before it on the wire is the separator. Asserting a
    // 17-byte payload starting with zero would assert the double-terminator bug.
    assert_eq!(packet.payload.len(), 16);
    assert_eq!(packet.payload, vec![0x42; 16]);
    assert_eq!(
        wire[wire.len() - 17],
        0,
        "exactly one zero separates the children from the GUID on the wire"
    );
    // Only one separator is *added*: the GUID appears exactly once in the wire
    // form, and the /I child's own trailing NUL sits before the separator, so
    // asserting anything about the byte at -18 would be asserting the child's
    // content, not the framing.
    assert_eq!(
        wire.windows(16).filter(|w| *w == [0x42u8; 16]).count(),
        1,
        "the GUID appears exactly once"
    );
}

#[test]
fn every_child_precedes_the_zero_separator() {
    let mut q = by_hash();
    q.udp = Some(p2pwire_gnutella2::UdpEndpoint {
        addr: [10, 0, 0, 1],
        port: 1,
        key: None,
    });
    q.min_size = Some(1);
    q.max_size = Some(2);
    q.firewall = true;
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, used) = Packet::parse(&wire, false).expect("parse");
    assert_eq!(used, wire.len());
    // The parser must have put the GUID in the payload and left every child intact.
    assert_eq!(packet.children.last().unwrap().name, b"NAT");
    assert_eq!(packet.payload.len(), 16, "the GUID, with the separator consumed");
    assert_eq!(&packet.payload, &[0x42; 16]);
}

#[test]
fn a_query_round_trips_through_its_own_wire_form() {
    let q = by_hash();
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    assert_eq!(Query::from_packet(&packet).expect("decode"), q);
}

#[test]
fn a_missing_interest_child_decodes_to_all_flags_false() {
    let mut q = by_hash();
    q.want_url = false;
    q.want_dn = false;
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    let back = Query::from_packet(&packet).expect("decode");
    assert!(!back.want_url && !back.want_dn && !back.want_metadata);
}

use p2pwire_gnutella2::G2Error;

#[test]
fn a_udp_endpoint_suppresses_the_qky_child_because_the_key_rides_inside_udp() {
    // `if ( pUDP ) { ... if ( nKey ) WriteLongBE } else if ( nKey ) { /QKY }` — the
    // branches are exclusive. Writing both would send the key twice, in two
    // different children, and a peer that read /QKY first would ignore the /UDP key.
    let mut q = by_hash();
    q.query_key = Some(0x0A0B_0C0D);
    q.udp = Some(p2pwire_gnutella2::UdpEndpoint {
        addr: [192, 0, 2, 7],
        port: 6346,
        key: Some(0x0A0B_0C0D),
    });
    let wire = q.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    assert!(
        !packet.children.iter().any(|c| c.name == b"QKY"),
        "a query with /UDP must not also carry /QKY"
    );
    let udp = packet.children.iter().find(|c| c.name == b"UDP").expect("/UDP");
    assert_eq!(&udp.payload[6..], &[0x0a, 0x0b, 0x0c, 0x0d]);
}
