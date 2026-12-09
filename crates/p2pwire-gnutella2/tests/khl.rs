//! `KHL` — the known-hub list, pinned against Shareaza's `CreateKHLPacket` and
//! `ParseKHLPacket`.
//!
//! Sources: `G2Neighbour.cpp:749` (write) and `:847` (read), names from
//! `G2Packet.h`. Two shapes exist on the wire and both must decode:
//!
//! * Shareaza's own: sub-children, then a zero, then the address as **raw tail
//!   bytes** — `WriteLongLE(addr)`, `WriteShortBE(port)`, and for a cached hub
//!   `WriteLongBE(seen)`.
//! * Other implementations': an explicit `/NA` child holding the same six bytes.
//!
//! The address is therefore taken from the **end** of the hub body: the last six
//! bytes of a `/NH`, the last ten of a `/CH`. That rule is not a convenience — it
//! is what `ParseKHLPacket` does when it computes `nLength = nNext - position` after
//! the child loop and reads whatever remains.

use p2pwire_gnutella2::{G2Error, Hub, Khl, Packet};

fn khl_datagram() -> Vec<u8> {
    let mut p = Packet::new("KHL");

    // /NH with a hub status and a vendor code, Shareaza's own form.
    let mut nh = Packet::new("NH").child(Packet::with_payload("HS", {
        let mut b = 12u16.to_be_bytes().to_vec();
        b.extend_from_slice(&50u16.to_be_bytes());
        b
    }));
    nh = nh.child(Packet::with_payload("V", b"TEST".to_vec()));
    // The raw tail: address little-endian, port big-endian.
    nh.payload = {
        let mut b = vec![192, 0, 2, 7];
        b.extend_from_slice(&6346u16.to_be_bytes());
        b
    };
    p = p.child(nh);

    // /CH in Shareaza's own form: a ten-byte tail of address, port and seen.
    let mut ch = Packet::new("CH").child(Packet::with_payload("HS", 3u16.to_be_bytes().to_vec()));
    ch.payload = {
        let mut b = vec![10, 0, 0, 5];
        b.extend_from_slice(&5000u16.to_be_bytes());
        b.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        b
    };
    p = p.child(ch);

    // /CH in the foreign form: an explicit /NA child and a /TS timestamp, no tail.
    let mut foreign = Packet::new("CH").child(Packet::with_payload("HS", 7u16.to_be_bytes().to_vec()));
    foreign = foreign.child(Packet::with_payload("NA", {
        let mut b = vec![203, 0, 113, 9];
        b.extend_from_slice(&7000u16.to_be_bytes());
        b
    }));
    foreign = foreign.child(Packet::with_payload("TS", 1_699_999_999u32.to_be_bytes().to_vec()));
    p = p.child(foreign);

    p = p.child(Packet::with_payload("TS", 1_700_000_123u32.to_be_bytes().to_vec()));

    p.encode().expect("encode")
}

#[test]
fn both_hub_forms_decode_with_the_address_taken_from_the_end_of_the_body() {
    let bytes = khl_datagram();
    let (packet, used) = Packet::parse(&bytes, false).expect("parse");
    assert_eq!(used, bytes.len());

    let khl = Khl::from_packet(&packet).expect("decode");
    assert_eq!(khl.hubs.len(), 3);
    assert_eq!(khl.timestamp, Some(1_700_000_123));

    let nh = &khl.hubs[0];
    assert!(nh.neighbour, "/NH is a connected neighbour hub");
    assert_eq!(nh.addr, [192, 0, 2, 7]);
    assert_eq!(nh.port, 6346);
    assert_eq!(nh.leafs, Some(12));
    assert_eq!(nh.leaf_limit, Some(50));
    assert_eq!(nh.vendor.as_deref(), Some("TEST"));
    assert_eq!(nh.seen, None, "Shareaza writes no timestamp for a neighbour");

    let ch = &khl.hubs[1];
    assert!(!ch.neighbour, "/CH is a cached hub");
    assert_eq!(ch.addr, [10, 0, 0, 5]);
    assert_eq!(ch.port, 5000);
    assert_eq!(ch.leafs, Some(3));
    assert_eq!(ch.seen, Some(1_700_000_000));

    let foreign = &khl.hubs[2];
    assert_eq!(foreign.addr, [203, 0, 113, 9], "the /NA child supplies the address");
    assert_eq!(foreign.port, 7000);
    assert_eq!(foreign.seen, Some(1_699_999_999), "from the /TS child");
}

#[test]
fn a_vendor_child_whose_declared_length_is_one_byte_short_still_yields_the_right_address() {
    // Shareaza's own writer declares the VENDOR body as 4 (`WritePacket( VENDOR, 4 )`)
    // but then calls `WriteString`, which appends a NUL — five bytes. The enclosing
    // hub's length accounts for it, so a reader that trusts the child's declared
    // length lands one byte early, on the NUL, and would then read the address
    // shifted by one. Taking the address from the end is immune to that.
    let mut nh = Packet::new("NH").child(Packet::with_payload("V", b"TEST\x00".to_vec()));
    nh.payload = {
        let mut b = vec![192, 0, 2, 7];
        b.extend_from_slice(&6346u16.to_be_bytes());
        b
    };
    let bytes = Packet::new("KHL").child(nh).encode().expect("encode");

    let (packet, _) = Packet::parse(&bytes, false).expect("parse");
    let khl = Khl::from_packet(&packet).expect("decode");
    assert_eq!(khl.hubs[0].addr, [192, 0, 2, 7], "not shifted by the stray NUL");
    assert_eq!(khl.hubs[0].port, 6346);
    assert_eq!(khl.hubs[0].vendor.as_deref(), Some("TEST"));
}

#[test]
fn a_hub_whose_body_is_too_short_for_an_address_is_refused_not_guessed() {
    let bytes = Packet::new("KHL")
        .child(Packet::with_payload("HS", 1u16.to_be_bytes().to_vec()))
        .encode()
        .expect("encode");
    let (packet, _) = Packet::parse(&bytes, false).expect("parse");
    let khl = Khl::from_packet(&packet).expect("decode"); // no tail, so no hub
    assert!(
        khl.hubs.is_empty(),
        "a hub body of four bytes has no room for an address and must be dropped"
    );
}

#[test]
fn encoding_round_trips_through_a_guest_transcription() {
    let khl = Khl {
        hubs: vec![
            Hub {
                neighbour: true,
                addr: [192, 0, 2, 7],
                port: 6346,
                leafs: Some(12),
                leaf_limit: Some(50),
                vendor: Some("AB".to_string()),
                key: Some(0x1122_3344),
                seen: None,
            },
            Hub {
                neighbour: false,
                addr: [10, 0, 0, 5],
                port: 5000,
                leafs: Some(3),
                leaf_limit: None,
                vendor: None,
                key: None,
                seen: Some(1_700_000_000),
            },
        ],
        timestamp: Some(1_700_000_123),
        your_ip: None,
    };
    let bytes = khl.to_packet().expect("packet").encode().expect("encode");
    let (packet, used) = Packet::parse(&bytes, false).expect("parse");
    assert_eq!(used, bytes.len());
    assert_eq!(Khl::from_packet(&packet).expect("decode"), khl);
}

#[test]
fn a_vendor_code_longer_than_four_characters_is_refused_because_peers_read_four() {
    // `strVendor = pPacket->ReadString( 4 )` — a fifth character is invisible.
    let mut hub = Hub {
        neighbour: true,
        addr: [1, 2, 3, 4],
        port: 1,
        leafs: None,
        leaf_limit: None,
        vendor: Some("TOOLONG".to_string()),
        key: None,
        seen: None,
    };
    assert_eq!(
        Khl { hubs: vec![hub.clone()], timestamp: None, your_ip: None }.to_packet().unwrap_err(),
        G2Error::BadVendor("TOOLONG".to_string())
    );

    hub.vendor = Some("TOOL".to_string());
    assert!(Khl { hubs: vec![hub], timestamp: None, your_ip: None }.to_packet().is_ok());
}

#[test]
fn a_neighbour_hub_carries_no_timestamp_so_its_tail_is_six_bytes() {
    // The writer's base length is 9 (`HS` child plus separator) plus 6 for the
    // address, and it adds the four-byte timestamp only for a cached hub.
    let khl = Khl {
        hubs: vec![Hub {
            neighbour: true,
            addr: [9, 9, 9, 9],
            port: 9,
            leafs: Some(1),
            leaf_limit: Some(2),
            vendor: None,
            key: None,
            seen: Some(123),
        }],
        timestamp: None,
        your_ip: None,
    };
    let bytes = khl.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&bytes, false).expect("parse");
    let decoded = Khl::from_packet(&packet).expect("decode");
    assert_eq!(
        decoded.hubs[0].seen, None,
        "a /NH has a six-byte tail, so a seen value cannot ride there"
    );
}

#[test]
fn a_query_key_rides_in_the_hub_and_comes_back() {
    // `else if ( nInnerType == G2_PACKET_QUERY_KEY && nInner >= 4 ) nKey = ReadLongBE()`
    let khl = Khl {
        hubs: vec![Hub {
            neighbour: false,
            addr: [198, 51, 100, 7],
            port: 6346,
            leafs: None,
            leaf_limit: None,
            vendor: None,
            key: Some(0xCAFE_F00D),
            seen: Some(1),
        }],
        timestamp: None,
        your_ip: None,
    };
    let bytes = khl.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&bytes, false).expect("parse");
    let back = Khl::from_packet(&packet).expect("decode");
    assert_eq!(back.hubs[0].key, Some(0xCAFE_F00D));
    assert_eq!(back, khl);
}

#[test]
fn extra_bytes_before_the_tail_do_not_shift_the_address() {
    // The address is the END of the payload, not its start. A peer that appends an
    // unknown field before the address must still be understood.
    let mut ch = Packet::new("CH");
    ch.payload = {
        let mut b = vec![0xAA, 0xBB];
        b.extend_from_slice(&[198, 51, 100, 7]);
        b.extend_from_slice(&6346u16.to_be_bytes());
        b.extend_from_slice(&7u32.to_be_bytes());
        b
    };
    let bytes = Packet::new("KHL").child(ch).encode().expect("encode");
    let (packet, _) = Packet::parse(&bytes, false).expect("parse");
    let khl = Khl::from_packet(&packet).expect("decode");
    assert_eq!(khl.hubs[0].addr, [198, 51, 100, 7], "not the two leading junk bytes");
    assert_eq!(khl.hubs[0].port, 6346);
    assert_eq!(khl.hubs[0].seen, Some(7));
}

#[test]
fn a_hub_at_zero_zero_zero_zero_is_dropped() {
    // ParseKHLPacket requires a non-zero port before it caches anything.
    let mut nh = Packet::new("NH");
    nh.payload = vec![0u8; 6];
    let bytes = Packet::new("KHL").child(nh).encode().expect("encode");
    let (packet, _) = Packet::parse(&bytes, false).expect("parse");
    assert!(Khl::from_packet(&packet).expect("decode").hubs.is_empty());
}

#[test]
fn a_two_character_vendor_still_occupies_four_bytes() {
    // A peer reads exactly four characters, so the field is fixed width and a short
    // code must be padded rather than shortened.
    let khl = Khl {
        hubs: vec![Hub {
            neighbour: true,
            addr: [1, 1, 1, 1],
            port: 1,
            leafs: None,
            leaf_limit: None,
            vendor: Some("AB".to_string()),
            key: None,
            seen: None,
        }],
        timestamp: None,
        your_ip: None,
    };
    let bytes = khl.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&bytes, false).expect("parse");
    let v = packet.children[0]
        .children
        .iter()
        .find(|c| c.name == b"V")
        .expect("/V");
    assert_eq!(v.payload.len(), 4, "padded to four");
    assert_eq!(&v.payload[..2], b"AB");
    assert_eq!(
        Khl::from_packet(&packet).expect("decode").hubs[0].vendor.as_deref(),
        Some("AB"),
        "and the padding is not part of the code"
    );
}

#[test]
fn the_your_ip_child_is_read_from_its_first_byte_and_extra_bytes_are_ignored() {
    // Every other test in this file sets `your_ip: None`, so the `YOURIP` branch had no
    // test at all. Five payload bytes: the first four are the address, the fifth is noise
    // the reference also ignores.
    let child = Packet {
        name: b"YOURIP".to_vec(),
        children: vec![],
        payload: vec![10, 1, 2, 3, 0xFF],
        big_endian: false,
    };
    let packet = Packet { name: b"KHL".to_vec(), children: vec![child], payload: vec![], big_endian: false };
    let khl = Khl::from_packet(&packet).expect("a KHL with only a YOURIP child");
    assert_eq!(khl.your_ip, Some([10, 1, 2, 3]), "the address starts at payload byte 0");
}
