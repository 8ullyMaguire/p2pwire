//! `HAW` — the hub advertisement walker.
//!
//! Source: `CG2Neighbour::SendHAW` (`G2Neighbour.cpp:1006`) and `OnHAW` (`:1053`).
//!
//! The packet is a small compound: an `/NA` address child, a `/HS` leaf count, a `/V`
//! vendor, and then eighteen payload bytes — a TTL, a hop count, and the origin's
//! sixteen-byte GUID. Each hub that receives it caches the advertised address and
//! forwards it with the TTL decremented and the hop count incremented **in place**,
//! which is why the TTL and hops are payload and the GUID is not a child: a relaying
//! peer rewrites two bytes and passes the same buffer on.

use p2pwire_gnutella2::{G2Error, Haw, Packet};

fn guid() -> [u8; 16] {
    let mut g = [0u8; 16];
    for (i, b) in g.iter_mut().enumerate() {
        *b = 0x10 + i as u8;
    }
    g
}

fn advertisement() -> Haw {
    Haw {
        addr: [192, 0, 2, 7],
        port: 6346,
        leafs: Some(4),
        vendor: Some("TE".to_string()),
        ttl: 100,
        hops: 0,
        guid: guid(),
    }
}

#[test]
fn an_advertisement_carries_children_then_ttl_hops_and_guid() {
    let wire = advertisement().to_packet().expect("packet").encode().expect("encode");
    let (packet, used) = Packet::parse(&wire, false).expect("parse");
    assert_eq!(used, wire.len());
    assert_eq!(packet.name, b"HAW");

    let names: Vec<String> = packet
        .children
        .iter()
        .map(|c| String::from_utf8_lossy(&c.name).into_owned())
        .collect();
    assert_eq!(names, vec!["NA", "HS", "V"]);

    assert_eq!(packet.children[0].payload, b"\xc0\x00\x02\x07\x18\xca");
    assert_eq!(packet.children[1].payload, 4u16.to_be_bytes());
    assert_eq!(packet.children[2].payload, b"TE\0\0", "padded to four");

    // `WriteByte( 100 ); WriteByte( 0 ); Write( oGUID );`
    assert_eq!(packet.payload.len(), 18);
    assert_eq!(packet.payload[0], 100, "ttl");
    assert_eq!(packet.payload[1], 0, "hops");
    assert_eq!(&packet.payload[2..], &guid());
}

#[test]
fn the_eighteen_byte_payload_is_the_minimum_a_receiver_accepts() {
    // `if ( pPacket->GetRemaining() < 2 + 16 ) return TRUE;`
    let bytes = Packet::with_payload("HAW", vec![1; 17]).encode().expect("encode");
    let (packet, _) = Packet::parse(&bytes, false).expect("parse");
    assert!(
        matches!(Haw::from_packet(&packet), Err(G2Error::BodyTooShort { what: "HAW", .. })),
        "seventeen bytes is one short of the TTL, the hop count and the GUID"
    );
}

#[test]
fn an_advertisement_with_no_address_child_is_refused() {
    // `if ( ! nPort || ... ) return TRUE;` — a port of zero means the packet is
    // dropped, so there is nothing to cache and nothing to forward.
    let bytes = Packet::with_payload("HAW", {
        let mut b = vec![100u8, 0];
        b.extend_from_slice(&guid());
        b
    })
    .encode()
    .expect("encode");
    let (packet, _) = Packet::parse(&bytes, false).expect("parse");
    assert_eq!(Haw::from_packet(&packet).unwrap_err(), G2Error::HawWithoutAddress);
}

#[test]
fn a_decoded_advertisement_round_trips() {
    let haw = advertisement();
    let wire = haw.to_packet().expect("packet").encode().expect("encode");
    let (packet, _) = Packet::parse(&wire, false).expect("parse");
    assert_eq!(Haw::from_packet(&packet).expect("decode"), haw);
}

#[test]
fn relaying_decrements_the_ttl_and_increments_the_hops() {
    // `if ( nTTL > 0 && nHops < 255 ) { pPtr[0] = nTTL - 1; pPtr[1] = nHops + 1; ... }`
    let relayed = advertisement().relay().expect("a live advertisement is relayed");
    assert_eq!(relayed.ttl, 99);
    assert_eq!(relayed.hops, 1);
    assert_eq!(relayed.guid, guid(), "the origin GUID travels unchanged");
    assert_eq!(relayed.addr, [192, 0, 2, 7]);
}

#[test]
fn an_advertisement_that_has_run_out_of_ttl_is_not_relayed() {
    let mut haw = advertisement();
    haw.ttl = 0;
    assert_eq!(haw.relay(), None, "TTL 0 stops the walk");
}

#[test]
fn an_advertisement_at_the_hop_limit_is_not_relayed() {
    // The guard is `nHops < 255`, so 254 still walks and 255 stops. This is the byte
    // the field can reach before it would otherwise wrap to zero.
    let mut haw = advertisement();
    haw.hops = 254;
    assert_eq!(haw.relay().map(|h| h.hops), Some(255));
    haw.hops = 255;
    assert_eq!(haw.relay(), None);
}

#[test]
fn a_vendor_code_longer_than_four_characters_is_refused() {
    let mut haw = advertisement();
    haw.vendor = Some("LONGER".to_string());
    assert_eq!(
        haw.to_packet().unwrap_err(),
        G2Error::BadVendor("LONGER".to_string())
    );
}

#[test]
fn an_advertisement_with_a_zero_port_is_refused_even_with_an_address_child() {
    // `if ( ! nPort || ... ) return TRUE;` — the port is checked on its own, so an
    // address child with port 0 is as useless as no address child at all.
    let bytes = Packet::with_payload(
        "HAW",
        {
            let mut b = vec![100u8, 0];
            b.extend_from_slice(&guid());
            b
        },
    )
    .encode()
    .expect("encode");
    let mut packet = Packet::parse(&bytes, false).expect("parse").0;
    packet = packet.child(Packet::with_payload(
        "NA",
        vec![192, 0, 2, 7, 0, 0],
    ));
    assert_eq!(
        Haw::from_packet(&packet).unwrap_err(),
        G2Error::HawWithoutAddress
    );
}

#[test]
fn the_single_zero_before_the_ttl_is_the_child_stream_terminator() {
    // SendHAW writes no `WriteByte(0)` of its own: the only zero between the vendor
    // and the TTL is the NUL that `WriteString` appends, which the four-byte vendor
    // declaration does not count. This crate writes an explicit terminator instead,
    // and it must land on exactly the same byte — one zero, then the TTL.
    let wire = advertisement().to_packet().expect("packet").encode().expect("encode");
    assert_eq!(
        wire[wire.len() - 19],
        0,
        "one terminator byte sits before the eighteen-byte payload"
    );
    let (packet, used) = Packet::parse(&wire, false).expect("parse");
    assert_eq!(used, wire.len());
    assert_eq!(
        packet.children.iter().filter(|c| c.name == b"V").count(),
        1,
        "the vendor is a child, not part of the payload"
    );
}
