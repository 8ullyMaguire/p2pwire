//! `PI`/`PO` — ping and pong, and the one-byte rule that decides every packet's frame.
//!
//! Sources: `CG2Neighbour::OnPing` (`G2Neighbour.cpp:428`), `::OnPong` (`:566`), and
//! `CG2Packet::WritePacket` (`G2Packet.cpp:168`).
//!
//! `WritePacket` starts from `nLenLen = 1` and only grows it, so **every child carries
//! a length field even when its length is zero**. A bare `PO` is therefore four bytes —
//! `40 00 50 4f` — not three: the control byte announces one length byte, and that
//! length byte says zero. Omitting it, as this crate used to, makes the shortest packet
//! in the protocol a byte shorter than the reference implementation's.

use p2pwire_gnutella2::{Packet, Ping, Pong};

#[test]
fn a_bare_pong_is_four_bytes_because_the_length_field_is_always_present() {
    assert_eq!(
        Packet::new("PO").encode().unwrap(),
        b"\x48\x00PO",
        "control 0x48 = one length byte, two-character name; then 0x00, then the name"
    );
}

#[test]
fn an_empty_child_carries_a_zero_length_field_like_any_other() {
    // The three markers a CRAWLR is built from are all empty, and all seven bytes.
    let req = p2pwire_gnutella2::CrawlRequest { leaves: true, names: false, gps: false, ext: false };
    let wire = req.to_packet().encode().unwrap();
    assert_eq!(wire.len(), 8 + 7, "an eight-byte header then one seven-byte /RLEAF");
    assert_eq!(&wire[8..], b"\x60\x00RLEAF", "control 0x60 = one length byte, five-character name");
}

#[test]
fn a_direct_ping_is_empty_and_owes_a_pong() {
    let ping = Ping::default();
    let wire = ping.to_packet().encode().unwrap();
    assert_eq!(&wire[..4], b"\x48\x00PI");
    assert_eq!(wire.len(), 4, "no children, no payload");
    assert_eq!(Ping::from_packet(&Packet::parse(&wire, false).unwrap().0).unwrap(), ping);
    assert_eq!(ping.reply(), Pong { relay: false }, "a direct ping is answered bare");
}

#[test]
fn a_ping_can_ask_to_be_answered_by_udp_and_can_be_relayed() {
    let ping = Ping {
        udp: Some(([192, 0, 2, 44], 6346)),
        relay: true,
    };
    let wire = ping.to_packet().encode().unwrap();
    let (packet, used) = Packet::parse(&wire, false).unwrap();
    assert_eq!(used, wire.len());
    let names: Vec<String> = packet.children.iter().map(|c| String::from_utf8_lossy(&c.name).into_owned()).collect();
    assert_eq!(names, vec!["UDP", "RELAY"]);
    assert_eq!(packet.children[0].payload, b"\xc0\x00\x02\x2c\x18\xca");
    assert_eq!(Ping::from_packet(&packet).unwrap(), ping);
}

#[test]
fn a_relayed_ping_is_answered_with_a_relay_marker() {
    // `pPong->WritePacket( G2_PACKET_RELAY, 0 )` — the pong is compound, holding one
    // empty child, so a peer knows the answer came back through a relay.
    let ping = Ping { udp: None, relay: true };
    let pong = ping.reply();
    assert_eq!(pong, Pong { relay: true });
    let wire = pong.to_packet().encode().unwrap();
    assert_eq!(&wire[4..], b"\x60\x00RELAY");
    assert_eq!(Pong::from_packet(&Packet::parse(&wire, false).unwrap().0).unwrap(), pong);
}

#[test]
fn a_udp_child_shorter_than_six_bytes_is_not_an_address() {
    // `if ( nType == G2_PACKET_UDP && nLength >= 6 )`
    let packet = Packet::new("PI").child(Packet::with_payload("UDP", vec![1, 2, 3, 4, 5]));
    let ping = Ping::from_packet(&packet).unwrap();
    assert_eq!(ping.udp, None, "five bytes is not an address and a port");
    assert!(!ping.relay);
}

#[test]
fn a_bare_pong_decodes_with_no_relay_marker() {
    let wire = Packet::new("PO").encode().unwrap();
    let (packet, _) = Packet::parse(&wire, false).unwrap();
    assert_eq!(Pong::from_packet(&packet).unwrap(), Pong { relay: false });
}
