//! `DIS` — the bare discovery datagram, and the KHL that answers it.
//!
//! Sources: `DiscoveryServices.cpp:985` sends it, `CG2Packet::OnDiscovery`
//! (`G2Packet.cpp:1280`) answers it.
//!
//! The request has **no body at all** — it is the shortest packet in the protocol that
//! carries meaning: five bytes on the wire, "who is out there". The answer is not a
//! `DISCA`: `OnDiscovery` builds a `KHL` with itself as a `/CH`, its clock as `/TS`,
//! and the asker's own address as `/YOURIP`, which is how a firewalled peer learns what
//! the network sees it as.

use p2pwire_gnutella2::{Discovery, Hub, Khl, Packet};

#[test]
fn a_discovery_request_is_five_bytes_and_asks_for_nothing_in_particular() {
    let wire = Discovery.to_packet().encode().unwrap();
    assert_eq!(wire, b"\x50\x00DIS", "control 0x50, one length byte, three-character name");
    let (packet, used) = Packet::parse(&wire, false).unwrap();
    assert_eq!(used, 5);
    assert!(packet.children.is_empty() && packet.payload.is_empty());
}

#[test]
fn the_answer_to_a_discovery_is_a_khl_carrying_the_askers_address() {
    let khl = Khl {
        hubs: vec![Hub {
            neighbour: false,
            addr: [203, 0, 113, 9],
            port: 6346,
            leafs: Some(12),
            leaf_limit: Some(200),
            vendor: Some("TEST".to_string()),
            key: None,
            seen: Some(1_700_000_000),
        }],
        timestamp: Some(1_700_000_000),
        your_ip: Some([198, 51, 100, 77]),
    };
    let wire = khl.to_packet().unwrap().encode().unwrap();
    let (packet, _) = Packet::parse(&wire, false).unwrap();
    let names: Vec<String> = packet.children.iter().map(|c| String::from_utf8_lossy(&c.name).into_owned()).collect();
    assert!(names.contains(&"CH".to_string()), "the responder advertises itself");
    assert!(names.contains(&"YOURIP".to_string()), "and tells the asker what it looks like");
    let yourip = packet.child_named("YOURIP").unwrap();
    assert_eq!(yourip.payload, b"\xc6\x33\x64\x4d", "the asker's four bytes");
    assert_eq!(Khl::from_packet(&packet).unwrap(), khl);
}

#[test]
fn a_khl_without_your_ip_round_trips_with_none() {
    let khl = Khl::default();
    let wire = khl.to_packet().unwrap().encode().unwrap();
    let (packet, _) = Packet::parse(&wire, false).unwrap();
    assert!(packet.children.is_empty());
    assert_eq!(Khl::from_packet(&packet).unwrap().your_ip, None);
}

#[test]
fn a_short_your_ip_child_is_ignored_rather_than_half_read() {
    let packet = Packet::new("KHL").child(Packet::with_payload("YOURIP", vec![1, 2, 3]));
    assert_eq!(Khl::from_packet(&packet).unwrap().your_ip, None);
}
