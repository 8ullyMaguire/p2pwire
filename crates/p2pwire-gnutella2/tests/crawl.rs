//! `CRAWL` — the network topology crawl.
//!
//! Sources: `CG2Packet::OnCrawlRequest` (`G2Packet.cpp:1102`) writes the answer,
//! `CCrawlSession::SendCrawl` (`CrawlSession.cpp:94`) writes the request, and
//! `CCrawlNode::OnNode` (`CrawlSession.cpp:259`) reads the answer back.
//!
//! This is Shareaza's census of its own neighbourhood: a node asks a hub for
//! everything connected to it, and the hub replies with itself and one child per
//! neighbour. Each child is a compound holding an `/NA` address, optionally an `/HS`
//! leaf count, a `/NAME` nick and a `/GPS` position.

use p2pwire_gnutella2::{CrawlAnswer, CrawlKind, CrawlNode, CrawlRequest, Gps, Packet};

fn nick(s: &str) -> Option<String> {
    Some(s.to_string())
}

#[test]
fn a_request_asks_only_for_what_it_wants() {
    let req = CrawlRequest { leaves: false, names: true, gps: true, ext: false };
    let wire = req.to_packet().encode().unwrap();
    let (packet, _) = Packet::parse(&wire, false).unwrap();
    assert_eq!(packet.name, b"CRAWLR");
    let names: Vec<String> = packet
        .children
        .iter()
        .map(|c| String::from_utf8_lossy(&c.name).into_owned())
        .collect();
    assert_eq!(names, vec!["RNAME", "RGPS"], "no RLEAF, because leaves were not asked for");
    assert!(packet.children.iter().all(|c| c.payload.is_empty()), "the markers are empty");
    assert!(packet.payload.is_empty(), "a request carries no payload");
}

#[test]
fn a_request_can_ask_for_all_four_things() {
    let req = CrawlRequest { leaves: true, names: true, gps: true, ext: true };
    let wire = req.to_packet().encode().unwrap();
    let (packet, _) = Packet::parse(&wire, false).unwrap();
    let names: Vec<String> = packet.children.iter().map(|c| String::from_utf8_lossy(&c.name).into_owned()).collect();
    assert_eq!(names, vec!["RLEAF", "RNAME", "RGPS", "REXT"]);
    assert_eq!(CrawlRequest::from_packet(&packet).unwrap(), req);
}

#[test]
fn an_answer_carries_self_then_one_child_per_neighbour() {
    let answer = CrawlAnswer {
        this_node: CrawlNode { addr: [198, 51, 100, 1], port: 6346, is_hub: true, leafs: Some(7), nick: nick("me"), gps: Some(Gps::from_degrees(52.0, 4.0)) },
        nodes: vec![
            CrawlNode { addr: [198, 51, 100, 2], port: 7000, is_hub: true, leafs: Some(3), nick: nick("hub"), gps: None },
            CrawlNode { addr: [198, 51, 100, 3], port: 8000, is_hub: false, leafs: None, nick: None, gps: None },
        ],
    };
    let wire = answer.to_packet().encode().unwrap();
    let (packet, used) = Packet::parse(&wire, false).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(packet.name, b"CRAWLA");
    let names: Vec<String> = packet.children.iter().map(|c| String::from_utf8_lossy(&c.name).into_owned()).collect();
    assert_eq!(names, vec!["SELF", "NH", "NL"], "the child name states the kind");

    assert_eq!(CrawlAnswer::from_packet(&packet).unwrap(), answer);
}

#[test]
fn the_self_child_carries_an_address_a_leaf_count_and_a_hub_marker() {
    let answer = CrawlAnswer {
        this_node: CrawlNode { addr: [198, 51, 100, 1], port: 6346, is_hub: true, leafs: Some(7), nick: nick("me"), gps: None },
        nodes: vec![],
    };
    let wire = answer.to_packet().encode().unwrap();
    let (packet, _) = Packet::parse(&wire, false).unwrap();
    let sel = &packet.children[0];
    let inner: Vec<String> = sel.children.iter().map(|c| String::from_utf8_lossy(&c.name).into_owned()).collect();
    assert_eq!(inner, vec!["NA", "HS", "NAME", "HUB"]);
    assert_eq!(sel.children[0].payload, b"\xc6\x33\x64\x01\x18\xca", "address little-endian, port big-endian");
    assert_eq!(sel.children[1].payload, 7u16.to_be_bytes());
    assert_eq!(sel.children[3].payload, Vec::<u8>::new(), "the HUB marker is empty");
}

#[test]
fn a_leaf_advertises_no_leaf_count_because_it_has_none() {
    let node = CrawlNode { addr: [10, 0, 0, 1], port: 1, is_hub: false, leafs: None, nick: None, gps: None };
    let wire = CrawlAnswer { this_node: node.clone(), nodes: vec![] }.to_packet().encode().unwrap();
    let (packet, _) = Packet::parse(&wire, false).unwrap();
    let sel = &packet.children[0];
    let inner: Vec<String> = sel.children.iter().map(|c| String::from_utf8_lossy(&c.name).into_owned()).collect();
    assert_eq!(inner, vec!["NA", "LEAF"], "no HS child at all");
}

#[test]
fn a_node_with_no_address_child_is_dropped() {
    // `if ( pHost.sin_family != PF_INET ) return;` — OnNode parses the child and then
    // throws the whole node away if no `/NA` was seen.
    let orphan = Packet::with_payload("NH", vec![]).child(Packet::with_payload("HS", 4u16.to_be_bytes().to_vec()));
    let packet = Packet::new("CRAWLA").child(orphan);
    let answer = CrawlAnswer::from_packet(&packet).unwrap();
    assert!(answer.nodes.is_empty(), "an addressless node is not a node");
}

#[test]
fn a_node_with_a_zero_port_is_dropped() {
    let mut na = vec![192, 0, 2, 9];
    na.extend_from_slice(&0u16.to_be_bytes());
    let node = Packet::with_payload("NL", vec![]).child(Packet::with_payload("NA", na));
    let packet = Packet::new("CRAWLA").child(node);
    assert!(CrawlAnswer::from_packet(&packet).unwrap().nodes.is_empty());
}

#[test]
fn a_packed_gps_position_decodes_to_degrees() {
    // `nLatitude = (float)HIWORD( nGPS ) / 65535.0f * 180.0f - 90.0f;`
    let north_pole = Gps { packed: 0xFFFF_0000 };
    assert_eq!(north_pole.latitude(), 90.0, "the top of the range is exactly 90 degrees");
    let equator = Gps { packed: 0x7FFF_0000 };
    assert!(equator.latitude().abs() < 0.01);
    let west = Gps { packed: 0x0000_0000 };
    assert_eq!(west.longitude(), -180.0, "and the western edge exactly -180");
}

#[test]
fn degrees_and_back_survive_the_packing() {
    for (lat, lon) in [(52.37, 4.89), (-33.87, 151.21), (0.0, 0.0), (89.0, -179.0)] {
        let g = Gps::from_degrees(lat, lon);
        assert!((g.latitude() - lat).abs() < 0.01, "{lat} -> {}", g.latitude());
        assert!((g.longitude() - lon).abs() < 0.01, "{lon} -> {}", g.longitude());
    }
}

#[test]
fn a_nick_is_written_without_its_terminator_and_read_back_whole() {
    let answer = CrawlAnswer {
        this_node: CrawlNode { addr: [192, 0, 2, 1], port: 6346, is_hub: true, leafs: Some(1), nick: nick("a name with spaces"), gps: None },
        nodes: vec![],
    };
    let wire = answer.to_packet().encode().unwrap();
    let (packet, _) = Packet::parse(&wire, false).unwrap();
    let name = packet.children[0].child_named("NAME").unwrap();
    assert_eq!(name.payload, b"a name with spaces", "no NUL: the length is the length");
    assert_eq!(CrawlAnswer::from_packet(&packet).unwrap(), answer);
}

#[test]
fn each_child_name_states_its_kind() {
    // `CCrawlNode::OnCrawl` switches on the child type, so the name is the only thing
    // that says whether an entry is the answerer, a hub across the link, or a leaf.
    let answer = CrawlAnswer {
        this_node: CrawlNode { addr: [192, 0, 2, 1], port: 6346, is_hub: true, leafs: Some(1), nick: None, gps: None },
        nodes: vec![CrawlNode { addr: [192, 0, 2, 2], port: 6347, is_hub: true, leafs: None, nick: None, gps: None }],
    };
    let wire = answer.to_packet().encode().unwrap();
    let (packet, _) = Packet::parse(&wire, false).unwrap();
    assert_eq!(CrawlAnswer::kind_of(&packet.children[0]), Some(CrawlKind::This));
    assert_eq!(CrawlAnswer::kind_of(&packet.children[1]), Some(CrawlKind::Hub));
    assert_eq!(CrawlAnswer::kind_of(&Packet::new("XX")), None, "an unknown child is not a node");
}
