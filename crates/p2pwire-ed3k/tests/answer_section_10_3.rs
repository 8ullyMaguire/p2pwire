//! §10.3's answer check: the 16th boundary (positional, not by distance), the 17th as a
//! FAILED attempt, a not-closer contact as a silent drop, and the two `want` asymmetries —
//! including one that only a connection's-family routing ID can settle.

use p2pwire_ed3k::addr::{wanted_families, Addr, Family, WANT_V4, WANT_V6};
use p2pwire_ed3k::answer::{
    as_ip, check_answer, closer, parse_compact, Checked, Contact, MAX_PER_FAMILY,
};
use p2pwire_ed3k::identity::routing_id;

fn id(bits: u128) -> [u8; 16] {
    bits.to_be_bytes()
}

fn v4(octets: [u8; 4]) -> Addr {
    Addr::V4(octets)
}

fn v6(octets: [u8; 16]) -> Addr {
    Addr::V6(octets)
}

/// A PRIVATE IPv4 address. §6.3 lets a node at a private address keep its node ID as its
/// routing ID, so a fixture built on these has distances it can compute by hand: a public
/// address would put 21 CRC bits in front of every node ID and make closeness unguessable.
fn priv4(k: u8) -> Addr {
    Addr::V4([10, 0, 0, k])
}

/// A unique-local IPv6 address, private by the same §6.3 exemption.
fn priv6(k: u8) -> Addr {
    let mut a = [0u8; 16];
    a[0] = 0xfd;
    a[15] = k;
    Addr::V6(a)
}

/// A public IPv6 address with `k` in the low byte, so distinct contacts are distinct.
fn v6k(k: u8) -> Addr {
    let mut a = [0x20u8, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, k];
    a[15] = k;
    v6(a)
}

/// Compact v6 nodes, 34 bytes each.
fn compact6(cs: &[([u8; 16], Addr, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (nid, addr, port) in cs {
        out.extend_from_slice(nid);
        match addr {
            Addr::V6(a) => out.extend_from_slice(a),
            Addr::V4(_) => panic!("v6 list"),
        }
        out.extend_from_slice(&port.to_be_bytes());
    }
    out
}

/// Compact v4 nodes, 22 bytes each.
fn compact4(cs: &[([u8; 16], Addr, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (nid, addr, port) in cs {
        out.extend_from_slice(nid);
        match addr {
            Addr::V4(a) => out.extend_from_slice(a),
            Addr::V6(_) => panic!("v4 list"),
        }
        out.extend_from_slice(&port.to_be_bytes());
    }
    out
}

#[test]
fn the_sixteenth_is_kept_and_the_seventeenth_fails_the_answer() {
    // §10.3: "drops ... every contact after a family's 16th" and "An answer with a contact
    // after the 16th counts as one failed attempt for the answerer."
    //
    // Distances are exact: the answerer sits at node ID 0x80…0 with a PRIVATE address, so its
    // routing ID is its node ID (§6.3) and its distance to target 0 is 0x80…0. Contacts with
    // node IDs 1..17 all have smaller distances, so all seventeen are "closer" and only the
    // positional rule can drop one.
    let answerer = id(0x8000_0000_0000_0000_0000_0000_0000_0000);
    let answerer_addr = priv4(7);
    let target = id(0);
    let mut cs = Vec::new();
    for i in 1..=MAX_PER_FAMILY + 1 {
        cs.push((id(i as u128), priv4(i as u8 + 20), 6881));
    }
    let out = check_answer(
        &answerer,
        &answerer_addr,
        WANT_V4 | WANT_V6,
        &target,
        &compact4(&cs),
        &[],
    );
    assert_eq!(out.kept.len(), MAX_PER_FAMILY, "sixteen kept");
    assert!(out.failed, "the seventeenth fails the answer");
    assert_eq!(out.not_closer, 0, "every one of them was closer");
    assert_eq!(out.not_wanted, 0);
    assert_eq!(out.kept[15].node_id, id(16), "the sixteenth is kept");
}

#[test]
fn the_drop_is_positional_so_the_closest_contact_of_a_long_answer_is_the_one_lost() {
    // The 17th sits at target 0 itself (distance 0, the closest possible). Judged by distance
    // it would displace one of the first sixteen; judged positionally — as the spec says — it
    // is the one dropped.
    let answerer = id(0x8000_0000_0000_0000_0000_0000_0000_0000);
    let answerer_addr = priv4(7);
    let target = id(0);
    let mut cs = Vec::new();
    for i in 1..=MAX_PER_FAMILY {
        cs.push((id(i as u128), priv4(i as u8 + 20), 1));
    }
    cs.push((target, priv4(200), 1)); // distance zero
    let out = check_answer(
        &answerer,
        &answerer_addr,
        WANT_V4,
        &target,
        &compact4(&cs),
        &[],
    );
    assert_eq!(out.kept.len(), MAX_PER_FAMILY);
    assert!(
        !out.kept.iter().any(|c| c.node_id == target),
        "the closest contact sits after the 16th and is dropped anyway"
    );
    assert!(out.failed);
}

#[test]
fn a_not_closer_contact_is_dropped_and_the_answer_is_not_failed() {
    // §10.3: "A not-closer contact is only dropped: a node whose address just changed can
    // return one honestly."
    //
    // The answerer is at distance 1 from the target; the contact is at distance 2, so it is
    // not closer.
    let answerer = id(1);
    let answerer_addr = priv4(7);
    let target = id(0);
    let nodes4 = compact4(&[(id(2), priv4(9), 1)]);
    let out = check_answer(&answerer, &answerer_addr, WANT_V4, &target, &nodes4, &[]);
    assert!(out.kept.is_empty());
    assert_eq!(out.not_closer, 1);
    assert!(!out.failed, "a not-closer contact is not a failed attempt");
}

#[test]
fn a_family_that_was_not_asked_for_is_dropped_and_never_fails() {
    // §10.3: "Contacts of a family not in `want` are dropped; the answer is not failed for
    // them" — even when the answerer volunteered MORE than sixteen of them.
    let answerer = id(0);
    let answerer_addr = v4([203, 0, 114, 7]);
    let target = id(0);
    let mut cs = Vec::new();
    for i in 0..20 {
        cs.push((id(u128::from(i as u8) + 1), v6k(i as u8), 1));
    }
    let out = check_answer(
        &answerer,
        &answerer_addr,
        WANT_V4, // only IPv4 asked for
        &target,
        &[],
        &compact6(&cs),
    );
    assert_eq!(out.not_wanted, 20);
    assert!(out.kept.is_empty());
    assert!(!out.failed, "an unasked family never fails the answerer");
}

#[test]
fn want_zero_asks_for_no_contacts_at_all() {
    // §10.3: "`want = 0` asks for records only: no contacts returned."
    assert_eq!(wanted_families(0), (false, false));
    let answerer = id(0);
    let answerer_addr = v4([203, 0, 114, 7]);
    let target = id(0);
    let nodes4 = compact4(&[(id(1), priv4(9), 1)]);
    let out = check_answer(&answerer, &answerer_addr, 0, &target, &nodes4, &[]);
    assert!(out.kept.is_empty(), "no contacts are taken");
    assert_eq!(out.not_wanted, 1);
    assert!(!out.failed);
}

#[test]
fn closeness_is_judged_against_the_answerers_id_in_the_connections_family() {
    // §10.3: "Closer is judged, in `nodes4` and `nodes6` alike, against the answerer's routing
    // ID in the connection's family ... never one in the other family."
    //
    // The answerer is a dual-stack node: same node ID, two addresses, two routing IDs. The
    // connection is IPv4, so the v4 routing ID is the one to judge by. A v6 contact that sits
    // at the answerer's own v6 position is CLOSER to a target equal to that position than the
    // answerer's v4 position is — kept. Judged by the v6 routing ID it would be dropped as
    // not closer (distance 0 against 0).
    let answerer = id(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
    let addr4 = v4([203, 0, 114, 7]);
    let addr6 = v6k(9);
    let rid4 = routing_id(&answerer, &as_ip(&addr4));
    let rid6 = routing_id(&answerer, &as_ip(&addr6));
    assert_ne!(rid4, rid6, "the fixture needs two different positions");

    let target = rid6; // the answerer's own v6 position
    let nodes6 = compact6(&[(answerer, addr6, 6881)]);
    let out = check_answer(&answerer, &addr4, WANT_V4 | WANT_V6, &target, &[], &nodes6);
    assert_eq!(out.kept.len(), 1, "closer than the v4 position: kept");
    assert!(!out.failed);

    // The same contact judged against the v6 position would NOT be closer (equal distance).
    let contact_rid = routing_id(&answerer, &as_ip(&addr6));
    assert!(!closer(&contact_rid, &rid6, &target));
    assert!(closer(&contact_rid, &rid4, &target));
}

#[test]
fn compact_nodes_parse_at_both_widths() {
    let nodes4 = compact4(&[(id(7), v4([198, 51, 100, 1]), 6881)]);
    assert_eq!(nodes4.len(), 22);
    let c = parse_compact(&nodes4, Family::V4);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].port, 6881);
    assert_eq!(c[0].addr, v4([198, 51, 100, 1]));

    let nodes6 = compact6(&[(id(8), v6k(3), 4444)]);
    assert_eq!(nodes6.len(), 34);
    let c = parse_compact(&nodes6, Family::V6);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].port, 4444);
    assert_eq!(c[0].addr, v6k(3));
    assert_eq!(c[0].family(), Family::V6);

    // A trailing partial node is not a node.
    let mut short = nodes4.clone();
    short.pop();
    assert!(parse_compact(&short, Family::V4).is_empty());
}

#[test]
fn both_lists_are_checked_and_kept_in_the_answerers_order() {
    // One wanted v4 and one wanted v6, both closer than the answerer, which sits at the far
    // end.
    let answerer = id(u128::MAX);
    let answerer_addr = v4([203, 0, 114, 7]);
    let target = id(0);
    let a = (id(1), priv4(9), 1u16);
    let b = (id(2), priv6(2), 2u16);
    let out: Checked = check_answer(
        &answerer,
        &answerer_addr,
        WANT_V4 | WANT_V6,
        &target,
        &compact4(&[a]),
        &compact6(&[b]),
    );
    assert_eq!(
        out.kept,
        vec![
            Contact {
                node_id: id(1),
                addr: priv4(9),
                port: 1
            },
            Contact {
                node_id: id(2),
                addr: priv6(2),
                port: 2
            },
        ],
        "nodes4 first, then nodes6, each in the answerer's order"
    );
    assert_eq!(out.not_closer, 0);
    assert_eq!(out.not_wanted, 0);
    assert!(!out.failed);
}
