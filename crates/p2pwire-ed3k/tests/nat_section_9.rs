//! §9's classification arithmetic, the listing table, and the two messages — with `protoc`
//! for the encoding and §9.2/§9.4's own numbers for the rules.
//!
//! Oracles (`protoc --encode`, libprotoc 36.1):
//!
//! ```text
//! Punch{peer_id 16 B, ep4 7f0000011ae1, nat 2, nonce 0x0102030405060708, seen 1}
//!   0a10 00112233445566778899aabbccddeeff 1206 7f0000011ae1 2002
//!   29 0807060504030201 3001
//!
//! Relay{reserve, ttl 120}
//!   0801 1078
//! ```
//!
//! The `29` before the nonce is wire type 1 (`fixed64`): eight bytes, little-endian. §9.5 says
//! the target copies it into each `PROBE` **as 8 B, big-endian** — so the wire order and the
//! `PROBE` order differ, and [`Punch::probe_nonce`] is the only sanctioned conversion.

use p2pwire_ed3k::messages::HelloError;
use p2pwire_ed3k::nat::{
    classify, lead_address, lead_endpoint, relay_lists, release_answer, NatClass, OpenEvidence,
    Punch, Relay, RelayRef, Report, MAX_PROBES_PER_PUNCH, MAX_PROBES_TO_CLAIMED,
    MAX_RELAYS_PER_LIST, MIN_RELAYS,
};

const TARGET: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

fn ip4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[..4].copy_from_slice(&[a, b, c, d]);
    x
}

fn rep(addr: [u8; 16], port: u16, site: u64) -> Report {
    Report { addr, port, site }
}

#[test]
fn punch_matches_protoc() {
    let hex = "0a1000112233445566778899aabbccddeeff12067f0000011ae120022908070605040302013001";
    let want = Punch {
        peer_id: TARGET.to_vec(),
        ep4: Some(vec![0x7f, 0x00, 0x00, 0x01, 0x1a, 0xe1]),
        ep6: None,
        nat: 2,
        nonce: 0x0102030405060708,
        seen: 1,
    };
    assert_eq!(hex::encode(want.encode()), hex);
    assert_eq!(Punch::decode(&hex::decode(hex).unwrap()), Ok(want));
}

#[test]
fn relay_matches_protoc() {
    let hex = "08011078";
    let want = Relay {
        reserve: true,
        ttl: 120,
    };
    assert_eq!(hex::encode(want.encode()), hex);
    assert_eq!(Relay::decode(&hex::decode(hex).unwrap()), Ok(want));
}

#[test]
fn a_release_is_answered_with_ttl_zero() {
    // §9.4: "`Relay{reserve = false}` returns the slot, answered `Relay{ttl = 0}`".
    let a = release_answer();
    assert_eq!(
        a,
        Relay {
            reserve: false,
            ttl: 0
        }
    );
    assert_eq!(
        hex::encode(a.encode()),
        "",
        "an all-default Relay writes nothing"
    );
    assert_eq!(Relay::decode(&[]), Ok(a));
}

#[test]
fn the_nonce_is_little_endian_on_the_wire_and_big_endian_in_a_probe() {
    // §9.5: `fixed64 nonce = 5` — protobuf writes fixed64 little-endian; the target copies it
    // into each PROBE "as 8 B, big-endian".
    let p = Punch {
        nonce: 0x0102030405060708,
        ..Punch::default()
    };
    let bytes = p.encode();
    assert_eq!(
        hex::encode(&bytes),
        "290807060504030201",
        "wire order: little-endian after key 0x29"
    );
    assert_eq!(
        p.probe_nonce(),
        [1, 2, 3, 4, 5, 6, 7, 8],
        "PROBE order: big-endian"
    );
    assert_ne!(
        hex::encode(&bytes[1..]),
        hex::encode(p.probe_nonce()),
        "the two orders differ, which is the point"
    );
}

#[test]
fn seen_is_only_ever_zero_one_or_two() {
    // §9.5: "a forwarded `Punch` whose `seen` is not 1 or 2 is `Error{MALFORMED}`".
    for seen in [0u32, 1, 2] {
        let p = Punch {
            seen,
            ..Punch::default()
        };
        assert_eq!(p.check_seen(), Ok(()), "seen {seen}");
    }
    // 3 is impossible — a `Punch` arrives on one family, so a relay sets one bit.
    for seen in [3u32, 4, 255] {
        let p = Punch {
            seen,
            ..Punch::default()
        };
        assert_eq!(p.check_seen(), Err(HelloError::Malformed), "seen {seen}");
    }
}

#[test]
fn a_punch_with_seen_zero_is_a_request_to_the_node_as_relay() {
    // §9.5: "`Punch` with `seen` 0 = request to the node as relay".
    assert!(Punch::default().is_request());
    let forwarded = Punch {
        seen: 1,
        ..Punch::default()
    };
    assert!(!forwarded.is_request());
}

#[test]
fn the_limits_are_the_specs_numbers() {
    assert_eq!(MIN_RELAYS, 2);
    assert_eq!(MAX_RELAYS_PER_LIST, 2);
    assert_eq!(MAX_PROBES_PER_PUNCH, 50);
    assert_eq!(MAX_PROBES_TO_CLAIMED, 3);
}

#[test]
fn the_classes_carry_the_table_numbers() {
    // §9.2's table: `open` (1), `cone` (2), `symmetric` (3), `unknown` (0).
    assert_eq!(NatClass::Unknown.to_u32(), 0);
    assert_eq!(NatClass::Open.to_u32(), 1);
    assert_eq!(NatClass::Cone.to_u32(), 2);
    assert_eq!(NatClass::Symmetric.to_u32(), 3);
    for n in 0..=3u32 {
        assert_eq!(NatClass::from_u32(n).to_u32(), n);
    }
    assert_eq!(NatClass::from_u32(4), NatClass::Unknown, "else unknown");
    assert_eq!(NatClass::from_u32(u32::MAX), NatClass::Unknown);
}

#[test]
fn the_lead_needs_three_reports_and_twice_any_other() {
    // §9.2: ">= 3 counted reports name it and at least twice as many as any other endpoint".
    let ep = ip4(203, 0, 113, 5);

    // Two reports: not enough, however unanimous.
    assert_eq!(
        lead_endpoint(&[rep(ep, 1000, 1), rep(ep, 1000, 2)]),
        None,
        "two reports do not make a lead"
    );

    // Three reports, nothing competing.
    assert_eq!(
        lead_endpoint(&[rep(ep, 1000, 1), rep(ep, 1000, 2), rep(ep, 1000, 3)]),
        Some((ep, 1000))
    );

    // Three against two: 3 < 2 x 2, so no lead.
    assert_eq!(
        lead_endpoint(&[
            rep(ep, 1000, 1),
            rep(ep, 1000, 2),
            rep(ep, 1000, 3),
            rep(ip4(198, 51, 100, 7), 2000, 4),
            rep(ip4(198, 51, 100, 7), 2000, 5),
        ]),
        None,
        "3 is not twice 2"
    );

    // Four against two: exactly twice, which clears the bar.
    assert_eq!(
        lead_endpoint(&[
            rep(ep, 1000, 1),
            rep(ep, 1000, 2),
            rep(ep, 1000, 3),
            rep(ep, 1000, 4),
            rep(ip4(198, 51, 100, 7), 2000, 5),
            rep(ip4(198, 51, 100, 7), 2000, 6),
        ]),
        Some((ep, 1000)),
        "4 is twice 2"
    );
}

#[test]
fn an_address_leads_even_when_its_ports_differ() {
    // §9.2: "An address has the lead by the same rule, counting reports naming it whatever
    // their port."
    let addr = ip4(203, 0, 113, 5);
    let reports = [rep(addr, 1000, 1), rep(addr, 1001, 2), rep(addr, 1002, 3)];
    assert_eq!(
        lead_endpoint(&reports),
        None,
        "three reports, three endpoints — no endpoint lead"
    );
    assert_eq!(lead_address(&reports), Some(addr), "but one address");
}

#[test]
fn the_class_table_is_tried_top_down() {
    let addr = ip4(203, 0, 113, 5);
    let three = [rep(addr, 1000, 1), rep(addr, 1000, 2), rep(addr, 1000, 3)];

    // open wins over everything when there is evidence.
    assert_eq!(
        classify(
            &three,
            OpenEvidence {
                operator_declared: true,
                ..OpenEvidence::default()
            }
        ),
        NatClass::Open,
        "open is the first row"
    );
    // Each of the three evidences on its own.
    for ev in [
        OpenEvidence {
            reach_tests_in_two_sites: true,
            ..OpenEvidence::default()
        },
        OpenEvidence {
            unasked_connections: true,
            ..OpenEvidence::default()
        },
        OpenEvidence {
            operator_declared: true,
            ..OpenEvidence::default()
        },
    ] {
        assert_eq!(classify(&[], ev), NatClass::Open);
    }

    // cone: an endpoint lead, no open evidence.
    assert_eq!(classify(&three, OpenEvidence::default()), NatClass::Cone);

    // symmetric: an address lead but no endpoint lead.
    let varied = [rep(addr, 1000, 1), rep(addr, 1001, 2), rep(addr, 1002, 3)];
    assert_eq!(
        classify(&varied, OpenEvidence::default()),
        NatClass::Symmetric
    );

    // unknown: neither.
    assert_eq!(classify(&[], OpenEvidence::default()), NatClass::Unknown);
    assert_eq!(
        classify(
            &[
                rep(ip4(203, 0, 113, 5), 1, 1),
                rep(ip4(198, 51, 100, 7), 2, 2)
            ],
            OpenEvidence::default()
        ),
        NatClass::Unknown,
        "different addresses, one report each"
    );
}

#[test]
fn the_listing_table_rows() {
    // §9.4's table. A node open in a family lists nothing there.
    let relays = [
        RelayRef {
            id: 10,
            has4: true,
            has6: false,
            chosen: 1,
        },
        RelayRef {
            id: 11,
            has4: false,
            has6: true,
            chosen: 2,
        },
        RelayRef {
            id: 12,
            has4: true,
            has6: true,
            chosen: 3,
        },
    ];

    // Row 1: IPv4 only (open in v4, not in v6). relays4 = its relays, relays6 = none.
    let (r4, r6) = relay_lists(true, true, false, false, &relays);
    assert_eq!(r4, vec![12, 10], "both-family relay first, then the newest");
    assert!(r6.is_empty(), "no IPv6 endpoint, so no relays6");

    // Row 2: IPv6 only. relays4 = none, relays6 = its relays.
    let (r4, r6) = relay_lists(false, false, true, true, &relays);
    assert!(r4.is_empty(), "no IPv4 endpoint");
    assert_eq!(r6, vec![12, 11]);

    // Row 3: not open in either family. relays4 = both, relays6 = ONE of them.
    let (r4, r6) = relay_lists(false, true, false, true, &relays);
    assert_eq!(r4, vec![12, 10], "both relays in relays4");
    assert_eq!(r6.len(), 1, "one of them in relays6");
    assert_eq!(r6[0], 12, "the both-family relay");
}

#[test]
fn a_list_never_exceeds_two_and_prefers_endpoints_in_both_families() {
    let mut relays = Vec::new();
    for i in 0..6u32 {
        relays.push(RelayRef {
            id: i,
            has4: true,
            has6: true,
            chosen: u64::from(i),
        });
    }
    let (r4, r6) = relay_lists(false, true, false, true, &relays);
    assert_eq!(r4.len(), MAX_RELAYS_PER_LIST);
    assert_eq!(r6.len(), 1);
    // "among equals, the ones it chose last": 5 then 4.
    assert_eq!(r4, vec![5, 4]);
    assert_eq!(r6, vec![5]);
}

#[test]
fn a_relay_without_an_endpoint_in_the_lists_family_is_left_out() {
    let relays = [
        RelayRef {
            id: 1,
            has4: false,
            has6: true,
            chosen: 1,
        },
        RelayRef {
            id: 2,
            has4: true,
            has6: false,
            chosen: 2,
        },
    ];
    let (r4, r6) = relay_lists(false, true, false, true, &relays);
    assert_eq!(r4, vec![2], "only the relay with an IPv4 endpoint");
    assert_eq!(r6, vec![1], "only the relay with an IPv6 endpoint");
}

#[test]
fn a_relay_round_trips_and_ignores_the_extension_field() {
    // §9.4: "field 3 belongs to the optional extension for anonymous paths" — skipped here.
    let with_ext = hex::decode("08011a03010203").unwrap();
    let r = Relay::decode(&with_ext).expect("field 3 is skipped");
    assert!(r.reserve);
    assert_eq!(r.ttl, 0);

    let r = Relay {
        reserve: false,
        ttl: 300,
    };
    assert_eq!(Relay::decode(&r.encode()), Ok(r));
}
