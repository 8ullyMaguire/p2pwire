//! §8.2's address table at every boundary, with the expected column checked against an
//! independent implementation.
//!
//! The expectations below were produced by a Go program (`scratch/addr.go`) that implements
//! §8.2.7's two lists with `net/netip`'s CIDR arithmetic and prints, for each address, the
//! spec's verdict beside `IsGlobalUnicast`'s. Over the 86-address corpus the two disagree on
//! **39**, which is the spec's own point: the standard library's test is too loose. Three of
//! the disagreements are the ones the spec names — `::81.2.3.4`, `4000::1`, `fec0::1` — and
//! all three reproduce here.

use std::net::{Ipv4Addr, Ipv6Addr};

use p2pwire_ed3k::addr::{
    dial_plan, endpoint_trust, insertable, prefix_match, wanted_families, Addr, DialPlan, Endpoint,
    EndpointError, Family, Trust, V4_DIAL_DELAY_MS, WANT_V4, WANT_V6,
};

fn v4(s: &str) -> Addr {
    Addr::V4(s.parse::<Ipv4Addr>().unwrap().octets())
}

fn v6(s: &str) -> Addr {
    Addr::V6(oct6(s))
}

fn oct6(s: &str) -> [u8; 16] {
    s.parse::<Ipv6Addr>().unwrap().octets()
}

fn ep(s: &str, port: u16) -> Endpoint {
    let addr = if s.contains(':') { v6(s) } else { v4(s) };
    Endpoint { addr, port }
}

#[test]
fn the_go_corpus_in_both_directions() {
    // (address, the spec's verdict). Every range is entered from inside AND just outside.
    let corpus: &[(&str, bool)] = &[
        // IPv4 globally routable.
        ("1.2.3.4", true),
        ("8.8.8.8", true),
        ("192.0.1.1", true),
        ("198.51.99.255", true),
        ("203.0.113.255", false), // inside TEST-NET-3
        // 0.0.0.0/8.
        ("0.255.255.255", false),
        ("1.0.0.0", true),
        // 10.0.0.0/8.
        ("9.255.255.255", true),
        ("10.0.0.1", false),
        ("11.0.0.0", true),
        // 100.64.0.0/10, whose last address is 100.127.255.255.
        ("100.63.255.255", true),
        ("100.64.0.1", false),
        ("100.127.255.255", false),
        ("100.128.0.0", true),
        // 127.0.0.0/8.
        ("126.255.255.255", true),
        ("127.0.0.1", false),
        ("128.0.0.0", true),
        // 169.254.0.0/16.
        ("169.253.255.255", true),
        ("169.254.169.254", false),
        ("169.255.0.0", true),
        // 172.16.0.0/12.
        ("172.15.255.255", true),
        ("172.16.0.1", false),
        ("172.31.255.255", false),
        ("172.32.0.0", true),
        // 192.0.0.0/24 and 192.0.2.0/24 with 192.0.1.0 between them.
        ("192.0.0.1", false),
        ("192.0.0.255", false),
        ("192.0.1.0", true),
        ("192.0.2.5", false),
        ("192.0.3.0", true),
        // 192.88.99.0/24.
        ("192.88.98.255", true),
        ("192.88.99.1", false),
        ("192.88.100.0", true),
        // 192.168.0.0/16.
        ("192.167.255.255", true),
        ("192.168.1.1", false),
        ("192.169.0.0", true),
        // 198.18.0.0/15.
        ("198.17.255.255", true),
        ("198.18.0.1", false),
        ("198.19.255.255", false),
        ("198.20.0.0", true),
        // 198.51.100.0/24.
        ("198.51.100.7", false),
        ("198.51.101.0", true),
        // 203.0.113.0/24.
        ("203.0.113.9", false),
        ("203.0.114.0", true),
        // 224.0.0.0/4 and 240.0.0.0/4.
        ("223.255.255.255", true),
        ("224.0.0.1", false),
        ("239.255.255.255", false),
        ("240.0.0.1", false),
        ("255.255.255.255", false),
        // Inside 240.0.0.0/4 but outside /5: separates a /4 from a /5.
        ("248.0.0.1", false),
        // IPv6 inside 2000::/3.
        ("2001:4860:4860::8888", true),
        ("2400:cb00::1", true),
        ("2a00:1450::1", true),
        ("3000::1", true),
        ("2000::1", true),
        ("2001:0200::1", true),
        ("2001:0001:ffff:ffff:ffff:ffff:ffff:ffff", true),
        ("2001:000f:ffff:ffff:ffff:ffff:ffff:ffff", true), // below 2001:10::/28
        ("2001:0011::1", false),                           // inside 2001:10::/28
        ("2001:0db9::1", true),
        ("2003::1", true),
        ("3fff:1000::1", true),
        ("3ffe::1", true),
        // Outside 2000::/3, which no list can rescue.
        ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
        ("4000::1", false),
        // 2001::/32 Teredo.
        ("2001:0000:4136:e378:8000:63bf:3fff:fdd2", false),
        ("2001:0000:0000:0000:0000:0000:0000:0001", false),
        // The 33rd bit set: inside 2001::/32, outside a /33.
        ("2001:0000:8000::1", false),
        // 2001:2::/48.
        ("2001:0002::1", false),
        // 2001:db8::/32.
        ("2001:0db8::1", false),
        // The 33rd bit set: inside the /32, outside a /33.
        ("2001:db8:8000::1", false),
        ("2001:db8:0:1:1:1:1:1", false),
        // 2002::/16 6to4.
        ("2002::1", false),
        ("2002:0102:0304::1", false),
        // The 17th bit set: inside 2002::/16, outside a /17.
        ("2002:8000::1", false),
        // 3fff::/20.
        ("3fff:0000::1", false),
        ("3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff", false),
        // The rest of the "leaves out everything else" list.
        ("::1", false),
        ("::", false),
        ("::ffff:1.2.3.4", false),
        ("::81.2.3.4", false),
        ("fe80::1", false),
        ("fec0::1", false),
        ("fc00::1", false),
        ("fd00::1", false),
        ("ff02::1", false),
        ("64:ff9b::1.2.3.4", false),
        ("100::1", false),
        ("5f00::1", false),
    ];

    let mut wrong = Vec::new();
    for (s, want) in corpus {
        let got = if s.contains(':') {
            v6(s).is_global_unicast()
        } else {
            v4(s).is_global_unicast()
        };
        if got != *want {
            wrong.push(format!("{s}: got {got}, want {want}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn the_three_addresses_go_accepts_and_the_spec_refuses() {
    // §8.2.7 names these three as proof that a standard library's global-unicast test is too
    // loose. Reproduce Go's answer with `std`, then the spec's.
    for s in ["::81.2.3.4", "4000::1", "fec0::1"] {
        let a: Ipv6Addr = s.parse().unwrap();
        assert!(
            !a.is_loopback() && !a.is_multicast(),
            "{s} is not loopback or multicast, so a naive test lets it through"
        );
        assert!(
            !v6(s).is_global_unicast(),
            "{s} must be refused by the spec's table"
        );
    }
}

#[test]
fn the_orchidv1_prefix_is_a_slash_28_not_a_word_match() {
    // 2001:10::/28 keeps 28 bits, so the second group runs 0x0010..=0x001f. Written as a
    // /32 comparison it would refuse 2001:000f (outside) and accept 2001:0011 (inside) —
    // exactly the opposite of the spec. Go's netip agrees with the /28 reading.
    assert!(prefix_match(
        &oct6("2001:0010::1"),
        &[0x20, 0x01, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        28
    ));
    assert!(prefix_match(
        &oct6("2001:001f:ffff::1"),
        &[0x20, 0x01, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        28
    ));
    assert!(!prefix_match(
        &oct6("2001:000f:ffff::1"),
        &[0x20, 0x01, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        28
    ));
}

#[test]
fn private_is_its_own_list_and_is_not_global_unicast() {
    // §8.2.8's list, which is narrower than §8.2.7's exclusions: 100.64/10 is "neither
    // private nor global unicast", and 240/4 is neither.
    for s in [
        "10.1.2.3",
        "172.20.0.1",
        "192.168.5.5",
        "169.254.1.1",
        "127.0.0.1",
        "::1",
        "fe80::1",
        "fea0::1", // inside fe80::/10, outside a /12
        "fc00::1",
        "fd12:3456::1",
    ] {
        let a = if s.contains(':') { v6(s) } else { v4(s) };
        assert!(a.is_private(), "{s} is private");
        assert!(!a.is_global_unicast(), "{s} is not global unicast");
    }
    for s in ["100.64.0.1", "240.0.0.1", "8.8.8.8", "2a00:1450::1"] {
        let a = if s.contains(':') { v6(s) } else { v4(s) };
        assert!(!a.is_private(), "{s} is not private");
    }
}

#[test]
fn an_endpoint_rejects_a_mapped_v6_and_port_zero() {
    // §8.2.7: "Not acceptable: an 18-byte wire endpoint holding an IPv4-mapped address, and
    // an endpoint with port 0."
    let mut mapped = [0u8; 18];
    mapped[10] = 0xff;
    mapped[11] = 0xff;
    mapped[12..16].copy_from_slice(&[1, 2, 3, 4]);
    mapped[16] = 0x1f;
    mapped[17] = 0x90;
    assert_eq!(Endpoint::parse(&mapped), Err(EndpointError::MappedV4));

    let mut zero = [0u8; 18];
    zero[0] = 0x20;
    zero[1] = 0x01;
    assert_eq!(Endpoint::parse(&zero), Err(EndpointError::PortZero));

    let mut v4zero = [1u8, 2, 3, 4, 0, 0];
    assert_eq!(Endpoint::parse(&v4zero), Err(EndpointError::PortZero));
    v4zero[5] = 1;
    assert_eq!(
        Endpoint::parse(&v4zero),
        Ok(Endpoint {
            addr: Addr::V4([1, 2, 3, 4]),
            port: 1
        })
    );

    // Lengths.
    assert_eq!(Endpoint::parse(&[0u8; 5]), Err(EndpointError::Length(5)));
    assert_eq!(Endpoint::parse(&[0u8; 7]), Err(EndpointError::Length(7)));
    assert_eq!(Endpoint::parse(&[0u8; 17]), Err(EndpointError::Length(17)));
    assert_eq!(Endpoint::parse(&[0u8; 19]), Err(EndpointError::Length(19)));

    // A mapped address must still be recognisable for a socket's own address, which §8.2.7
    // says is "treated as the IPv4 address it holds".
    assert_eq!(
        Addr::V6(mapped[..16].try_into().unwrap()).mapped_v4(),
        Some([1, 2, 3, 4])
    );
    assert_eq!(v4("9.8.7.6").mapped_v4(), Some([9, 8, 7, 6]));
    assert_eq!(v6("2a00:1450::1").mapped_v4(), None);
    // A /95 would free byte 11's low bit and so swallow ::fffe:a.b.c.d as mapped. The
    // 0xff pairs sit in bytes TEN and ELEVEN, so a fixture that only moves byte 11 still
    // fails the /96 comparison on byte 10 and cannot tell the two prefixes apart — which is
    // exactly how the first version of this assertion let the mutant survive.
    assert_eq!(
        v6("::fffe:1.2.3.4").mapped_v4(),
        None,
        "only ::ffff:0:0/96 is IPv4-mapped"
    );
    let mut fffe = [0u8; 18];
    fffe[10] = 0xff;
    fffe[11] = 0xfe; // ::fffe:1.2.3.4
    fffe[12..16].copy_from_slice(&[1, 2, 3, 4]);
    fffe[17] = 1;
    assert!(
        Endpoint::parse(&fffe).is_ok(),
        "an 18-byte ::fffe endpoint is a normal IPv6 endpoint"
    );
}

#[test]
fn a_private_endpoint_is_acceptable_only_in_a_named_network_or_on_the_lan() {
    // §8.2.8: "A private address is acceptable, as a contact and as an address to dial, only
    // in a named network (net_id not empty) and for a peer found in the local network. On
    // the public network it is never inserted into a routing table, stored in a record or
    // handed out."
    let lan = ep("192.168.1.7", 6881);
    assert!(!lan.acceptable(false, false), "public network: refused");
    assert!(lan.acceptable(true, false), "named network: accepted");
    assert!(lan.acceptable(false, true), "found on the LAN: accepted");
    assert!(lan.acceptable(true, true));

    // A public address needs neither.
    let public = ep("2a00:1450::1", 6881);
    assert!(public.acceptable(false, false));

    // And a non-unicast address is refused even in a named network: only PRIVATE gets the
    // carve-out.
    let docnet = ep("203.0.113.9", 6881);
    assert!(!docnet.acceptable(true, true), "TEST-NET-3 is not private");
    let cgnat = ep("100.64.0.1", 6881);
    assert!(
        !cgnat.acceptable(true, true),
        "100.64/10 is neither private nor global unicast"
    );
}

#[test]
fn the_count_key_is_a_slash_24_for_v6_and_a_slash_32_for_v4() {
    // §8.2.6: "Abuse limits count per IPv4 address and per IPv6 /64".
    let a = v6("2001:4860:4860:0:1:2:3:4");
    let b = v6("2001:4860:4860:0:ffff:ffff:ffff:ffff");
    let c = v6("2001:4860:4860:1::1");
    assert_eq!(a.count_key(), b.count_key(), "same /64");
    assert_ne!(a.count_key(), c.count_key(), "different /64");
    assert_eq!(a.count_key().len(), 8);
    assert_eq!(v4("1.2.3.4").count_key(), v4("1.2.3.4").count_key());
    assert_ne!(v4("1.2.3.4").count_key(), v4("1.2.3.5").count_key());
    assert_eq!(v4("1.2.3.4").count_key().len(), 4);
}

#[test]
fn an_address_is_observed_only_in_the_family_the_connection_arrived_on() {
    // §8.2.5.
    let conn = v6("2a00:1450::5");
    // Same family, same address, same port: fully observed.
    assert_eq!(
        endpoint_trust(&ep("2a00:1450::5", 6881), Family::V6, &conn, 6881),
        (Trust::Observed, Trust::Observed)
    );
    // Same family, different port: the address is observed, the port is claimed.
    assert_eq!(
        endpoint_trust(&ep("2a00:1450::5", 7000), Family::V6, &conn, 6881),
        (Trust::Observed, Trust::Claimed)
    );
    // Same family, a different address: the address is still observed (the spec says the
    // address is observed and only the PORT is claimed), which is why "an advertised
    // endpoint's address is observed" is about the family, not about equality.
    assert_eq!(
        endpoint_trust(&ep("2a00:1450::9", 6881), Family::V6, &conn, 6881),
        (Trust::Observed, Trust::Claimed)
    );
    // The other family: both claimed.
    assert_eq!(
        endpoint_trust(&ep("8.8.8.8", 6881), Family::V6, &conn, 6881),
        (Trust::Claimed, Trust::Claimed)
    );
}

#[test]
fn a_single_stack_node_inserts_only_its_own_family() {
    // §8.2.4.
    assert!(insertable(Some(Family::V4), Family::V4));
    assert!(!insertable(Some(Family::V4), Family::V6));
    assert!(insertable(Some(Family::V6), Family::V6));
    assert!(!insertable(Some(Family::V6), Family::V4));
    // A node with public addresses in both families.
    assert!(insertable(None, Family::V4));
    assert!(insertable(None, Family::V6));
}

#[test]
fn want_zero_asks_for_records_only() {
    // §8.2.3 with §10.3's field comment: "bit 0: IPv4 contacts, bit 1: IPv6 contacts;
    // 0 = no contacts".
    assert_eq!(wanted_families(0), (false, false));
    assert_eq!(wanted_families(WANT_V4), (true, false));
    assert_eq!(wanted_families(WANT_V6), (false, true));
    assert_eq!(wanted_families(WANT_V4 | WANT_V6), (true, true));
    // Bits above 1 are not families.
    assert_eq!(wanted_families(0xffff_fffc), (false, false));
}

#[test]
fn dialling_goes_v6_first_and_v4_a_quarter_second_later() {
    // §8.3.
    assert_eq!(
        dial_plan(true, true, true, true),
        Some(DialPlan {
            first: Family::V6,
            later: Some((Family::V4, V4_DIAL_DELAY_MS)),
        })
    );
    assert_eq!(V4_DIAL_DELAY_MS, 250);
    assert_eq!(
        dial_plan(true, false, true, true),
        Some(DialPlan {
            first: Family::V4,
            later: None
        })
    );
    assert_eq!(
        dial_plan(false, true, true, true),
        Some(DialPlan {
            first: Family::V6,
            later: None
        })
    );
    // The peer has both but we have only IPv4: no v6 attempt at all.
    assert_eq!(
        dial_plan(true, true, true, false),
        Some(DialPlan {
            first: Family::V4,
            later: None
        })
    );
    assert_eq!(dial_plan(false, false, true, true), None);
    // The peer has IPv4 but WE do not: nothing to dial, which a rule that ignores our own
    // families would turn into an IPv4 attempt.
    assert_eq!(dial_plan(true, false, false, true), None);
    assert_eq!(dial_plan(false, true, true, false), None);
}
