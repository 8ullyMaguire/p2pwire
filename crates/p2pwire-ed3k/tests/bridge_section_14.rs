//! §14's coexistence rules, and the check that §14.1's demultiplex and §4.3's salt rule are one
//! list rather than two that happen to agree today.

use p2pwire_ed3k::bridge::*;
use p2pwire_ed3k::obfs::FORBIDDEN_SALT0;

#[test]
fn the_ed3k_udp_port_is_the_advertised_e2k_tcp_port() {
    // "the UDP port whose number equals its advertised eD2K TCP port".
    for p in [1u16, 4662, 65535, 1024] {
        assert_eq!(ed3k_udp_port(p), p);
    }
    assert_ne!(ed3k_udp_port(4662), 4663);
}

#[test]
fn the_socket_is_shared_only_when_the_two_e2k_ports_agree() {
    // "Yes, when the user's eD2K UDP port number equals the TCP port; else ed3k has own socket."
    assert!(shares_udp_socket(4662, 4662));
    assert!(!shares_udp_socket(4663, 4662));
    assert!(!shares_udp_socket(4662, 4663));
    assert!(
        shares_udp_socket(0, 0),
        "the rule is equality, not a port number"
    );
}

#[test]
fn the_plaintext_e2k_markers_are_exactly_the_ones_an_ed3k_salt_may_never_start_with() {
    // §14.1 lists `0xE3 0xE4 0xE5 0xC5 0xD4 0xA3 0xB2` and says "which an ed3k salt never does
    // (§4.3)". §4.3's list is the crate's single copy; this asserts the two are the same list by
    // walking all 256 first bytes and comparing against that copy.
    assert_eq!(E2K_MARKERS, 7);
    for b in 0u8..=255 {
        assert_eq!(
            looks_like_e2k_plaintext(b),
            FORBIDDEN_SALT0.contains(&b),
            "first byte {b:#04x}"
        );
    }
    // Spelled out once, so a change to either list is visible here and not only in a differ.
    for b in [0xe3u8, 0xe4, 0xe5, 0xc5, 0xd4, 0xa3, 0xb2] {
        assert!(looks_like_e2k_plaintext(b), "{b:#04x}");
    }
    // And the salt's own first byte can never be one of them, which is what makes the byte a
    // reliable first test.
    for b in 0u8..=255 {
        if FORBIDDEN_SALT0.contains(&b) {
            continue;
        }
        assert!(
            !looks_like_e2k_plaintext(b),
            "{b:#04x} is a legal salt start"
        );
    }
}

#[test]
fn the_hint_is_wrong_once_in_sixty_five_thousand() {
    // "one legacy hash in 65,536 matches by accident".
    assert_eq!(HINT_FALSE_POSITIVE, 1 << 16);
    assert_eq!(HINT_FALSE_POSITIVE, 65_536);
}

#[test]
fn any_one_of_the_three_standings_makes_the_peer_ed3k_reachable() {
    // "while an ed3k connection to it is up, or it holds a queue place or slot there".
    let cases = [
        (true, false, false),
        (false, true, false),
        (false, false, true),
        (true, true, true),
    ];
    for (connection_up, queue_place, slot) in cases {
        let s = Ed3kStanding {
            connection_up,
            queue_place,
            slot,
        };
        assert!(s.reachable(), "{s:?}");
        assert!(
            !may_open_e2k(s),
            "no eD2K connection while reachable: {s:?}"
        );
        assert!(must_close_e2k(s), "an open one is closed: {s:?}");
    }
    let none = Ed3kStanding::default();
    assert!(!none.reachable());
    assert!(may_open_e2k(none));
    assert!(!must_close_e2k(none), "nothing to close");
}

#[test]
fn the_three_standings_are_a_disjunction_not_a_conjunction() {
    // Each alone must be enough; a `&&` would leave the other two unguarded.
    for s in [
        Ed3kStanding {
            connection_up: true,
            ..Default::default()
        },
        Ed3kStanding {
            queue_place: true,
            ..Default::default()
        },
        Ed3kStanding {
            slot: true,
            ..Default::default()
        },
    ] {
        assert!(must_close_e2k(s), "{s:?}");
    }
}

#[test]
fn an_e2k_upload_is_refused_only_for_a_file_shared_on_ed3k() {
    // "refuses its eD2K upload requests for files it shares on ed3k" — the file is part of the
    // rule, so a file NOT shared on ed3k is still served over eD2K.
    let reachable = Ed3kStanding {
        connection_up: true,
        ..Default::default()
    };
    assert!(!may_serve_e2k_upload(reachable, true));
    assert!(may_serve_e2k_upload(reachable, false), "not shared on ed3k");
    // An unreachable peer's upload is served even for a shared file: eD2K is the fallback.
    assert!(may_serve_e2k_upload(Ed3kStanding::default(), true));
}

#[test]
fn a_silent_ed3k_endpoint_never_costs_the_source() {
    // "MUST fall back to eD2K when ed3k does not answer and MUST NOT drop a source for it."
    assert!(keep_source_after_silent_ed3k());
}

#[test]
fn matching_by_ip_is_only_for_a_peer_without_a_derived_hash() {
    // "The peer is matched by its derived user hash (§14.2) against the node ID. Without a
    // derived hash, a client MAY match a public IP".
    assert!(!may_match_by_ip(true));
    assert!(may_match_by_ip(false));
}
