//! §4.6's budget at every boundary: the 10th and 11th node completion, the 30th and 31st
//! address completion, the ban's duration, and the four exemptions that decide which row a
//! connection lands in.

use p2pwire_ed3k::budget::{
    keep_simultaneous, may_open_in_family, Admission, Budget, Keep, ADDR_NEW_PER_MIN,
    MAX_OPEN_PER_ADDR, MAX_OPEN_PER_SITE, NODE_BAN_SECS, NODE_NEW_PER_MIN,
};

fn id(n: u8) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[0] = n;
    x
}

#[test]
fn the_numbers_are_the_specs() {
    assert_eq!(NODE_NEW_PER_MIN, 10);
    assert_eq!(ADDR_NEW_PER_MIN, 30);
    assert_eq!(NODE_BAN_SECS, 86_400);
    assert_eq!(MAX_OPEN_PER_ADDR, 64);
    assert_eq!(MAX_OPEN_PER_SITE, 256);
}

#[test]
fn ten_completions_pass_and_the_eleventh_bans() {
    // §4.6: "New connections per minute: 10; when exceeded: node ID banned 24 h".
    let mut b = Budget::new();
    for i in 0..NODE_NEW_PER_MIN {
        assert_eq!(
            b.on_handshake_complete(id(1), 5000 + u64::from(i), false, false, 0),
            Admission::Allow,
            "completion {i}"
        );
    }
    assert_eq!(b.node_count(&id(1), 0), 10);
    assert_eq!(
        b.on_handshake_complete(id(1), 6000, false, false, 0),
        Admission::Ban,
        "the eleventh"
    );
    assert!(
        b.is_banned(&id(1), 0),
        "banned at the moment it exceeded the row"
    );
}

#[test]
fn the_ban_lasts_twenty_four_hours_and_a_different_id_is_unaffected() {
    let mut b = Budget::new();
    for i in 0..NODE_NEW_PER_MIN {
        b.on_handshake_complete(id(1), 5000 + u64::from(i), false, false, 0);
    }
    assert_eq!(
        b.on_handshake_complete(id(1), 6000, false, false, 0),
        Admission::Ban
    );
    assert_eq!(b.banned_until(&id(1)), Some(NODE_BAN_SECS));

    // One second before the ban ends it still holds.
    assert_eq!(
        b.on_handshake_complete(id(1), 7000, false, false, NODE_BAN_SECS - 1),
        Admission::Banned
    );
    // At the instant it ends, the node is free again — and its counts are long gone.
    assert_eq!(
        b.on_handshake_complete(id(1), 7000, false, false, NODE_BAN_SECS),
        Admission::Allow,
        "the ban is over once it is not in the future"
    );
    // Another node ID never saw the ban.
    assert!(!b.is_banned(&id(2), 0));
}

#[test]
fn thirty_completions_from_one_address_pass_and_the_thirty_first_is_refused_without_a_ban() {
    // §4.6's second row: "when exceeded: further new connections refused; nothing banned".
    // Each with its own node ID, so the node-ID row never fires.
    let mut b = Budget::new();
    for i in 0..ADDR_NEW_PER_MIN {
        assert_eq!(
            b.on_handshake_complete(id(i as u8), 4242, false, false, 0),
            Admission::Allow,
            "address completion {i}"
        );
    }
    assert_eq!(b.addr_count(4242, 0), 30);
    assert_eq!(
        b.on_handshake_complete(id(200), 4242, false, false, 0),
        Admission::Refuse,
        "the thirty-first"
    );
    // "nothing banned" — for the address or its node.
    assert!(!b.is_banned(&id(200), 0), "the node is not banned either");
}

#[test]
fn a_private_address_is_exempt_from_the_address_row_but_not_the_node_row() {
    // §4.6: "Private addresses are exempt from the host-address row and address bans where
    // acceptable ... The node-ID row applies to them."
    let mut b = Budget::new();
    for i in 0..(ADDR_NEW_PER_MIN + 5) {
        assert_eq!(
            b.on_handshake_complete(id(i as u8), 4242, true, false, 0),
            Admission::Allow,
            "private completion {i} is not counted against the address"
        );
    }
    assert_eq!(b.addr_count(4242, 0), 0, "no address counts at all");

    // The node-ID row still bites for one ID behind a private address.
    let mut b = Budget::new();
    for _ in 0..NODE_NEW_PER_MIN {
        b.on_handshake_complete(id(7), 4242, true, false, 0);
    }
    assert_eq!(
        b.on_handshake_complete(id(7), 4242, true, false, 0),
        Admission::Ban,
        "the node-ID row applies to private addresses"
    );
}

#[test]
fn a_host_alpn_connection_counts_for_the_address_only() {
    // §4.6: "Host ALPN connections count in the host-address row only, not the node-ID row: a
    // client reconnecting to its user's node is not banned for it."
    let mut b = Budget::new();
    for _ in 0..(NODE_NEW_PER_MIN + 5) {
        assert_eq!(
            b.on_handshake_complete(id(3), 777, false, true, 0),
            Admission::Allow,
            "host ALPN completions never ban the node"
        );
    }
    assert_eq!(b.node_count(&id(3), 0), 0, "not counted for the node ID");
    assert!(
        b.addr_count(777, 0) > NODE_NEW_PER_MIN as u32,
        "but counted for the address"
    );

    // And the address row still refuses past 30.
    let mut b = Budget::new();
    for i in 0..ADDR_NEW_PER_MIN {
        b.on_handshake_complete(id(i as u8), 777, false, true, 0);
    }
    assert_eq!(
        b.on_handshake_complete(id(200), 777, false, true, 0),
        Admission::Refuse
    );
}

#[test]
fn the_window_moves_with_the_minute() {
    // The rows are "per minute", so an address refused in one minute is admitted in the next.
    let mut b = Budget::new();
    for i in 0..=ADDR_NEW_PER_MIN {
        b.on_handshake_complete(id(i as u8), 4242, false, false, 0);
    }
    assert_eq!(b.addr_count(4242, 0), ADDR_NEW_PER_MIN + 1);
    // One minute later the count restarts.
    assert_eq!(b.addr_count(4242, 60), 0);
    assert_eq!(
        b.on_handshake_complete(id(201), 4242, false, false, 60),
        Admission::Allow,
        "a new minute is a new budget"
    );
}

#[test]
fn sixty_four_open_at_one_address_and_two_hundred_fifty_six_in_one_site() {
    // §4.6's "Open connections" row.
    let mut b = Budget::new();
    for i in 0..MAX_OPEN_PER_ADDR {
        assert!(b.open_fits(1, 10), "connection {i} fits");
        b.opened(1, 10);
    }
    assert!(
        !b.open_fits(1, 10),
        "a 65th at one host address does not fit"
    );

    // The address cap is what fired, not the site cap: another address in the same site fits.
    assert!(b.open_fits(2, 10), "a different address in the same site");

    // Site cap.
    let mut b = Budget::new();
    for i in 0..MAX_OPEN_PER_SITE {
        assert!(b.open_fits(1000 + i as u64, 10), "site connection {i}");
        b.opened(1000 + i as u64, 10);
    }
    assert!(!b.open_fits(9999, 10), "a 257th in one site");

    // Closing frees a place.
    b.closed(1000, 10);
    assert!(b.open_fits(1000, 10));
}

#[test]
fn the_simultaneous_dial_keeps_the_lower_client_node_id() {
    // §4.6: "Both keep the one whose client (its opener) has the lower node ID compared as
    // bytes."
    let low = id(1);
    let high = id(2);
    assert_eq!(keep_simultaneous(&low, &high), Keep::Ours);
    assert_eq!(keep_simultaneous(&high, &low), Keep::Theirs);
    // Compared as bytes, so the LAST differing position decides — but only after every
    // earlier byte is equal. (A first version of this test differed at byte 0 already, so the
    // later bytes never mattered.)
    let mut a = [0xaau8; 16];
    let mut b = [0xaau8; 16];
    assert_eq!(
        keep_simultaneous(&a, &b),
        Keep::Theirs,
        "equal is not lower"
    );
    b[14] = 0x00;
    assert_eq!(
        keep_simultaneous(&a, &b),
        Keep::Theirs,
        "b is lower at byte 14"
    );
    a[14] = 0x01;
    b[14] = 0x00;
    assert_eq!(
        keep_simultaneous(&a, &b),
        Keep::Theirs,
        "0x00 at byte 14 beats 0x01, and byte 0 still agrees"
    );
    b[14] = 0xff;
    assert_eq!(
        keep_simultaneous(&a, &b),
        Keep::Ours,
        "now a is lower at byte 14"
    );
}

#[test]
fn one_connection_per_peer_and_family() {
    // §4.6: "a node MUST NOT open a second connection to a peer in a family where it already
    // has one with it".
    assert!(may_open_in_family(0));
    assert!(!may_open_in_family(1));
    assert!(!may_open_in_family(2));
}
